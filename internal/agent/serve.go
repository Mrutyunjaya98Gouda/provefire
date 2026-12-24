package agent

import (
	"bufio"
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/Mrutyunjaya98Gouda/provefire/internal/activity"
	"github.com/Mrutyunjaya98Gouda/provefire/internal/drill"
)

// Options are set on the command line of the agent, not by the controller. An
// administrator can therefore fix them in a sudo rule.
type Options struct {
	Version string
	// Root is "/" outside of tests.
	Root string
	// HostLog is a log that the controller may search for tokens.
	HostLog string
	// AllowCustom lets the controller send drills that are not in the program.
	AllowCustom bool
	Builtin     []*drill.Drill
}

const maxMessage = 1 << 20

// MaxLines is how many lines of the log are returned for one token.
const MaxLines = maxLogLines

// Serve answers requests until the input ends or ctx is done.
func Serve(ctx context.Context, in io.Reader, out io.Writer, o Options) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	r, err := NewRunner(o.Root)
	if err != nil {
		return err
	}
	left, err := r.Recover()
	if err != nil {
		return err
	}
	enc := json.NewEncoder(out)
	if err := enc.Encode(hello(o, left)); err != nil {
		return err
	}
	requests := make(chan Request)
	readErr := make(chan error, 1)
	go func() {
		// The end of the input cancels a drill that is running.
		defer cancel()
		sc := bufio.NewScanner(in)
		sc.Buffer(make([]byte, 64<<10), maxMessage)
		for sc.Scan() {
			var q Request
			dec := json.NewDecoder(strings.NewReader(sc.Text()))
			dec.DisallowUnknownFields()
			if err := dec.Decode(&q); err != nil {
				readErr <- fmt.Errorf("request: %w", err)
				return
			}
			select {
			case requests <- q:
			case <-ctx.Done():
				return
			}
		}
		if err := sc.Err(); err != nil {
			readErr <- err
		}
	}()
	for {
		select {
		case <-ctx.Done():
			select {
			case err := <-readErr:
				return err
			default:
				return nil
			}
		case q := <-requests:
			if err := enc.Encode(answer(ctx, r, q, o)); err != nil {
				return err
			}
		}
	}
}

func hello(o Options, left []Cleanup) Hello {
	name, _ := os.Hostname()
	return Hello{
		Protocol: Protocol, Version: o.Version, Hostname: name, MachineID: machineID(),
		OS: runtime.GOOS, UID: os.Getuid(), Time: time.Now().UTC(), HostLog: o.HostLog, Leftover: left,
	}
}

func answer(ctx context.Context, r *Runner, q Request, o Options) Reply {
	n := 0
	for _, set := range []bool{q.Step != nil, q.Search != nil, q.Sensors != nil} {
		if set {
			n++
		}
	}
	switch {
	case n != 1:
	case q.Sensors != nil:
		s := LookAtSensors(ctx, q.Sensors.Names)
		return Reply{Sensors: &s}
	case q.Step != nil:
		d, v, err := o.resolve(q.Step)
		if err != nil {
			return Reply{Error: err.Error()}
		}
		res := r.Run(ctx, q.Step.Token, d, v)
		return Reply{Result: &res}
	case q.Search != nil:
		if o.HostLog == "" {
			return Reply{Error: "the agent was started without --host-log"}
		}
		found, err := searchHostLog(o.HostLog, q.Search)
		if err != nil {
			return Reply{Error: err.Error()}
		}
		return Reply{Search: found}
	}
	return Reply{Error: "a request needs exactly one of step, search and sensors"}
}

// resolve finds the drill that was asked for. Built-in drills are always taken
// from the agent's own copy.
func (o Options) resolve(s *Step) (*drill.Drill, drill.Variant, error) {
	var d *drill.Drill
	for _, b := range slices.Concat(o.Builtin, activity.All(runtime.GOOS)) {
		if b.Digest == s.Digest {
			d = b
		}
	}
	if d == nil {
		if len(s.Source) == 0 {
			return nil, drill.Variant{}, fmt.Errorf("the agent does not have this version of drill %s. Install the same version of ProveFire on both sides", s.Drill)
		}
		if !o.AllowCustom {
			return nil, drill.Variant{}, fmt.Errorf("drill %s is not part of ProveFire, and the agent was started without --allow-custom", s.Drill)
		}
		var err error
		if d, err = drill.Parse(s.Source); err != nil {
			return nil, drill.Variant{}, err
		}
		if d.Digest != s.Digest {
			return nil, drill.Variant{}, errors.New("the drill does not match its digest")
		}
	}
	v, _, ok := d.Find(s.Variant)
	if !ok || d.ID != s.Drill {
		return nil, drill.Variant{}, fmt.Errorf("drill %s has no variant %s", s.Drill, s.Variant)
	}
	return d, v, nil
}

var auditID = regexp.MustCompile(`msg=audit\(([0-9.]+:[0-9]+)\)`)

const (
	maxLogTail  = 256 << 20
	maxLogLines = 400
	maxTokens   = 10000
)

func logFile(path string) error {
	if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// SearchLog looks for tokens in the last part of a log and of its previous
// file. Linux audit writes one event as several lines. If one of them has the
// token, all of them are returned.
func SearchLog(path string, tokens []string) (map[string]Found, error) {
	if len(tokens) > maxTokens {
		return nil, errors.New("too many tokens")
	}
	byNeedle := map[string]string{}
	found := map[string]Found{}
	for _, t := range tokens {
		if !TokenPattern.MatchString(t) {
			return nil, fmt.Errorf("%q is not a token", t)
		}
		byNeedle[t] = t
		// Audit writes text with spaces in hexadecimal.
		byNeedle[strings.ToUpper(hex.EncodeToString([]byte(t)))] = t
		found[t] = Found{}
	}
	files := []string{path + ".1", path}
	// First pass: which lines and which audit events carry a token. The log can
	// be large and this may be a busy server, so it is read as a stream.
	eventToken := map[string]string{}
	for _, p := range files {
		err := eachLine(p, func(l []byte) {
			if t := tokenIn(l, byNeedle); t != "" {
				if id := auditID.FindSubmatch(l); id != nil {
					eventToken[string(id[1])] = t
				}
			}
		})
		if err != nil && (p == path || !errors.Is(err, os.ErrNotExist)) {
			return nil, err
		}
	}
	// Second pass: all lines of those events.
	for _, p := range files {
		err := eachLine(p, func(l []byte) {
			t := tokenIn(l, byNeedle)
			if t == "" && len(eventToken) > 0 {
				if id := auditID.FindSubmatch(l); id != nil {
					t = eventToken[string(id[1])]
				}
			}
			if t == "" {
				return
			}
			if f := found[t]; len(f.Lines) < maxLogLines {
				f.Lines = append(f.Lines, string(l))
				found[t] = f
			}
		})
		if err != nil && (p == path || !errors.Is(err, os.ErrNotExist)) {
			return nil, err
		}
	}
	return found, nil
}

var (
	needle     = regexp.MustCompile(`pf[0-9a-f]{16}|7066(?:3[0-9]|6[1-6]){16}`)
	plainStart = []byte("pf")
	hexStart   = []byte("7066")
)

func tokenIn(l []byte, byNeedle map[string]string) string {
	if !bytes.Contains(l, plainStart) && !bytes.Contains(l, hexStart) {
		return ""
	}
	for _, m := range needle.FindAll(l, -1) {
		if t := byNeedle[string(m)]; t != "" {
			return t
		}
	}
	return ""
}

// eachLine reads the last part of a file. The slice is only valid during the
// call. A line longer than the buffer is seen in pieces.
func eachLine(path string, f func([]byte)) error {
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	defer file.Close()
	st, err := file.Stat()
	if err != nil {
		return err
	}
	if !st.Mode().IsRegular() {
		return fmt.Errorf("%s is not a file", path)
	}
	if st.Size() > maxLogTail {
		if _, err := file.Seek(-maxLogTail, io.SeekEnd); err != nil {
			return err
		}
	}
	r := bufio.NewReaderSize(io.LimitReader(file, maxLogTail), 1<<20)
	for {
		l, err := r.ReadSlice('\n')
		if len(l) > 0 {
			f(bytes.TrimSuffix(l, []byte("\n")))
		}
		if err == io.EOF {
			return nil
		}
		if err != nil && !errors.Is(err, bufio.ErrBufferFull) {
			return err
		}
	}
}
