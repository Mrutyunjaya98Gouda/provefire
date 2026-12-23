package agent

import (
	"bufio"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"runtime"
	"strings"
	"time"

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
	id, _ := os.ReadFile("/etc/machine-id")
	return Hello{
		Protocol: Protocol, Version: o.Version, Hostname: name, MachineID: strings.TrimSpace(string(id)),
		OS: runtime.GOOS, UID: os.Getuid(), Time: time.Now().UTC(), HostLog: o.HostLog, Leftover: left,
	}
}

func answer(ctx context.Context, r *Runner, q Request, o Options) Reply {
	switch {
	case q.Step != nil && q.Search == nil:
		d, v, err := o.resolve(q.Step)
		if err != nil {
			return Reply{Error: err.Error()}
		}
		res := r.Run(ctx, q.Step.Token, d, v)
		return Reply{Result: &res}
	case q.Search != nil && q.Step == nil:
		if o.HostLog == "" {
			return Reply{Error: "the agent was started without --host-log"}
		}
		found, err := SearchLog(o.HostLog, q.Search)
		if err != nil {
			return Reply{Error: err.Error()}
		}
		return Reply{Search: found}
	}
	return Reply{Error: "a request needs either step or search"}
}

// resolve finds the drill that was asked for. Built-in drills are always taken
// from the agent's own copy.
func (o Options) resolve(s *Step) (*drill.Drill, drill.Variant, error) {
	var d *drill.Drill
	for _, b := range o.Builtin {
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
	maxLogLines = 40
)

// SearchLog looks for tokens in the last part of a log and of its previous
// file. Linux audit writes one event as several lines. If one of them has the
// token, all of them are returned.
func SearchLog(path string, tokens []string) (map[string]Found, error) {
	if len(tokens) > 10000 {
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
	needle := regexp.MustCompile(`pf[0-9a-f]{16}|7066(?:3[0-9]|6[1-6]){16}`)
	eventToken := map[string]string{}
	var lines []string
	for _, p := range []string{path + ".1", path} {
		part, err := tail(p, maxLogTail)
		if err != nil {
			if p != path && errors.Is(err, os.ErrNotExist) {
				continue
			}
			return nil, err
		}
		lines = append(lines, part...)
	}
	owner := make([]string, len(lines))
	for i, l := range lines {
		for _, m := range needle.FindAllString(l, -1) {
			if t, ok := byNeedle[m]; ok {
				owner[i] = t
				if id := auditID.FindStringSubmatch(l); id != nil {
					eventToken[id[1]] = t
				}
				break
			}
		}
	}
	for i, l := range lines {
		t := owner[i]
		if t == "" {
			if id := auditID.FindStringSubmatch(l); id != nil {
				t = eventToken[id[1]]
			}
		}
		if t == "" {
			continue
		}
		if f := found[t]; len(f.Lines) < maxLogLines {
			f.Lines = append(f.Lines, l)
			found[t] = f
		}
	}
	return found, nil
}

func tail(path string, limit int64) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a file", path)
	}
	if st.Size() > limit {
		if _, err := f.Seek(-limit, io.SeekEnd); err != nil {
			return nil, err
		}
	}
	b, err := io.ReadAll(io.LimitReader(f, limit))
	if err != nil {
		return nil, err
	}
	return strings.Split(string(b), "\n"), nil
}
