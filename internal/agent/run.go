//go:build linux || windows

package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"time"

	"github.com/Mrutyunjaya98Gouda/provefire/internal/drill"
)

// Runner performs attempts below one private folder.
type Runner struct {
	// Base holds the workspaces, Journal the notes for a cleanup after a crash.
	Base, Journal string
}

// note is the journal entry of one attempt. It is written before anything is
// created and removed after the cleanup is checked.
type note struct {
	Token   string   `json:"token"`
	Work    string   `json:"work"`
	Creates []string `json:"creates"`
	// Agent is the process that owns the attempt, with its start time, so that
	// a second agent does not clean up under a running one.
	Agent      int    `json:"agent"`
	AgentStart string `json:"agent_start"`
}

func (r *Runner) notePath(token string) string {
	return filepath.Join(r.Journal, token+".json")
}

func (r *Runner) writeNote(n note) error {
	b, err := json.Marshal(n)
	if err != nil {
		return err
	}
	tmp := r.notePath(n.Token) + ".new"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(b)
	err = errors.Join(err, f.Sync(), f.Close())
	if err == nil {
		err = os.Rename(tmp, r.notePath(n.Token))
	}
	if err != nil {
		os.Remove(tmp)
		return err
	}
	return syncDir(r.Journal)
}

// Run performs one variant and cleans up, whatever happens.
func (r *Runner) Run(ctx context.Context, token string, d *drill.Drill, v drill.Variant) (res Result) {
	work := filepath.Join(r.Base, token)
	res = Result{Token: token, Outcome: Failed, Exit: -1, Command: drill.Expand(v.Run, work, token), Started: time.Now().UTC()}
	res.Cleanup = Cleanup{Token: token, OK: true}
	defer func() {
		if res.Finished.IsZero() {
			res.Finished = time.Now().UTC()
		}
		res.Took = drill.Duration(res.Finished.Sub(res.Started))
	}()
	if !TokenPattern.MatchString(token) {
		res.Reason = "the token is not valid"
		return res
	}
	if d.System() != runtime.GOOS {
		res.Outcome, res.Reason = Skipped, "it is for "+d.System()
		return res
	}
	if d.NeedsRoot && !privileged() {
		res.Outcome, res.Reason = Skipped, needsRoot
		return res
	}
	for _, p := range v.Requires {
		if _, err := findProgram(p, drillPath); err != nil {
			res.Outcome, res.Reason = Skipped, "the program "+p+" is not installed"
			return res
		}
	}
	creates := drill.Expand(v.Creates, work, token)
	for _, c := range creates {
		if err := drill.CheckCreate(c, token); err != nil {
			res.Reason = err.Error()
			return res
		}
		if _, err := os.Lstat(c); !errors.Is(err, fs.ErrNotExist) {
			res.Reason = c + " is already there, so it was left alone"
			return res
		}
		if _, err := os.Stat(filepath.Dir(c)); err != nil {
			res.Outcome, res.Reason = Skipped, "this machine has no "+filepath.Dir(c)
			return res
		}
	}
	if _, err := os.Lstat(work); !errors.Is(err, fs.ErrNotExist) {
		res.Reason = "the workspace is already there"
		return res
	}
	n := note{Token: token, Work: work, Creates: creates, Agent: os.Getpid(), AgentStart: startTime(os.Getpid())}
	if err := r.writeNote(n); err != nil {
		res.Reason = "nothing ran, because the cleanup journal could not be written: " + err.Error()
		return res
	}
	f, err := newFamily()
	defer func() { res.Cleanup = r.clean(n, f) }()
	if err != nil {
		res.Reason = "nothing ran, because its programs could not be kept together: " + err.Error()
		return res
	}

	if err := prepare(v, work, token); err != nil {
		res.Reason = "prepare: " + err.Error()
		return res
	}
	start(ctx, &res, f, v, work, token)
	return res
}

func prepare(v drill.Variant, work, token string) error {
	if err := os.MkdirAll(filepath.Join(work, "home"), 0o700); err != nil {
		return err
	}
	for _, op := range v.Prepare {
		op = drill.Expand(op, work, token)
		var err error
		switch op[0] {
		case "mkdir":
			err = os.MkdirAll(op[1], 0o700)
		case "write":
			err = os.WriteFile(op[1], []byte(op[2]), 0o600)
		case "copy":
			err = copyFile(op[1], op[2])
		default:
			err = fmt.Errorf("unknown action %q", op[0])
		}
		if err != nil {
			return err
		}
	}
	return nil
}

func copyFile(from, to string) error {
	in, err := os.Open(from)
	if err != nil {
		return err
	}
	defer in.Close()
	// 0700 on purpose: a copied program must not keep a setuid bit.
	out, err := os.OpenFile(to, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o700)
	if err != nil {
		return err
	}
	_, err = io.Copy(out, io.LimitReader(in, 256<<20))
	return errors.Join(err, out.Close())
}

// counter counts bytes and forgets them.
type counter struct{ n atomic.Int64 }

func (c *counter) Write(p []byte) (int, error) {
	c.n.Add(int64(len(p)))
	return len(p), nil
}

// clean removes everything that belongs to one attempt and then looks again.
// f knows the programs of the attempt. It is nil if the attempt belonged to
// another agent.
func (r *Runner) clean(n note, f *family) Cleanup {
	c := Cleanup{Token: n.Token}
	work := filepath.Join(r.Base, n.Token)
	running := f.end(n.Token, work)
	for _, p := range n.Creates {
		// The journal is only a file, so its content is checked like any input.
		if drill.CheckCreate(p, n.Token) != nil {
			c.Left = append(c.Left, "journal names "+p+", which no drill may create")
			continue
		}
		_ = os.Remove(p)
	}
	_ = filepath.WalkDir(work, func(p string, e fs.DirEntry, err error) error {
		if err == nil && e.IsDir() {
			_ = os.Chmod(p, 0o700) // a drill can take away its own permissions
		}
		return nil
	})
	removeAll(work)

	for _, p := range append([]string{work}, n.Creates...) {
		if _, err := os.Lstat(p); !errors.Is(err, fs.ErrNotExist) {
			c.Left = append(c.Left, "file "+p)
		}
	}
	c.Left = append(c.Left, running...)
	c.OK = len(c.Left) == 0
	if c.OK {
		if err := os.Remove(r.notePath(n.Token)); err != nil {
			c.OK, c.Left = false, []string{"journal " + err.Error()}
		}
	}
	return c
}

// Recover cleans up after agents that did not finish. Attempts of an agent that
// is still running are left alone.
func (r *Runner) Recover() ([]Cleanup, error) {
	names, err := filepath.Glob(filepath.Join(r.Journal, "*.json*"))
	if err != nil {
		return nil, err
	}
	var out []Cleanup
	for _, name := range names {
		token := strings.TrimSuffix(strings.TrimSuffix(filepath.Base(name), ".new"), ".json")
		if !TokenPattern.MatchString(token) {
			continue
		}
		if strings.HasSuffix(name, ".new") {
			// Nothing was created yet: the note is written first. A running
			// agent holds it only for an instant.
			if st, err := os.Lstat(name); err == nil && time.Since(st.ModTime()) > time.Minute {
				_ = os.Remove(name)
			}
			continue
		}
		var n note
		b, err := os.ReadFile(name)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil || json.Unmarshal(b, &n) != nil || n.Token != token {
			out = append(out, Cleanup{Token: token, Left: []string{"journal " + name + " cannot be read"}})
			continue
		}
		if n.AgentStart != "" && startTime(n.Agent) == n.AgentStart {
			continue
		}
		out = append(out, r.clean(n, nil))
	}
	return out, nil
}
