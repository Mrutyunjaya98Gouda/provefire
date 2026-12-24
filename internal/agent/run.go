package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/Mrutyunjaya98Gouda/provefire/internal/drill"
)

// TokenPattern is what a token looks like: one word without punctuation, so
// that a search engine keeps it whole.
var TokenPattern = regexp.MustCompile(`^pf[0-9a-f]{16}$`)

const (
	defaultTimeout = 30 * time.Second
	tokenEnv       = "PROVEFIRE_TOKEN"
)

// Runner performs attempts below one private folder.
type Runner struct {
	// Base holds the workspaces, Journal the notes for a cleanup after a crash.
	Base, Journal string
}

// NewRunner prepares the private folders of this user.
func NewRunner(root string) (*Runner, error) {
	uid := os.Getuid()
	r := &Runner{
		Base:    filepath.Join(root, "tmp", fmt.Sprintf("provefire-%d", uid)),
		Journal: filepath.Join(root, "var", "tmp", fmt.Sprintf("provefire-%d", uid)),
	}
	for _, dir := range []string{r.Base, r.Journal} {
		if err := privateDir(dir, uid); err != nil {
			return nil, err
		}
	}
	return r, nil
}

// privateDir makes a folder that only this user can use. In /tmp another user
// could have made it first, or put a link there, so the result is checked.
func privateDir(dir string, uid int) error {
	if err := os.Mkdir(dir, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
		return err
	}
	st, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	sys, ok := st.Sys().(*syscall.Stat_t)
	if !st.IsDir() || !ok || int(sys.Uid) != uid || st.Mode().Perm() != 0o700 {
		return fmt.Errorf("%s exists and is not a private folder of this user. Remove it first", dir)
	}
	return nil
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
	d, err := os.Open(r.Journal)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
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
	if d.NeedsRoot && os.Getuid() != 0 {
		res.Outcome, res.Reason = Skipped, "needs root"
		return res
	}
	for _, p := range v.Requires {
		if _, err := exec.LookPath(p); err != nil {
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
	defer func() { res.Cleanup = r.clean(n) }()

	if err := prepare(v, work, token); err != nil {
		res.Reason = "prepare: " + err.Error()
		return res
	}
	r.start(ctx, &res, v, work, token)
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

func (r *Runner) start(ctx context.Context, res *Result, v drill.Variant, work, token string) {
	limit := time.Duration(v.Timeout)
	if limit == 0 {
		limit = defaultTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	var out counter
	cmd := exec.CommandContext(ctx, res.Command[0], res.Command[1:]...)
	cmd.Dir = work
	cmd.Env = append([]string{
		"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
		"HOME=" + filepath.Join(work, "home"), "LANG=C.UTF-8", tokenEnv + "=" + token,
	}, drill.Expand(v.Env, work, token)...)
	cmd.Stdout, cmd.Stderr = &out, &out
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	cmd.WaitDelay = time.Second // a background child may keep the pipe open

	res.Started = time.Now().UTC()
	err := cmd.Start()
	if err == nil {
		res.PID = cmd.Process.Pid
		err = cmd.Wait()
	}
	res.Finished = time.Now().UTC()
	res.Printed = out.n.Load()
	if cmd.ProcessState != nil {
		res.Exit = cmd.ProcessState.ExitCode()
	}
	var exit *exec.ExitError
	switch {
	case ctx.Err() != nil:
		res.Outcome, res.Reason = Failed, "stopped after "+limit.String()
		if errors.Is(ctx.Err(), context.Canceled) {
			res.Reason = "cancelled"
		}
	case err == nil || errors.Is(err, exec.ErrWaitDelay):
		res.Outcome = Ran
	case errors.As(err, &exit):
		ws, _ := exit.Sys().(syscall.WaitStatus)
		switch {
		case ws.Signaled() && ws.Signal() == syscall.SIGKILL:
			res.Outcome, res.Reason = Blocked, "something killed it (SIGKILL)"
		case ws.Signaled():
			res.Outcome, res.Reason = Failed, "ended by signal "+ws.Signal().String()
		case res.Exit == 126 || res.Exit == 127:
			// The shell's codes for "cannot execute" and "not found".
			res.Outcome, res.Reason = Failed, "the shell could not run the command"
			if res.Exit == 126 {
				res.Outcome, res.Reason = Blocked, "the system refused to run the command"
			}
		case v.Exit == "any":
			res.Outcome = Ran
		default:
			res.Outcome, res.Reason = Failed, fmt.Sprintf("ended with code %d", res.Exit)
		}
	case errors.Is(err, fs.ErrPermission):
		res.Outcome, res.Reason = Blocked, "the system refused to start it: "+err.Error()
	default:
		res.Outcome, res.Reason = Failed, err.Error()
	}
}

// clean removes everything that belongs to one attempt and then looks again.
func (r *Runner) clean(n note) Cleanup {
	c := Cleanup{Token: n.Token}
	for range 20 {
		pids, sure := processesWith(n.Token)
		if len(pids) == 0 && sure {
			break
		}
		for _, pid := range pids {
			_ = syscall.Kill(pid, syscall.SIGKILL)
		}
		time.Sleep(25 * time.Millisecond)
	}
	for _, p := range n.Creates {
		// The journal is only a file, so its content is checked like any input.
		if drill.CheckCreate(p, n.Token) != nil {
			c.Left = append(c.Left, "journal names "+p+", which no drill may create")
			continue
		}
		_ = os.Remove(p)
	}
	work := filepath.Join(r.Base, n.Token)
	_ = filepath.WalkDir(work, func(p string, e fs.DirEntry, err error) error {
		if err == nil && e.IsDir() {
			_ = os.Chmod(p, 0o700) // a drill can take away its own permissions
		}
		return nil
	})
	_ = os.RemoveAll(work)

	for _, p := range append([]string{work}, n.Creates...) {
		if _, err := os.Lstat(p); !errors.Is(err, fs.ErrNotExist) {
			c.Left = append(c.Left, "file "+p)
		}
	}
	left, _ := processesWith(n.Token)
	for _, pid := range left {
		c.Left = append(c.Left, "process "+strconv.Itoa(pid))
	}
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
		out = append(out, r.clean(n))
	}
	return out, nil
}

// startTime identifies a process beyond its number, which the kernel reuses.
func startTime(pid int) string {
	b, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		return ""
	}
	// The name in brackets can contain spaces and brackets.
	_, rest, ok := strings.Cut(string(b[strings.LastIndexByte(string(b), ')')+1:]), " ")
	fields := strings.Fields(rest)
	if !ok || len(fields) < 20 {
		return ""
	}
	return fields[19]
}

// processesWith finds processes that inherited the token. It is not sure if one
// was just starting another program, because such a process shows no environment
// for a moment.
func processesWith(token string) (pids []int, sure bool) {
	want := tokenEnv + "=" + token
	seen := map[string]bool{}
	sure = true
	// A process can end after leaving a child that is not in the list. So the
	// list is read again until it has nothing new.
	for range 20 {
		entries, err := os.ReadDir("/proc")
		if err != nil {
			return pids, false
		}
		news := false
		for _, e := range entries {
			pid, err := strconv.Atoi(e.Name())
			if err != nil || pid == os.Getpid() || seen[e.Name()] {
				continue
			}
			seen[e.Name()], news = true, true
			dir := "/proc/" + e.Name()
			env, err := os.ReadFile(dir + "/environ")
			if err != nil { // ended, a kernel thread, or of another user
				continue
			}
			if len(env) == 0 && startsProgram(dir) {
				sure = false
			}
			if slices.Contains(strings.Split(string(env), "\x00"), want) {
				pids = append(pids, pid)
			}
		}
		if !news {
			return pids, sure
		}
	}
	return pids, false
}

// startsProgram tells a process in the middle of execve from a kernel thread, a
// dead process and one that really has an empty environment.
func startsProgram(dir string) bool {
	if _, err := os.Readlink(dir + "/exe"); err != nil {
		return false
	}
	stat, err := os.ReadFile(dir + "/stat")
	if err != nil {
		return true
	}
	// The name in parentheses can hold anything. Fields 50 and 51 are the start
	// and the end of the environment. The kernel sets the end last, and if they
	// differ now, the program started after the environment was read.
	f := strings.Fields(string(stat[bytes.LastIndexByte(stat, ')')+1:]))
	return len(f) < 49 || f[48] == "0" || f[47] != f[48]
}
