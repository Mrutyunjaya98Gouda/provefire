package agent

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/Mrutyunjaya98Gouda/provefire/internal/drill"
)

const (
	// drillPath is the PATH of every drill, whoever started the agent.
	drillPath = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
)

// NewRunner prepares the private folders of this user. From then on this process
// becomes the parent of every orphan among its descendants.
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
	if err := adoptOrphans(); err != nil {
		return nil, err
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

// needsRoot is the reason why a drill was skipped.
const needsRoot = "needs root"

func privileged() bool { return os.Getuid() == 0 }

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

func removeAll(dir string) { _ = os.RemoveAll(dir) }

func machineID() string {
	id, _ := os.ReadFile("/etc/machine-id")
	return strings.TrimSpace(string(id))
}

// family tells the programs of an attempt from others: before holds the
// children that this process had already.
type family struct{ before map[int]bool }

func newFamily() (*family, error) { return &family{children()}, nil }

// end kills all programs of an attempt and names those that are left.
func (f *family) end(token, work string) []string {
	var before map[int]bool
	if f != nil {
		before = f.before
	}
	var pids []int
	for range 20 {
		var sure bool
		if pids, sure = processesOf(token, work, before); len(pids) == 0 && sure {
			return nil
		}
		for _, pid := range pids {
			_ = syscall.Kill(pid, syscall.SIGKILL)
		}
		time.Sleep(25 * time.Millisecond)
	}
	if len(pids) == 0 {
		return []string{"perhaps a process: one kept starting programs and could not be identified"}
	}
	var left []string
	for _, pid := range pids {
		left = append(left, "process "+strconv.Itoa(pid))
	}
	return left
}

func start(ctx context.Context, res *Result, _ *family, v drill.Variant, work, token string) {
	limit := time.Duration(v.Timeout)
	if limit == 0 {
		limit = DefaultTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	var out counter
	env := append([]string{
		"PATH=" + drillPath,
		"HOME=" + filepath.Join(work, "home"), "LANG=C.UTF-8", TokenEnv + "=" + token,
	}, drill.Expand(v.Env, work, token)...)
	search := drillPath
	for _, e := range env {
		if p, ok := strings.CutPrefix(e, "PATH="); ok {
			search = p
		}
	}
	program, err := findProgram(res.Command[0], search)
	if err != nil {
		res.Reason = err.Error()
		return
	}
	cmd := exec.CommandContext(ctx, program, res.Command[1:]...)
	cmd.Args[0] = res.Command[0]
	cmd.Dir, cmd.Env = work, env
	cmd.Stdout, cmd.Stderr = &out, &out
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	cmd.WaitDelay = time.Second // a background child may keep the pipe open

	res.Started = time.Now().UTC()
	err = cmd.Start()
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

// findProgram looks a program up in the PATH of the drill. The PATH of the agent
// belongs to whoever started it and could name another program.
func findProgram(name, path string) (string, error) {
	if strings.Contains(name, "/") {
		return name, nil
	}
	for _, dir := range filepath.SplitList(path) {
		if !filepath.IsAbs(dir) {
			continue
		}
		if p, err := exec.LookPath(filepath.Join(dir, name)); err == nil {
			return p, nil
		}
	}
	return "", fmt.Errorf("the program %s is not in %s", name, path)
}
