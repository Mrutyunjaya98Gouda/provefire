package agent

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/Mrutyunjaya98Gouda/provefire/internal/drill"
)

var (
	windowsDir, systemDir = ownFolders()
	// drillPath is the PATH of every drill, whoever started the agent.
	drillPath = strings.Join([]string{systemDir, windowsDir, filepath.Join(systemDir, "Wbem"), filepath.Join(systemDir, "WindowsPowerShell", "v1.0")}, ";")
)

// needsRoot is the reason why a drill was skipped.
const needsRoot = "needs an administrator"

// itself is the program name in the drills of ProveFire's own activities.
const itself = "provefire.exe"

// NewRunner prepares the private folders of this user. They are in the profile,
// where other accounts without special rights have no access.
func NewRunner(root string) (*Runner, error) {
	if root == "/" {
		home, err := profile()
		if err != nil {
			return nil, fmt.Errorf("the folder of this account was not found: %w", err)
		}
		root = filepath.Join(home, "AppData", "Local")
	}
	r := &Runner{Base: filepath.Join(root, "ProveFire", "Work"), Journal: filepath.Join(root, "ProveFire", "Journal")}
	for _, dir := range []string{root, filepath.Dir(r.Base), r.Base, r.Journal} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, err
		}
		// A link could lead the cleanup into another folder.
		if st, err := os.Lstat(dir); err != nil {
			return nil, err
		} else if !st.IsDir() {
			return nil, fmt.Errorf("%s is not a plain folder. Remove it first", dir)
		}
	}
	return r, nil
}

// syncDir does nothing: Windows has no such call for a folder, and NTFS keeps a
// journal of names itself.
func syncDir(string) error { return nil }

// removeAll tries for a while, because a virus scanner can hold a new file.
func removeAll(dir string) {
	for range 40 {
		if os.RemoveAll(dir) == nil {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// environment is what a drill gets. The folders for its own data are inside the
// workspace.
func environment(work, token string) []string {
	home := filepath.Join(work, "home")
	env := []string{
		"PATH=" + drillPath, "PATHEXT=.COM;.EXE;.BAT;.CMD", "SystemRoot=" + windowsDir, "windir=" + windowsDir,
		"SystemDrive=" + filepath.VolumeName(windowsDir), "ComSpec=" + filepath.Join(systemDir, "cmd.exe"),
		"USERPROFILE=" + home, "LOCALAPPDATA=" + home, "APPDATA=" + home, "TEMP=" + home, "TMP=" + home,
		TokenEnv + "=" + token,
	}
	for _, n := range []string{"COMPUTERNAME", "USERNAME", "USERDOMAIN", "OS", "PROCESSOR_ARCHITECTURE", "NUMBER_OF_PROCESSORS", "ProgramData", "ProgramFiles", "ProgramFiles(x86)", "ProgramW6432", "CommonProgramFiles", "ALLUSERSPROFILE", "PUBLIC"} {
		if v, ok := os.LookupEnv(n); ok {
			env = append(env, n+"="+v)
		}
	}
	return env
}

// output counts bytes and forgets them. It only notes whether PowerShell said
// that a virus scanner refused the command, because its exit code does not tell.
type output struct {
	counter
	tail    []byte
	refused bool
}

var refusedByScanner = []byte("ScriptContainedMaliciousContent")

func (o *output) Write(p []byte) (int, error) {
	o.tail = append(o.tail, p...)
	o.refused = o.refused || bytes.Contains(o.tail, refusedByScanner)
	o.tail = append([]byte(nil), o.tail[max(0, len(o.tail)-len(refusedByScanner)):]...)
	return o.counter.Write(p)
}

// Codes of Windows for programs that were not allowed to start.
var refusals = map[int]string{
	225:  "a virus scanner refused it",
	226:  "a virus scanner removed it",
	1260: "a rule of this computer forbids the program",
	4551: "the application control of this computer forbids the program",
}

func refusal(err error) string {
	var code syscall.Errno
	if errors.As(err, &code) {
		return refusals[int(code)]
	}
	return ""
}

func start(ctx context.Context, res *Result, f *family, v drill.Variant, work, token string) {
	limit := time.Duration(v.Timeout)
	if limit == 0 {
		limit = DefaultTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	program, err := findProgram(res.Command[0], drillPath)
	if err != nil {
		res.Reason = err.Error()
		return
	}
	var out output
	cmd := exec.CommandContext(ctx, program, res.Command[1:]...)
	cmd.Dir, cmd.Env = work, append(environment(work, token), drill.Expand(v.Env, work, token)...)
	cmd.Stdout, cmd.Stderr = &out, &out
	// It begins to run only after it is in the job.
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: createSuspended | createNoWindow}
	if a := res.Command; len(a) == 3 && strings.EqualFold(filepath.Base(program), "cmd.exe") && strings.EqualFold(a[1], "/c") {
		// cmd.exe reads its line in its own way, so nothing is quoted.
		cmd.SysProcAttr.CmdLine = "cmd.exe /c " + a[2]
	}
	cmd.Cancel = f.kill
	cmd.WaitDelay = time.Second // a background child may keep the pipe open

	res.Started = time.Now().UTC()
	err = cmd.Start()
	if err == nil {
		res.PID = cmd.Process.Pid
		if err = f.adopt(cmd.Process); err != nil {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
			res.Reason = "nothing ran, because the program could not be kept together with its children: " + err.Error()
			return
		}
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
	case out.refused:
		res.Outcome, res.Reason = Blocked, "a virus scanner refused the command in PowerShell"
	case err == nil || errors.Is(err, exec.ErrWaitDelay):
		res.Outcome = Ran
	case errors.As(err, &exit):
		switch {
		case refusals[res.Exit] != "":
			res.Outcome, res.Reason = Blocked, refusals[res.Exit]
		case res.Exit == 9009:
			res.Outcome, res.Reason = Failed, "the command was not found"
		case v.Exit == "any":
			res.Outcome = Ran
		default:
			res.Outcome, res.Reason = Failed, fmt.Sprintf("ended with code %d", res.Exit)
		}
	case refusal(err) != "":
		res.Outcome, res.Reason = Blocked, refusal(err)
	case errors.Is(err, fs.ErrPermission):
		res.Outcome, res.Reason = Blocked, "the system refused to start it: "+err.Error()
	default:
		res.Outcome, res.Reason = Failed, err.Error()
	}
}

// findProgram looks a program up in the PATH of the drill. The PATH of the agent
// belongs to whoever started it and could name another program.
func findProgram(name, path string) (string, error) {
	if name == itself {
		return os.Executable()
	}
	if strings.ContainsAny(name, `/\:`) {
		return name, nil
	}
	for _, dir := range filepath.SplitList(path) {
		for _, ext := range []string{"", ".exe", ".com"} {
			p := filepath.Join(dir, name+ext)
			if st, err := os.Stat(p); err == nil && st.Mode().IsRegular() && filepath.Ext(p) != "" {
				return p, nil
			}
		}
	}
	return "", fmt.Errorf("the program %s is not in %s", name, path)
}
