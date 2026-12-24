package daily

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"

	"github.com/Mrutyunjaya98Gouda/provefire/internal/check"
	"github.com/Mrutyunjaya98Gouda/provefire/internal/report"
)

// The start is planned with a timer of systemd: of the computer for root, of the
// account for everybody else.

func unitFolder() (string, error) {
	if os.Getuid() == 0 {
		return "/etc/systemd/system", nil
	}
	dir, err := os.UserConfigDir()
	return filepath.Join(dir, "systemd", "user"), err
}

func systemctl(args ...string) (string, error) {
	if os.Getuid() != 0 {
		args = append([]string{"--user"}, args...)
	}
	return command("systemctl", args...)
}

// word writes a path so that systemd reads exactly it: in quotes, without its
// placeholders and variables.
func word(s string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`, "%", "%%", "$", "$$").Replace(s) + `"`
}

func unword(s string) string {
	return strings.NewReplacer(`\\`, `\`, `\"`, `"`, "%%", "%", "$$", "$").Replace(s)
}

// Set plans the check for each day.
func Set(program, suite, at string) error {
	if err := checkPlan(at, program, suite); err != nil {
		return err
	}
	if os.Getuid() == 0 {
		// Otherwise another account could decide what root starts every day.
		var err error
		if program, suite, err = forRoot(program, suite); err != nil {
			return err
		}
	}
	dir, err := unitFolder()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	service := "# Written by ProveFire. Remove it with: provefire schedule --off SUITE\n[Unit]\nDescription=ProveFire daily check\nWants=network-online.target\nAfter=network-online.target\n\n" +
		// Code 1 means that an alarm does not work, which is an answer.
		"[Service]\nType=oneshot\nExecStart=" + word(program) + " daily " + word(suite) + "\nSuccessExitStatus=1\nTimeoutStartSec=6h\nUMask=0077\n"
	timer := "# Written by ProveFire.\n[Unit]\nDescription=ProveFire daily check\n\n[Timer]\nOnCalendar=*-*-* " + at + ":00\n# After a start that was missed because the computer was off.\nPersistent=true\n\n[Install]\nWantedBy=timers.target\n"
	for name, text := range map[string]string{unitName + ".service": service, unitName + ".timer": timer} {
		p := filepath.Join(dir, name)
		if err := report.WriteFile(p, func(w io.Writer) error { _, err := io.WriteString(w, text); return err }); err != nil {
			return err
		}
	}
	if _, err := systemctl("daemon-reload"); err != nil {
		return errors.Join(fmt.Errorf("%w: %w", ErrNoPlan, err), remove(dir))
	}
	if _, err := systemctl("enable", unitName+".timer"); err != nil {
		return errors.Join(err, Off())
	}
	// A new time only counts after a restart.
	if _, err := systemctl("restart", unitName+".timer"); err != nil {
		return errors.Join(err, Off())
	}
	return nil
}

func remove(dir string) error {
	var errs []error
	for _, x := range []string{".timer", ".service"} {
		if err := os.Remove(filepath.Join(dir, unitName+x)); !errors.Is(err, fs.ErrNotExist) {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// Off takes the plan back.
func Off() error {
	dir, err := unitFolder()
	if err != nil {
		return err
	}
	if _, err := os.Lstat(filepath.Join(dir, unitName+".timer")); errors.Is(err, fs.ErrNotExist) {
		return remove(dir)
	}
	_, stopErr := systemctl("disable", "--now", unitName+".timer")
	if err := remove(dir); err != nil {
		return errors.Join(stopErr, err)
	}
	_, err = systemctl("daemon-reload")
	return errors.Join(stopErr, err)
}

var (
	atLine    = regexp.MustCompile(`(?m)^OnCalendar=\*-\*-\* ([0-9]{2}:[0-9]{2}):00$`)
	suiteLine = regexp.MustCompile(`(?m)^ExecStart=.* daily "(.*)"$`)
)

// Look says what is planned now.
func Look() (Plan, error) {
	dir, err := unitFolder()
	if err != nil {
		return Plan{}, err
	}
	timer, err := os.ReadFile(filepath.Join(dir, unitName+".timer"))
	if errors.Is(err, fs.ErrNotExist) {
		return Plan{}, nil
	}
	if err != nil {
		return Plan{}, err
	}
	service, err := os.ReadFile(filepath.Join(dir, unitName+".service"))
	if err != nil {
		return Plan{}, err
	}
	at, suite := atLine.FindSubmatch(timer), suiteLine.FindSubmatch(service)
	if at == nil || suite == nil {
		return Plan{}, fmt.Errorf("%s was changed by hand, so ProveFire does not understand it", filepath.Join(dir, unitName+".timer"))
	}
	p := Plan{At: string(at[1]), Suite: unword(string(suite[1]))}
	if state, err := systemctl("is-active", unitName+".timer"); err != nil {
		p.Note = "The plan is there, but the system does not follow it: " + state
		return p, nil
	}
	p.On = true
	if os.Getuid() != 0 {
		if u, err := user.Current(); err == nil {
			if state, err := command("loginctl", "show-user", u.Username, "--property=Linger", "--value"); err != nil || state != "yes" {
				p.Note = "It only runs while " + u.Username + " is signed in. To change that: sudo loginctl enable-linger " + u.Username
			}
		}
	}
	return p, nil
}

// forRoot checks everything that decides what root would do every day: the
// program, the suite and the files that it names. It returns the real paths,
// because somebody could turn a link to another place later.
func forRoot(program, suite string) (string, string, error) {
	program, err := filepath.EvalSymlinks(program)
	if err != nil {
		return "", "", err
	}
	if suite, err = filepath.EvalSymlinks(suite); err != nil {
		return "", "", err
	}
	su, err := check.LoadSuite(suite)
	if err != nil {
		return "", "", err
	}
	// The passwords and what was told lie next to the suite. In a folder such as
	// /tmp others could put theirs there first.
	if st, err := os.Stat(filepath.Dir(suite)); err != nil {
		return "", "", err
	} else if st.Mode().Perm()&0o022 != 0 {
		return "", "", errors.New("another account could put files into " + filepath.Dir(suite) + ", so root must not work with it every day")
	}
	paths := []string{program, suite, su.Scope}
	for _, d := range su.Drills {
		err := filepath.WalkDir(d, func(p string, _ fs.DirEntry, err error) error {
			paths = append(paths, p)
			return err
		})
		if err != nil {
			return "", "", err
		}
	}
	for _, t := range su.Targets {
		if len(t.Agent) > 0 && filepath.IsAbs(t.Agent[0]) {
			paths = append(paths, t.Agent[0])
		}
	}
	for _, p := range paths {
		if err := onlyRoot(p); err != nil {
			return "", "", err
		}
	}
	return program, suite, nil
}

// onlyRoot fails if another account could replace a file.
func onlyRoot(path string) error {
	// A link on the way counts too, or somebody could turn it later.
	if err := rootsAlone(filepath.Dir(path)); err != nil {
		return err
	}
	path, err := filepath.EvalSymlinks(path)
	if err != nil {
		return err
	}
	return rootsAlone(path)
}

func rootsAlone(path string) error {
	for p := path; ; p = filepath.Dir(p) {
		st, err := os.Lstat(p)
		if err != nil {
			return err
		}
		sys, ok := st.Sys().(*syscall.Stat_t)
		sticky := st.IsDir() && st.Mode()&os.ModeSticky != 0
		if !ok || sys.Uid != 0 || st.Mode().Perm()&0o022 != 0 && !sticky && st.Mode()&os.ModeSymlink == 0 {
			return errors.New("another account could change " + p + " (owner " + strconv.Itoa(int(sys.Uid)) + "), so root must not start it every day. Install ProveFire in a folder of root, or plan the check as another user")
		}
		if p == filepath.Dir(p) {
			return nil
		}
	}
}
