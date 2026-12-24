package activity

import (
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
)

// startNothing lets cmd.exe read a remark. The agent has set ComSpec, not the
// person who started it.
func startNothing(arg string) error {
	cmd := exec.Command(os.Getenv("ComSpec"))
	cmd.SysProcAttr = &syscall.SysProcAttr{CmdLine: "cmd.exe /d /c rem " + arg}
	return cmd.Run()
}

// ownProgram is a copy in the workspace. Sysmon's event about a connection names
// neither the command line nor the working folder, only the path of the program,
// so the token must be in that.
func ownProgram() (string, error) {
	self, err := os.Executable()
	if err != nil {
		return "", err
	}
	in, err := os.Open(self)
	if err != nil {
		return "", err
	}
	defer in.Close()
	to, err := filepath.Abs("connect.exe")
	if err != nil {
		return "", err
	}
	out, err := os.OpenFile(to, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o700)
	if err != nil {
		return "", err
	}
	_, err = io.Copy(out, in)
	return to, errors.Join(err, out.Close())
}
