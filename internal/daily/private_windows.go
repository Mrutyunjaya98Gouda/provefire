package daily

import (
	"io/fs"
	"syscall"

	"github.com/Mrutyunjaya98Gouda/provefire/internal/agent"
)

// private: Go does not show who may read a file on Windows. protect takes care
// of it when the file is made.
func private(fs.FileInfo) bool { return true }

// protect leaves a file to this account alone. It would have the rights of its
// folder otherwise, and in a new folder on drive C every account can read.
func protect(path string) error {
	t, err := syscall.OpenCurrentProcessToken()
	if err != nil {
		return err
	}
	defer t.Close()
	u, err := t.GetTokenUser()
	if err != nil {
		return err
	}
	sid, err := u.User.Sid.String()
	if err != nil {
		return err
	}
	_, err = command(agent.SystemProgram("icacls.exe"), path, "/inheritance:r", "/grant:r", "*"+sid+":F")
	return err
}
