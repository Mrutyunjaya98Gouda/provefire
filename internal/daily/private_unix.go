//go:build !windows

package daily

import (
	"io/fs"
	"os"
	"syscall"
)

func private(st fs.FileInfo) bool {
	sys, ok := st.Sys().(*syscall.Stat_t)
	return ok && int(sys.Uid) == os.Getuid() && st.Mode().Perm()&0o077 == 0
}

// protect has nothing to do: a new temporary file is for this account only.
func protect(string) error { return nil }
