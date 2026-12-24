//go:build !windows

package activity

import (
	"errors"
	"os"
	"os/exec"
)

// startNothing takes the program from a fixed place, not from a PATH.
func startNothing(arg string) error {
	for _, p := range []string{"/usr/bin/true", "/bin/true"} {
		if _, err := os.Stat(p); err == nil {
			return exec.Command(p, arg).Run()
		}
	}
	return errors.New("this machine has no program true")
}

func ownProgram() (string, error) { return "/proc/self/exe", nil }
