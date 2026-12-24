//go:build linux

package agent

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/Mrutyunjaya98Gouda/provefire/internal/drill"
)

// small mounts a file system with little room. That needs root, which the
// second test job in CI has.
func small(t *testing.T, dir string) {
	t.Helper()
	if os.Getuid() != 0 {
		t.Skip("needs root to mount a small disk")
	}
	if err := syscall.Mount("tmpfs", dir, "tmpfs", 0, "size=64k"); err != nil {
		t.Skipf("cannot mount here: %v", err)
	}
	t.Cleanup(func() { _ = syscall.Unmount(dir, syscall.MNT_DETACH) })
}

func fill(t *testing.T, dir string) {
	t.Helper()
	f, err := os.Create(filepath.Join(dir, "fill"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	for {
		if _, err := f.Write(make([]byte, 4096)); err != nil {
			return
		}
	}
}

func TestFullDiskForTheJournal(t *testing.T) {
	r := runner(t)
	small(t, r.Journal)
	fill(t, r.Journal)
	res := r.Run(context.Background(), tok, &drill.Drill{}, drill.Variant{Run: []string{"touch", "marker"}})
	if res.Outcome != Failed || !strings.Contains(res.Reason, "nothing ran") || res.PID != 0 {
		t.Errorf("%+v", res)
	}
	if e, _ := os.ReadDir(r.Journal); len(e) != 1 {
		t.Errorf("a half journal is left: %v", e)
	}
}

func TestFullDiskForTheDrill(t *testing.T) {
	r := runner(t)
	small(t, r.Base)
	v := drill.Variant{Run: []string{"sh", "-c", "head -c 1000000 /dev/zero > big"}}
	res := r.Run(context.Background(), tok, &drill.Drill{}, v)
	if res.Outcome != Failed || !res.Cleanup.OK {
		t.Errorf("%+v", res)
	}
	empty(t, r)
}
