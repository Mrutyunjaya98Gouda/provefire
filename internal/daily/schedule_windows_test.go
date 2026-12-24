package daily

import (
	"os"
	"path/filepath"
	"testing"
)

// The real task scheduler is used, because its answers are what matters. The
// planned program does not exist, and the task is removed at once.
func TestPlanOnWindows(t *testing.T) {
	if os.Getenv("CI") == "" {
		t.Skip("this changes the planned tasks of the account")
	}
	suite := filepath.Join(t.TempDir(), "a b & c", "suite.yaml")
	t.Cleanup(func() { _ = Off() })
	if err := Set(`C:\no such folder\provefire.exe`, suite, "03:05"); err != nil {
		t.Fatal(err)
	}
	if p, err := Look(); err != nil || !p.On || p.At != "03:05" || p.Suite != suite {
		t.Errorf("%+v %v", p, err)
	}
	if err := Off(); err != nil {
		t.Fatal(err)
	}
	if p, err := Look(); err != nil || p.At != "" {
		t.Errorf("%+v %v", p, err)
	}
}
