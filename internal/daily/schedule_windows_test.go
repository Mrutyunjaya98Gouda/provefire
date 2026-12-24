package daily

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The real task scheduler is used, because its answers are what matters. The
// planned program does not exist, and the task is removed at once.
func TestPlanOnWindows(t *testing.T) {
	if os.Getenv("CI") == "" {
		t.Skip("this changes the planned tasks of the account")
	}
	// A program that somebody put first in the PATH must not be asked.
	wrong := t.TempDir()
	if err := os.WriteFile(filepath.Join(wrong, "schtasks.exe"), []byte("not a program"), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", wrong)
	suite := filepath.Join(t.TempDir(), "a b & c", "suite.yaml")
	t.Cleanup(func() { _ = Off() })
	if err := Set(`C:\no such folder\provefire.exe`, suite, "03:05"); err != nil {
		t.Fatal(err)
	}
	if p, err := Look(); err != nil || !p.On || p.At != "03:05" || p.Suite != suite {
		t.Errorf("%+v %v", p, err)
	}
	b, err := exec.Command(schtasks(), "/Query", "/XML", "/TN", taskName).Output()
	for _, want := range []string{"<StartWhenAvailable>true<", "<DisallowStartIfOnBatteries>false<"} {
		if !strings.Contains(string(b), want) {
			t.Errorf("no %s in %s %v", want, b, err)
		}
	}
	if err := Set(`C:\no such folder\provefire.exe`, filepath.Join(t.TempDir(), "J\u00f6rg", "suite.yaml"), "03:06"); err != nil {
		t.Fatal(err)
	}
	if p, err := Look(); err != nil || p.At != "03:06" {
		t.Errorf("%+v %v", p, err)
	}
	if err := Off(); err != nil {
		t.Fatal(err)
	}
	if p, err := Look(); err != nil || p.At != "" {
		t.Errorf("%+v %v", p, err)
	}
}
