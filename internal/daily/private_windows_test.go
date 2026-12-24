package daily

import (
	"os/exec"
	"strings"
	"testing"

	"github.com/Mrutyunjaya98Gouda/provefire/internal/agent"
)

// A new folder can be open to every account. The passwords in it must not be.
func TestSecretsAreForThisAccountOnWindows(t *testing.T) {
	dir := t.TempDir()
	icacls := agent.SystemProgram("icacls.exe")
	if out, err := exec.Command(icacls, dir, "/grant", "*S-1-1-0:(OI)(CI)R").CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	if err := (Secrets{"K": {Value: "v", For: "a"}}).Save(dir); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command(icacls, secretsPath(dir)).CombinedOutput()
	if err != nil || strings.Count(string(out), ":(") != 1 || !strings.Contains(string(out), ":(F)") {
		t.Errorf("%v %s", err, out)
	}
	if s, err := LoadSecrets(dir); err != nil || s["K"].Value != "v" {
		t.Errorf("%v %v", s, err)
	}
}
