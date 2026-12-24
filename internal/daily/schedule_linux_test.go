package daily

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// What root starts every day must not be replaceable by another account.
func TestOnlyRoot(t *testing.T) {
	if err := onlyRoot("/bin/sh"); err != nil {
		t.Error(err)
	}
	dir := filepath.Join(t.TempDir(), "open")
	program := filepath.Join(dir, "provefire")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(program, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o777); err != nil {
		t.Fatal(err)
	}
	if err := onlyRoot(program); err == nil || !strings.Contains(err.Error(), "another account") {
		t.Errorf("%v", err)
	}
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(program, link); err != nil {
		t.Fatal(err)
	}
	if err := onlyRoot(link); err == nil {
		t.Error("a link hides the open folder")
	}
}

func TestWordsForSystemd(t *testing.T) {
	for _, s := range []string{`/a b/suite.yaml`, `/50%/$HOME/"x"/suite.yaml`, `/back\slash/suite.yaml`} {
		w := word(s)
		if got := unword(w[1 : len(w)-1]); got != s {
			t.Errorf("%s became %s", s, got)
		}
	}
	if w := word("/50%/$HOME"); w != `"/50%%/$$HOME"` {
		t.Error(w)
	}
}
