package daily

import (
	"errors"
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

// What the suite names decides about root's daily work as much as the suite.
func TestRootsFilesAreAllChecked(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("it needs root")
	}
	base, err := os.MkdirTemp("/root", "provefire-test-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(base) })
	put := func(name string) string {
		p := filepath.Join(base, name)
		if err := errors.Join(os.MkdirAll(filepath.Dir(p), 0o700), os.WriteFile(p, []byte("schema: 1\nscope: scope.yaml\ndrills: [drills]\ntargets: [{name: a}]\nsiem: {files: {alerts: {file: x}}}\nchecks: [{drill: d, rule: r}]\n"), 0o600)); err != nil {
			t.Fatal(err)
		}
		return p
	}
	suite, scope, one := put("suite.yaml"), put("scope.yaml"), put("drills/one.yaml")
	if _, got, err := forRoot("/bin/sh", suite); err != nil || got != suite {
		t.Fatal(got, err)
	}
	for _, p := range []string{scope, one} {
		if err := os.Chown(p, 65534, -1); err != nil {
			t.Fatal(err)
		}
		if _, _, err := forRoot("/bin/sh", suite); err == nil || !strings.Contains(err.Error(), p) {
			t.Errorf("another account owns %s: %v", p, err)
		}
		_ = os.Chown(p, 0, -1)
	}
	// Somebody else's link could lead to another suite tomorrow.
	theirs := t.TempDir()
	if err := os.Chown(theirs, 65534, -1); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(theirs, "suite.yaml")
	if err := os.Symlink(suite, link); err != nil {
		t.Fatal(err)
	}
	if _, got, err := forRoot("/bin/sh", link); err != nil || got != suite {
		t.Errorf("the plan names the link: %s %v", got, err)
	}
	// In a folder like /tmp anybody could put the passwords file there first.
	if err := os.Chmod(base, 0o777|os.ModeSticky); err != nil {
		t.Fatal(err)
	}
	if _, _, err := forRoot("/bin/sh", suite); err == nil {
		t.Error("a folder for everybody was accepted")
	}
}
