package atomic

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Mrutyunjaya98Gouda/provefire/internal/drill"
)

const guid = "00000000-0000-4000-8000-000000000001"

// A made-up test in the format of the library. It is not an attack.
const example = `attack_technique: T1059
atomic_tests:
- name: "Placeholder: say hello"
  auto_generated_guid: ` + guid + `
  description: |
    Prints a word.
  supported_platforms: [linux]
  input_arguments:
    word: {type: string, default: hello}
  executor:
    name: sh
    command: |
      echo #{word}
`

func library(t *testing.T, text string) string {
	t.Helper()
	dir := t.TempDir()
	_ = os.Mkdir(filepath.Join(dir, "T1059"), 0o700)
	if err := os.WriteFile(filepath.Join(dir, "T1059", "T1059.yaml"), []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestConvert(t *testing.T) {
	ts, err := Find(library(t, example), []string{guid})
	if err != nil {
		t.Fatal(err)
	}
	b, err := ts[0].Drill()
	if err != nil {
		t.Fatal(err)
	}
	d, err := drill.Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	if run := d.Attack[0].Run; len(run) != 3 || run[2] != "echo hello\n" || d.Builtin || d.Techniques[0] != "T1059" {
		t.Errorf("%+v", d)
	}
	again, _ := ts[0].Drill()
	if string(again) != string(b) {
		t.Error("two conversions differ, so an approval would not last")
	}
}

// What the library starts with cmd.exe becomes one line, and Windows is named in
// the drill, so that no agent on Linux takes it.
func TestConvertForWindows(t *testing.T) {
	text := strings.NewReplacer("[linux]", "[windows]", "echo #{word}\n", "echo #{word}\n      ver\n").Replace(example)
	for name, want := range map[string][]string{
		"command_prompt": {"cmd.exe", "/c", "echo hello & ver"},
		"powershell":     {"powershell.exe", "-NoProfile", "-NonInteractive", "-Command", "echo hello\nver\n"},
	} {
		ts, err := Find(library(t, strings.Replace(text, "name: sh", "name: "+name, 1)), []string{guid})
		if err != nil {
			t.Fatal(err)
		}
		b, err := ts[0].Drill()
		if err != nil {
			t.Fatal(err)
		}
		d, err := drill.Parse(b)
		if err != nil || d.System() != drill.Windows || !slices.Equal(d.Attack[0].Run, want) {
			t.Errorf("%s: %+v, %v", name, d, err)
		}
	}
}

func TestRefuse(t *testing.T) {
	for _, c := range [][3]string{
		{"[linux]", "[macos]", "neither Linux nor Windows"},
		{"[linux]", "[windows]", `runs with "sh"`},
		{"name: sh", "name: powershell", "powershell"},
		{"name: sh", "name: sh\n    elevation_required: true", "root"},
		{"name: sh", "name: sh\n    cleanup_command: rm x", "cleanup"},
		{"  executor:", "  dependencies: [{description: x}]\n  executor:", "prepared"},
		{"#{word}", "#{other}", "no default"},
		{"echo #{word}", "cat PathToAtomicsFolder/x", "files of the library"},
		{"echo #{word}", "echo http://example.com/", "loopback"},
	} {
		ts, err := Find(library(t, strings.Replace(example, c[0], c[1], 1)), []string{guid})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ts[0].Drill(); err == nil || !strings.Contains(err.Error(), c[2]) {
			t.Errorf("%q: %v", c[1], err)
		}
	}
}

func TestFindFailures(t *testing.T) {
	dir := library(t, example)
	for _, c := range []struct{ dir, guid string }{
		{dir, "x"}, {dir, strings.Replace(guid, "1", "2", 1)}, {t.TempDir(), guid},
		{library(t, example+strings.SplitN(example, "\n", 3)[2]), guid},
	} {
		if _, err := Find(c.dir, []string{c.guid}); err == nil {
			t.Errorf("accepted %+v", c)
		}
	}
}
