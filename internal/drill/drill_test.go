package drill

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const good = `schema: 1
id: marker
name: Write a marker file
techniques: [T1059]
tactic: execution
risk: system-file
why: Placeholder.
safe: One empty file.
attack:
  - {id: plain, change: none, prepare: [[write, "{work}/a", x]], creates: ["/var/tmp/{token}"], run: [touch, "/var/tmp/{token}"], timeout: 5s}
lookalike:
  - {id: nothing, run: ["true"]}
`

func TestParse(t *testing.T) {
	d, err := Parse([]byte(good))
	if err != nil || len(d.Digest) != 64 {
		t.Fatal(err)
	}
	if _, look, ok := d.Find("nothing"); !look || !ok {
		t.Error("look-alike not found")
	}
	for _, c := range [][2]string{
		{"schema: 1", "schema: 2"},
		{"id: marker", "id: Bad_ID"},
		{"T1059", "X1"},
		{"system-file", "workspace"},
		{"system-file", "none"},
		{"change: none", "change: reordering"},
		{"{work}/a", "/etc/a"},
		{"{work}/a", "{work}/../a"},
		{"/var/tmp/{token}\"]", "/etc/{token}\"]"},
		{"/var/tmp/{token}\"]", "/var/tmp/x\"]"},
		{"timeout: 5s", "timeout: 1h"},
		{"timeout: 5s", "timeout: -5s"},
		{"timeout: 5s", "exit: maybe"},
		{"[\"true\"]", "[echo, 192.0.2.1]"},
		{"[\"true\"]", "[echo, 'http://example.com/']"},
		{"[\"true\"]", "[echo, '{home}']"},
		{"[\"true\"]", "[]"},
		{"id: nothing", "id: plain"},
		{"why: Placeholder.", "unknown: x"},
		{"why: Placeholder.", ""},
	} {
		bad := strings.Replace(good, c[0], c[1], 1)
		if bad == good {
			t.Fatalf("%q is not in the example", c[0])
		}
		if _, err := Parse([]byte(bad)); err == nil {
			t.Errorf("accepted %q", c[1])
		}
	}
	if _, err := Parse([]byte(good + "---\n" + good)); err == nil {
		t.Error("accepted two drills in one file")
	}
	if _, err := Parse(make([]byte, MaxFileSize+1)); err == nil {
		t.Error("accepted a large file")
	}
}

func TestLoadPath(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "a.yaml")
	_ = os.WriteFile(p, []byte(good), 0o600)
	_ = os.WriteFile(filepath.Join(dir, "readme.txt"), []byte("x"), 0o600)
	for _, q := range []string{dir, p} {
		if d, err := LoadPath(q); err != nil || len(d) != 1 {
			t.Errorf("%s: %d %v", q, len(d), err)
		}
	}
	_ = os.WriteFile(filepath.Join(dir, "b.yaml"), []byte(good), 0o600)
	if _, err := LoadPath(dir); err == nil {
		t.Error("accepted the same id twice")
	}
}

func FuzzParse(f *testing.F) {
	f.Add([]byte(good))
	f.Fuzz(func(t *testing.T, b []byte) {
		d, err := Parse(b)
		if err != nil {
			return
		}
		for _, v := range d.Attack {
			for _, c := range v.Creates {
				if err := CheckCreate(strings.ReplaceAll(c, "{token}", "pf0"), "pf0"); err != nil {
					t.Error(err)
				}
			}
		}
	})
}

// Only a curl that is told to connect to this machine may name the address where
// clouds serve credentials.
func TestMetadataAddress(t *testing.T) {
	for run, ok := range map[string]bool{
		"curl --connect-to ::127.0.0.1:9 http://169.254.169.254/": true,
		"curl --proxy http://127.0.0.1:9 http://169.254.169.254/": true,
		"curl http://169.254.169.254/":                            false,
		"wget --proxy http://127.0.0.1:9 http://169.254.169.254/": false,
		"curl --proxy http://127.0.0.1:9 http://10.0.0.1/":        false,
	} {
		d := Drill{Risk: "read-only"}
		if errs := d.checkVariant("attack", Variant{ID: "a", Run: strings.Fields(run)}, map[string]bool{}); (len(errs) == 0) != ok {
			t.Errorf("%s: %v", run, errs)
		}
	}
}
