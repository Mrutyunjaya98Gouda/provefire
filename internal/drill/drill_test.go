package drill

import (
	"errors"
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

// Only a curl that must connect to this machine may name the address where
// clouds serve credentials. With curl 8.5, --noproxy, --next, a second --proxy or
// --connect-to, NO_PROXY and a .curlrc really connected to that address.
func TestMetadataAddress(t *testing.T) {
	const url = " http://169.254.169.254/latest/meta-data/"
	const to, proxy = "curl -q --connect-to ::127.0.0.1:9", "curl -q --proxy http://127.0.0.1:9"
	check := func(v Variant) error {
		return errors.Join((&Drill{Risk: "read-only"}).checkVariant("attack", v, map[string]bool{})...)
	}
	for run, ok := range map[string]bool{
		to + url:    true,
		proxy + url: true,
		"/usr/bin/curl -q -sS --max-time 2 -H X-aws-ec2-metadata-token:x -X PUT --proxy http://127.0.0.1:9" + url: true,
		proxy + url + " http://127.0.0.1/": true,

		"curl" + url:                                      false,
		"curl -q" + url:                                   false,
		"wget --proxy http://127.0.0.1:9" + url:           false,
		"curl --proxy http://127.0.0.1:9" + url:           false, // a .curlrc can undo it
		"curl --proxy http://127.0.0.1:9 -q" + url:        false, // curl wants it first
		"{work}/curl -q --proxy http://127.0.0.1:9" + url: false, // any program
		proxy + " --noproxy *" + url:                      false,
		proxy + " --noproxy=*" + url:                      false,
		proxy + " --proxy http://127.0.0.2:3128" + url:    false,
		proxy + " -x 127.0.0.2:3128" + url:                false,
		proxy + " --preproxy socks5://127.0.0.2:1" + url:  false,
		to + " http://127.0.0.1/ --next" + url:            false,
		to + " http://127.0.0.1/ -:" + url:                false,
		"curl -q --connect-to 169.254.169.254:80:169.254.169.254:80 --connect-to ::127.0.0.1:9" + url: false,
		to + " --resolve a:80:169.254.169.254" + url:                                                  false,
		to + " -K {work}/more" + url:                                                                  false,
		to + " --config {work}/more" + url:                                                            false,
		to + " --interface eth0" + url:                                                                false,
		to + " --max-time --next" + url:                                                               false,
		to + " -sx" + url:                                                                             false,
		"curl -q -H --proxy http://127.0.0.1:9" + url:                                                 false, // the option is only a header here
		proxy + " http://10.0.0.1/":                                                                   false,
	} {
		if err := check(Variant{ID: "a", Run: strings.Fields(run)}); (err == nil) != ok {
			t.Errorf("%s: %v", run, err)
		}
	}
	run := strings.Fields(proxy + url)
	for _, e := range []string{"NO_PROXY=*", "no_proxy=169.254.169.254", "ALL_PROXY=http://127.0.0.2:1", "PATH={work}", "LD_PRELOAD={work}/x"} {
		if check(Variant{ID: "a", Run: run, Env: []string{e}}) == nil {
			t.Errorf("%s was accepted", e)
		}
	}
	if check(Variant{ID: "a", Run: run, Prepare: [][]string{{"write", "{work}/x", "http://169.254.169.254/"}}}) == nil {
		t.Error("a file with the address was accepted")
	}
}

// A name or an address that only looks like this machine.
func TestLoopbackOnly(t *testing.T) {
	for url, ok := range map[string]bool{
		"http://127.0.0.1/":                 true,
		"http://127.0.0.1:9/x?y=a@b":        true,
		"http://127.8.9.1":                  true,
		"https://localhost:8443/":           true,
		"http://user:word@127.0.0.1/":       true,
		"http://127.0.0.1.example.com/":     false,
		"http://127.example.com/":           false,
		"http://127.0.0.1@example.com/":     false,
		"http://127.0.0.1:80@example.com/":  false,
		"http://localhost:x@example.com:9/": false,
		"http://localhost.example.com/":     false,
		"http://127.0.0.1#@example.com/":    true, // the rest is a fragment
		"/dev/tcp/127.0.0.1/80":             true,
		"/dev/tcp/127.example.com/80":       false,
	} {
		errs := (&Drill{Risk: "read-only"}).checkVariant("attack", Variant{ID: "a", Run: []string{"echo", url}}, map[string]bool{})
		if (len(errs) == 0) != ok {
			t.Errorf("%s: %v", url, errs)
		}
	}
}
