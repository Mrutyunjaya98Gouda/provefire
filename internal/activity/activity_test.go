package activity

import (
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Mrutyunjaya98Gouda/provefire/internal/drill"
)

const token = "pf0123456789abcdef"

func TestDrillsAreHarmless(t *testing.T) {
	for _, system := range []string{drill.Linux, drill.Windows} {
		harmless(t, system)
	}
	if c := Drill(drill.Linux, SystemFile).Attack[0].Creates[0]; drill.Expand([]string{c}, "", token)[0] != systemFile(token) {
		t.Errorf("the file that is announced is not the one that is made: %s", c)
	}
}

func harmless(t *testing.T, system string) {
	if len(drills[system]) != len(Kinds(system)) {
		t.Fatal("a kind has no drill")
	}
	for _, k := range Kinds(system) {
		d := Drill(system, k)
		if d == nil || d.System() != system || !d.Builtin || len(d.Attack) != 1 || d.Attack[0].Run[1] != "activity" || d.Attack[0].Run[2] != k {
			t.Fatalf("%s: %+v", k, d)
		}
		// The command must not carry its own mark. Otherwise the event of its start
		// would count as the event of the activity.
		if s := strings.Join(d.Attack[0].Run, " ") + " " + token; Mark(k, token).MatchString(s) {
			t.Errorf("%s: the command carries the mark", k)
		}
	}
}

func TestMarksBelongToOneKindAndToken(t *testing.T) {
	ip := address(token)
	texts := map[string]string{
		Program:    `{"args":["true","` + name(Program, token) + `"]}`,
		File:       `name="/tmp/x/` + name(File, token) + `"`,
		SystemFile: `/etc/cron.d/provefire-` + token + `.test`,
		Network:    `"destination":{"ip":"` + ip.String() + `"}`,
	}
	for _, k := range Kinds(drill.Linux) {
		for from, text := range texts {
			if got := Mark(k, token).MatchString(text); got != (k == from) {
				t.Errorf("mark of %s on %s: %v", k, from, got)
			}
			if Mark(k, "pf0000000000000000").MatchString(text) {
				t.Errorf("another token matches %s", text)
			}
		}
	}
	// The forms of Linux audit.
	if !Mark(Network, token).MatchString("saddr=02009C41" + strings.ToUpper(hex.EncodeToString(ip)) + "0000") {
		t.Error("the address in hexadecimal is not found")
	}
	if !Mark(Program, token).MatchString("proctitle=7472756500" + strings.ToUpper(hex.EncodeToString([]byte(name(Program, token))))) {
		t.Error("the command line in hexadecimal is not found")
	}
	if Mark(Network, token).MatchString("1" + ip.String() + "9") {
		t.Error("a longer address matches")
	}
}

func TestMainRefuses(t *testing.T) {
	for _, a := range [][]string{nil, {"other"}, {"connect"}, {"connect", "x", token}} {
		if Main(a, token) == nil {
			t.Errorf("%q was accepted", a)
		}
	}
	if Main([]string{File}, "") == nil {
		t.Error("it ran without a token")
	}
}

func TestFileIsNeverReplaced(t *testing.T) {
	t.Chdir(t.TempDir())
	if err := Main([]string{File}, token); err != nil {
		t.Fatal(err)
	}
	if err := Main([]string{File}, token); err == nil {
		t.Error("an existing file was opened")
	}
	left, _ := filepath.Glob("*")
	if st, err := os.Stat(name(File, token)); err != nil || st.Size() != 0 || len(left) != 1 {
		t.Errorf("%v %v", left, err)
	}
}

// The cleanup removes the file under the same name. A sensor that only reports
// removals does not see new files.
func TestARemovalDoesNotShowACreation(t *testing.T) {
	for _, k := range []string{File, SystemFile} {
		path := Trace(k, token)
		for text, want := range map[string]bool{
			`{"event":{"action":"deleted","created":"2026-12-24","type":["deletion"]},"file":{"path":"` + path + `"}}`: false,
			`{"auditd":{"paths":[{"name":"` + path + `","nametype":"DELETE"}]}}`:                                       false,
			`type=PATH msg=audit(1.2:3): item=1 name="` + path + `" inode=1 nametype=DELETE cap_fp=0`:                  false,
			`{"syscheck":{"path":"` + path + `","event":"deleted"}}`:                                                   false,
			`{"event":{"action":"creation","type":["creation"]},"file":{"path":"` + path + `"}}`:                       true,
			`{"event":{"action":"opened-file"},"auditd":{"paths":[{"name":"` + path + `","nametype":"CREATE"}]}}`:      true,
			`type=PATH msg=audit(1.2:3): item=1 name="` + path + `" inode=1 nametype=CREATE cap_fp=0`:                  true,
			`{"syscheck":{"path":"` + path + `","event":"added"}}`:                                                     true,
			`{"evt.type":"openat","fd.name":"` + path + `"}`:                                                           true,
			`{"tags":["deleted"],"event":{"action":"creation"},"file":{"path":"` + path + `"}}`:                        true,
			`{"event":{"action":"creation","type":["creation"]},"file":{"path":"/tmp/other"}}`:                         false,
			`{"event":{"action":"File created (rule: FileCreate)"},"file":{"path":"` + Trace(k, token) + `"}}`:         true,
			`{"event":{"action":"File Delete logged (rule: FileDeleteDetected)"},"f":"` + Trace(k, token) + `"}`:       false,
			`<EventID>11</EventID><Data Name='TargetFilename'>` + Trace(k, token) + `</Data>`:                          true,
			`<EventID>26</EventID><Data Name='TargetFilename'>` + Trace(k, token) + `</Data>`:                          false,
		} {
			if got := ShownBy(k, token, text); got != want {
				t.Errorf("%s: %v for %s", k, got, text)
			}
		}
	}
	if !ShownBy(Network, token, `{"event":{"type":["end","deleted"]},"destination":{"ip":"`+address(token).String()+`"}}`) {
		t.Error("only files are created and removed")
	}
}
