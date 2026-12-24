package agent

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/Mrutyunjaya98Gouda/provefire/internal/activity"
	"github.com/Mrutyunjaya98Gouda/provefire/internal/drill"
)

const tok = "pf0123456789abcdef"

// The test program stands in for provefire.exe: as an agent, and as a drill
// that performs one of the activities.
func TestMain(m *testing.M) {
	if len(os.Args) > 2 && os.Args[1] == "activity" {
		if err := activity.Main(os.Args[2:], os.Getenv(TokenEnv)); err != nil {
			os.Exit(1)
		}
		os.Exit(0)
	}
	if root := os.Getenv("PROVEFIRE_TEST_AGENT"); root != "" {
		if err := Serve(context.Background(), os.Stdin, os.Stdout, Options{Root: root, AllowCustom: true}); err != nil {
			os.Exit(1)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func runner(t *testing.T) *Runner {
	t.Helper()
	r, err := NewRunner(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func empty(t *testing.T, r *Runner) {
	t.Helper()
	for _, dir := range []string{r.Base, r.Journal} {
		if e, err := os.ReadDir(dir); err != nil || len(e) != 0 {
			t.Errorf("%s: %v %v", dir, e, err)
		}
	}
}

func cmdLine(s string) []string { return []string{"cmd.exe", "/c", s} }

var forWindows = &drill.Drill{Platform: drill.Windows}

func TestRunOnWindows(t *testing.T) {
	// It keeps the output pipe, so the attempt ends only because it is killed.
	background := cmdLine("start /b ping -n 60 127.0.0.1 & exit 0")
	for name, c := range map[string]struct {
		v      drill.Variant
		want   Outcome
		reason string
	}{
		"marker file":      {drill.Variant{Run: cmdLine(`copy nul marker & if not exist "{work}\marker" exit 3`)}, Ran, ""},
		"prepared file":    {drill.Variant{Prepare: [][]string{{"mkdir", "{work}/d"}, {"write", "{work}/d/a", "x"}}, Run: cmdLine(`type d\a`)}, Ran, ""},
		"environment":      {drill.Variant{Run: cmdLine(`if not "%PROVEFIRE_TOKEN% %CD% %USERPROFILE%"=="{token} {work} {work}\home" exit 3`)}, Ran, ""},
		"quoted key":       {drill.Variant{Run: cmdLine(`reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion" /v CurrentBuildNumber`)}, Ran, ""},
		"PowerShell":       {drill.Variant{Run: []string{"powershell.exe", "-NoProfile", "-NonInteractive", "-Command", "if (\"a b\" -ne 'a b') { exit 3 }\nWrite-Host \"x y\"\nexit 0"}}, Ran, ""},
		"code 1":           {drill.Variant{Run: cmdLine("exit 1")}, Failed, "code 1"},
		"code 1 expected":  {drill.Variant{Run: cmdLine("exit 1"), Exit: "any"}, Ran, ""},
		"timeout":          {drill.Variant{Run: []string{"ping", "-n", "60", "127.0.0.1"}, Timeout: drill.Duration(300 * time.Millisecond)}, Failed, "stopped after"},
		"missing program":  {drill.Variant{Requires: []string{"no-such-program"}, Run: cmdLine("exit 0")}, Skipped, "not installed"},
		"unknown command":  {drill.Variant{Run: cmdLine("no-such-program"), Exit: "any"}, Ran, ""}, // cmd.exe says only "1"
		"not in the PATH":  {drill.Variant{Run: []string{"go", "version"}}, Failed, "is not in"},
		"refused by code":  {drill.Variant{Run: cmdLine("exit 1260"), Exit: "any"}, Blocked, "forbids"},
		"virus scanner":    {drill.Variant{Run: cmdLine("exit 225"), Exit: "any"}, Blocked, "virus scanner"},
		"background":       {drill.Variant{Run: background}, Ran, ""},
		"read-only file":   {drill.Variant{Run: cmdLine("copy nul x & attrib +r x")}, Ran, ""},
		"drill for others": {drill.Variant{Run: []string{"true"}}, Skipped, "it is for linux"},
	} {
		t.Run(name, func(t *testing.T) {
			r, d := runner(t), forWindows
			if name == "drill for others" {
				d = &drill.Drill{}
			}
			begin := time.Now()
			res := r.Run(context.Background(), tok, d, c.v)
			if res.Outcome != c.want || !strings.Contains(res.Reason, c.reason) {
				t.Errorf("got %s %q, code %d", res.Outcome, res.Reason, res.Exit)
			}
			if !res.Cleanup.OK {
				t.Errorf("cleanup: %v", res.Cleanup.Left)
			}
			// The ping of the others lasts a minute, and nobody may wait for it. The
			// first start of PowerShell on a fresh computer alone takes up to 32 seconds.
			if d := time.Since(begin); name != "PowerShell" && d > 30*time.Second {
				t.Errorf("it took %s", d)
			}
			empty(t, r)
		})
	}
}

// The PATH and the folders of the person who starts the agent decide nothing.
func TestForeignPathIsIgnored(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "whoami.exe"), []byte("not a program"), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)
	t.Setenv("SystemRoot", dir)
	t.Chdir(dir)
	if res := runner(t).Run(context.Background(), tok, forWindows, drill.Variant{Run: []string{"whoami"}}); res.Outcome != Ran {
		t.Errorf("%+v", res)
	}
}

func TestActivitiesOnWindows(t *testing.T) {
	for _, d := range activity.All(drill.Windows) {
		r := runner(t)
		if res := r.Run(context.Background(), tok, d, d.Attack[0]); res.Outcome != Ran || !res.Cleanup.OK {
			t.Errorf("%s: %+v", d.ID, res)
		}
		empty(t, r)
	}
}

func TestRefusalInPowerShellIsNoticed(t *testing.T) {
	var o output
	for _, part := range []string{"x + FullyQualifiedErrorId : ScriptContained", "Malicious", "Content\r\n"} {
		_, _ = o.Write([]byte(part))
	}
	if !o.refused || o.n.Load() != 61 {
		t.Errorf("%+v %d", o.refused, o.n.Load())
	}
}

func alive(pid int) bool { return startTime(pid) != "" }

// An agent that is killed cannot clean up. Windows then ends its programs, and
// the next agent removes the rest.
func TestKilledAgentOnWindows(t *testing.T) {
	root := t.TempDir()
	d, err := drill.Parse([]byte(`{schema: 1, id: slow, name: x, platform: windows, techniques: [T1059], tactic: x, risk: workspace, why: x, safe: x,
attack: [{id: plain, change: none, run: [cmd.exe, /c, "ping -n 300 127.0.0.1 > out"]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(os.Args[0])
	cmd.Env = append(os.Environ(), "PROVEFIRE_TEST_AGENT="+root)
	in, _ := cmd.StdinPipe()
	out, _ := cmd.StdoutPipe()
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	var h Hello
	if err := json.NewDecoder(bufio.NewReader(out)).Decode(&h); err != nil || h.OS != "windows" || h.MachineID == "" || h.Protocol != Protocol {
		t.Fatalf("%+v %v", h, err)
	}
	if err := json.NewEncoder(in).Encode(Request{Step: &Step{Token: tok, Drill: d.ID, Variant: "plain", Digest: d.Digest, Source: d.Source}}); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(root, "ProveFire", "Work", tok, "out")
	for end := time.Now().Add(20 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		if st, err := os.Stat(file); err == nil && st.Size() >= 0 {
			break
		}
		if time.Now().After(end) {
			t.Fatal("the drill did not start")
		}
	}
	r, err := NewRunner(root)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := r.Recover(); err != nil || len(got) != 0 {
		t.Errorf("the attempt of a running agent was touched: %v %v", got, err)
	}
	if err := cmd.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	_ = cmd.Wait()
	if alive(cmd.Process.Pid) {
		t.Error("a program that ended counts as running")
	}
	got, err := r.Recover()
	if err != nil || len(got) != 1 || !got[0].OK {
		t.Errorf("%+v %v", got, err)
	}
	empty(t, r)
}

func TestLookAtServices(t *testing.T) {
	s := LookAtSensors(context.Background(), []string{"NoSuchSensor"})
	got := map[string]SensorState{}
	for _, x := range s.Sensors {
		got[x.ID] = x.State
	}
	if got["eventlog"] != SensorRunning || got["NoSuchSensor"] != SensorStopped || s.Incomplete != "" || s.Time.IsZero() {
		t.Errorf("%+v", s)
	}
}

func TestEventLog(t *testing.T) {
	if err := CheckHostLog("No-Such-Log/Operational"); err == nil {
		t.Error("a log that does not exist was accepted")
	}
	if err := CheckHostLog("Application"); err != nil {
		t.Error(err)
	}
	// eventcreate is a part of Windows. It needs an administrator.
	if out, err := exec.Command("eventcreate", "/L", "Application", "/T", "Information", "/ID", "100", "/SO", "ProveFireTest", "/D", "a <"+tok+"> b").CombinedOutput(); err != nil {
		t.Skipf("no event could be written: %s", out)
	}
	const other = "pf0000000000000000"
	found, err := searchHostLog("Application", []string{tok, other})
	if err != nil || len(found[tok].Lines) == 0 || len(found[other].Lines) != 0 {
		t.Fatalf("%v %v", found, err)
	}
	if l := found[tok].Lines[0]; !strings.Contains(l, "<EventID") || !strings.HasSuffix(strings.TrimSpace(l), "</Event>") || strings.ContainsAny(l, "\r\n") {
		t.Errorf("%q", l)
	}
	if _, err := searchHostLog("Application", []string{"' or 1=1"}); err == nil {
		t.Error("something that is no token was accepted")
	}
}

func TestErrorsAreNeverEmpty(t *testing.T) {
	if err := failed("X", syscall.Errno(0)); err == nil || err.Error() != "X failed" {
		t.Error(err)
	}
	if err := failed("X", syscall.Errno(5)); !errors.Is(err, syscall.Errno(5)) {
		t.Error(err)
	}
}
