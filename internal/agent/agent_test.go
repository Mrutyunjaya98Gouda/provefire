//go:build linux

package agent

import (
	"bufio"
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Mrutyunjaya98Gouda/provefire/internal/drill"
)

const tok = "pf0123456789abcdef"

func root(t *testing.T) string {
	t.Helper()
	r := t.TempDir()
	for _, d := range []string{"tmp", "var/tmp"} {
		if err := os.MkdirAll(filepath.Join(r, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return r
}

func runner(t *testing.T) *Runner {
	t.Helper()
	r, err := NewRunner(root(t))
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// empty fails if anything is left of an attempt.
func empty(t *testing.T, r *Runner) {
	t.Helper()
	for _, dir := range []string{r.Base, r.Journal} {
		if e, err := os.ReadDir(dir); err != nil || len(e) != 0 {
			t.Errorf("%s is not empty: %v %v", dir, e, err)
		}
	}
	if p, _ := processesWith(tok); len(p) != 0 {
		t.Errorf("processes left: %v", p)
	}
}

func TestRun(t *testing.T) {
	for name, c := range map[string]struct {
		v      drill.Variant
		want   Outcome
		reason string
	}{
		"marker file":     {drill.Variant{Run: []string{"touch", "{work}/marker"}}, Ran, ""},
		"prepared file":   {drill.Variant{Prepare: [][]string{{"mkdir", "{work}/d"}, {"write", "{work}/d/a", "x"}, {"copy", "/etc/hostname", "{work}/b"}}, Run: []string{"cat", "d/a", "b"}}, Ran, ""},
		"token in env":    {drill.Variant{Run: []string{"sh", "-c", `test "$PROVEFIRE_TOKEN" = {token} && test "$PWD" = {work}`}}, Ran, ""},
		"code 1":          {drill.Variant{Run: []string{"false"}}, Failed, "code 1"},
		"code 1 expected": {drill.Variant{Run: []string{"false"}, Exit: "any"}, Ran, ""},
		"timeout":         {drill.Variant{Run: []string{"sleep", "60"}, Timeout: drill.Duration(200 * time.Millisecond)}, Failed, "stopped after"},
		"missing program": {drill.Variant{Requires: []string{"no-such-program"}, Run: []string{"true"}}, Skipped, "not installed"},
		"cannot start":    {drill.Variant{Run: []string{"/no/such/file"}}, Failed, "no such file"},
		"not executable":  {drill.Variant{Prepare: [][]string{{"write", "{work}/x", "x"}}, Run: []string{"{work}/x"}}, Blocked, "refused"},
		"killed":          {drill.Variant{Run: []string{"sh", "-c", "kill -9 $$"}}, Blocked, "SIGKILL"},
		"background":      {drill.Variant{Run: []string{"sh", "-c", "setsid sleep 60 >/dev/null 2>&1 & exit 0"}}, Ran, ""},
		"background pipe": {drill.Variant{Run: []string{"sh", "-c", "setsid sleep 60 & exit 0"}}, Ran, ""},
		"locked folder":   {drill.Variant{Run: []string{"sh", "-c", "mkdir a && touch a/b && chmod 0 a"}}, Ran, ""},
	} {
		t.Run(name, func(t *testing.T) {
			r := runner(t)
			res := r.Run(context.Background(), tok, &drill.Drill{}, c.v)
			if res.Outcome != c.want || !strings.Contains(res.Reason, c.reason) {
				t.Errorf("got %s %q", res.Outcome, res.Reason)
			}
			if !res.Cleanup.OK {
				t.Errorf("cleanup: %v", res.Cleanup.Left)
			}
			empty(t, r)
		})
	}
}

func TestOutputIsOnlyCounted(t *testing.T) {
	res := runner(t).Run(context.Background(), tok, &drill.Drill{}, drill.Variant{Run: []string{"printf", "hello"}})
	if res.Printed != 5 {
		t.Errorf("counted %d", res.Printed)
	}
}

func TestExistingFileIsLeftAlone(t *testing.T) {
	r := runner(t)
	p := "/var/tmp/" + tok
	if err := os.WriteFile(p, []byte("mine"), 0o600); err != nil {
		t.Fatal(err)
	}
	defer os.Remove(p)
	res := r.Run(context.Background(), tok, &drill.Drill{}, drill.Variant{Creates: []string{"/var/tmp/{token}"}, Run: []string{"true"}})
	if b, _ := os.ReadFile(p); res.Outcome != Failed || string(b) != "mine" {
		t.Errorf("%+v, file now %q", res, b)
	}
	empty(t, r)
}

func TestCreatedFileIsRemoved(t *testing.T) {
	r := runner(t)
	res := r.Run(context.Background(), tok, &drill.Drill{}, drill.Variant{Creates: []string{"/var/tmp/{token}"}, Run: []string{"touch", "/var/tmp/{token}"}})
	if _, err := os.Lstat("/var/tmp/" + tok); res.Outcome != Ran || !res.Cleanup.OK || err == nil {
		t.Errorf("%+v %v", res, err)
	}
}

// A folder with content where a file was announced cannot be removed. The
// cleanup must say so and keep the journal.
func TestFailedCleanupIsReported(t *testing.T) {
	r := runner(t)
	p := "/var/tmp/" + tok
	defer os.RemoveAll(p)
	res := r.Run(context.Background(), tok, &drill.Drill{}, drill.Variant{Creates: []string{p}, Run: []string{"mkdir", "-p", p + "/x"}})
	if res.Cleanup.OK || len(res.Cleanup.Left) != 1 {
		t.Fatalf("%+v", res.Cleanup)
	}
	if _, err := os.Stat(r.notePath(tok)); err != nil {
		t.Error("the journal is gone, so nobody can finish the cleanup")
	}
}

func TestPrivateDirRefusesOthers(t *testing.T) {
	dir := t.TempDir()
	link := filepath.Join(dir, "link")
	if err := os.Symlink("/etc", link); err != nil {
		t.Fatal(err)
	}
	open := filepath.Join(dir, "open")
	if err := os.Mkdir(open, 0o777); err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(open, 0o777)
	for _, p := range []string{link, open} {
		if privateDir(p, os.Getuid()) == nil {
			t.Errorf("accepted %s", p)
		}
	}
	if privateDir(filepath.Join(dir, "new"), os.Getuid()+1) == nil {
		t.Error("accepted a folder of another user")
	}
}

func TestRecoverChecksTheJournal(t *testing.T) {
	r := runner(t)
	keep := filepath.Join(t.TempDir(), "keep")
	_ = os.WriteFile(keep, nil, 0o600)
	b, _ := json.Marshal(note{Token: tok, Work: filepath.Dir(keep), Creates: []string{keep}})
	_ = os.WriteFile(r.notePath(tok), b, 0o600)
	got, err := r.Recover()
	if err != nil || len(got) != 1 || got[0].OK {
		t.Errorf("%+v %v", got, err)
	}
	if _, err := os.Stat(keep); err != nil {
		t.Error("a changed journal removed a file that no drill may create")
	}
	_ = os.WriteFile(r.notePath(tok), []byte("{"), 0o600)
	if got, _ := r.Recover(); len(got) != 1 || got[0].OK {
		t.Errorf("a broken journal was not reported: %+v", got)
	}
}

func TestRecoverLeavesARunningAgentAlone(t *testing.T) {
	r := runner(t)
	n := note{Token: tok, Agent: os.Getpid(), AgentStart: startTime(os.Getpid())}
	if n.AgentStart == "" {
		t.Fatal("no start time")
	}
	if err := r.writeNote(n); err != nil {
		t.Fatal(err)
	}
	if got, _ := r.Recover(); len(got) != 0 {
		t.Errorf("%+v", got)
	}
}

const placeholder = `schema: 1
id: marker
name: Write a marker file
techniques: [T1059]
tactic: execution
risk: workspace
why: Placeholder for tests of ProveFire itself. It is not an attack.
safe: It writes one empty file into its own folder.
attack:
  - {id: plain, change: none, run: [touch, "{work}/marker"]}
  - {id: slow, change: insertion, run: [sleep, "60"]}
lookalike:
  - {id: nothing, run: ["true"]}
`

func custom(t *testing.T) *drill.Drill {
	t.Helper()
	d, err := drill.Parse([]byte(placeholder))
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func talk(t *testing.T, o Options, qs ...Request) (Hello, []Reply) {
	t.Helper()
	var in strings.Builder
	for _, q := range qs {
		b, _ := json.Marshal(q)
		in.Write(append(b, '\n'))
	}
	pr, pw := io.Pipe()
	outR, outW := io.Pipe()
	go func() { _ = Serve(context.Background(), pr, outW, o); outW.Close() }()
	dec := json.NewDecoder(bufio.NewReader(outR))
	var h Hello
	if err := dec.Decode(&h); err != nil {
		t.Fatal(err)
	}
	var out []Reply
	for _, line := range strings.SplitAfter(strings.TrimSuffix(in.String(), "\n"), "\n") {
		fmt.Fprintln(pw, strings.TrimSpace(line))
		var a Reply
		if err := dec.Decode(&a); err != nil {
			t.Fatal(err)
		}
		out = append(out, a)
	}
	pw.Close()
	return h, out
}

func TestServe(t *testing.T) {
	d := custom(t)
	step := Step{Token: tok, Drill: "marker", Variant: "plain", Digest: d.Digest}
	with := step
	with.Source = d.Source
	wrong := with
	wrong.Digest = strings.Repeat("0", 64)
	other := step
	other.Variant = "none-such"

	_, r := talk(t, Options{Root: root(t), Builtin: []*drill.Drill{d}}, Request{Step: &step}, Request{Step: &other}, Request{}, Request{Search: []string{tok}})
	if r[0].Result == nil || r[0].Result.Outcome != Ran {
		t.Errorf("%+v", r[0])
	}
	for i, want := range []string{"no variant", "either step or search", "--host-log"} {
		if !strings.Contains(r[i+1].Error, want) {
			t.Errorf("want %q, got %q", want, r[i+1].Error)
		}
	}
	_, r = talk(t, Options{Root: root(t)}, Request{Step: &step}, Request{Step: &with})
	if !strings.Contains(r[0].Error, "same version") || !strings.Contains(r[1].Error, "--allow-custom") {
		t.Errorf("%+v", r)
	}
	_, r = talk(t, Options{Root: root(t), AllowCustom: true}, Request{Step: &with}, Request{Step: &wrong})
	if r[0].Result == nil || !strings.Contains(r[1].Error, "digest") {
		t.Errorf("%+v", r)
	}
}

// The test binary plays the agent, so that it can be killed.
func TestMain(m *testing.M) {
	if r := os.Getenv("PROVEFIRE_TEST_AGENT"); r != "" {
		if err := Serve(context.Background(), os.Stdin, os.Stdout, Options{Root: r, AllowCustom: true}); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func startAgent(t *testing.T, r string) (*exec.Cmd, io.WriteCloser) {
	t.Helper()
	d := custom(t)
	cmd := exec.Command(os.Args[0])
	cmd.Env = append(os.Environ(), "PROVEFIRE_TEST_AGENT="+r)
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(Request{Step: &Step{Token: tok, Drill: "marker", Variant: "slow", Digest: d.Digest, Source: d.Source}})
	fmt.Fprintln(in, string(b))
	for range 200 {
		if p, _ := processesWith(tok); len(p) > 0 {
			return cmd, in
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("the drill did not start")
	return nil, nil
}

func TestLostConnectionStopsAndCleans(t *testing.T) {
	r := runner(t)
	base := filepath.Dir(filepath.Dir(r.Base))
	cmd, in := startAgent(t, base)
	in.Close()
	if err := cmd.Wait(); err != nil {
		t.Error(err)
	}
	empty(t, r)
}

func TestKilledAgentIsCleanedLater(t *testing.T) {
	r := runner(t)
	cmd, _ := startAgent(t, filepath.Dir(filepath.Dir(r.Base)))
	_ = cmd.Process.Kill()
	_ = cmd.Wait()
	if p, _ := processesWith(tok); len(p) == 0 {
		t.Fatal("nothing was left, so this test proves nothing")
	}
	got, err := r.Recover()
	if err != nil || len(got) != 1 || !got[0].OK {
		t.Errorf("%+v %v", got, err)
	}
	empty(t, r)
}

// A process that starts one program after the other must not escape a look at
// the wrong moment. An ARM64 machine in CI found this.
func TestProcessThatKeepsStartingPrograms(t *testing.T) {
	// The kernel fills in the environment step by step. A long one takes longer,
	// and so shows moments that a short one hides on most machines.
	for _, more := range []int{0, 2000} {
		keepsStarting(t, more)
	}
}

func keepsStarting(t *testing.T, more int) {
	t.Helper()
	loop := filepath.Join(t.TempDir(), "loop")
	if err := os.WriteFile(loop, []byte("exec /bin/sh "+loop+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("/bin/sh", loop)
	cmd.Env = []string{tokenEnv + "=" + tok}
	for i := range more {
		cmd.Env = append(cmd.Env, fmt.Sprintf("V%d=x", i))
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }()
	hidden := 0
	for range 300 {
		pids, sure := processesWith(tok)
		if len(pids) == 0 {
			hidden++
			if sure {
				t.Fatal("sure that nothing runs, although it does")
			}
		}
	}
	t.Logf("hidden %d times in 300 looks", hidden)
}

func TestSearchLog(t *testing.T) {
	p := filepath.Join(t.TempDir(), "audit.log")
	hexed := strings.ToUpper(hex.EncodeToString([]byte("/tmp/a b/" + tok)))
	log := `type=SYSCALL msg=audit(1.1:7): comm="touch"
type=CWD msg=audit(1.1:7): cwd="/tmp/` + tok + `"
type=SYSCALL msg=audit(1.1:8): comm="other"
type=CWD msg=audit(1.1:9): cwd=` + hexed + `
`
	if err := os.WriteFile(p, []byte(log), 0o600); err != nil {
		t.Fatal(err)
	}
	other := "pfffffffffffffffff"
	got, err := SearchLog(p, []string{tok, other})
	if err != nil || len(got[tok].Lines) != 3 || len(got[other].Lines) != 0 {
		t.Errorf("%+v %v", got, err)
	}
	if _, err := SearchLog(p, []string{".*"}); err == nil {
		t.Error("accepted something that is not a token")
	}
	if _, err := SearchLog("/dev/zero", []string{tok}); err == nil {
		t.Error("accepted a device")
	}
}

func FuzzSearchLog(f *testing.F) {
	f.Add([]byte("type=CWD msg=audit(1.1:7): cwd=\"/tmp/" + tok + "\"\ntype=A msg=audit(1.1:7): x"))
	f.Fuzz(func(t *testing.T, b []byte) {
		p := filepath.Join(t.TempDir(), "log")
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
		got, err := SearchLog(p, []string{tok})
		if err != nil {
			t.Fatal(err)
		}
		// The fuzzer can put a token directly behind another match.
		if strings.Contains("\n"+string(b)+"\n", " "+tok+" ") && len(got[tok].Lines) == 0 {
			t.Error("a token was not found")
		}
	})
}

func BenchmarkSearchLog(b *testing.B) {
	p := filepath.Join(b.TempDir(), "log")
	line := `type=SYSCALL msg=audit(1798053918.841:1545): arch=c000003e syscall=59 success=yes exit=0 comm="touch" exe="/usr/bin/touch" key="k"` + "\n"
	if err := os.WriteFile(p, []byte(strings.Repeat(line, 100<<20/len(line))), 0o600); err != nil {
		b.Fatal(err)
	}
	b.SetBytes(100 << 20)
	for b.Loop() {
		if _, err := SearchLog(p, []string{tok}); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkRun(b *testing.B) {
	root := b.TempDir()
	for _, d := range []string{"tmp", "var/tmp"} {
		_ = os.MkdirAll(filepath.Join(root, d), 0o755)
	}
	r, err := NewRunner(root)
	if err != nil {
		b.Fatal(err)
	}
	for b.Loop() {
		if res := r.Run(context.Background(), tok, &drill.Drill{}, drill.Variant{Run: []string{"touch", "marker"}}); res.Outcome != Ran || !res.Cleanup.OK {
			b.Fatalf("%+v", res)
		}
	}
}
