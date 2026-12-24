//go:build linux

package agent

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Mrutyunjaya98Gouda/provefire/internal/drill"
)

// alive tells whether a process with this command line runs.
func alive(t *testing.T, arg string) bool {
	t.Helper()
	all, err := filepath.Glob("/proc/[0-9]*/cmdline")
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range all {
		if b, err := os.ReadFile(p); err == nil && strings.Contains(string(b), "sleep\x00"+arg+"\x00") {
			return true
		}
	}
	return false
}

// These programs lose the token that the cleanup looks for.
func TestCleanupFindsProgramsWithoutTheToken(t *testing.T) {
	for name, c := range map[string]struct{ arg, script string }{
		"empty environment":              {"61.001", "setsid env -i sleep 61.001 >/dev/null 2>&1 &"},
		"empty environment, left folder": {"61.002", "cd / && setsid env -i sleep 61.002 >/dev/null 2>&1 &"},
		"started twice":                  {"61.003", "cd / && env -i setsid sh -c 'setsid sleep 61.003 & exit 0' >/dev/null 2>&1 &"},
		"starts one after the other":     {"61.005", "cd / && setsid sh -c 'while :; do env -i setsid sleep 61.005 & sleep 0.005; done' >/dev/null 2>&1 &"},
	} {
		t.Run(name, func(t *testing.T) {
			defer func() { _ = exec.Command("pkill", "-KILL", "-f", "^sleep "+c.arg+"$").Run() }()
			r := runner(t)
			// The pause lets the program start before the cleanup looks.
			res := r.Run(context.Background(), tok, &drill.Drill{}, drill.Variant{Run: []string{"sh", "-c", c.script + " sleep 0.2"}})
			if res.Outcome != Ran || !res.Cleanup.OK {
				t.Fatalf("%+v", res)
			}
			time.Sleep(50 * time.Millisecond)
			if alive(t, c.arg) {
				t.Error("the cleanup says ok, and the program still runs")
			}
			empty(t, r)
		})
	}
}

// After a crash the agent is not the parent any more. The folder still leads to
// a program that has lost its environment.
func TestRecoverFindsAProgramByItsFolder(t *testing.T) {
	r := runner(t)
	work := filepath.Join(r.Base, tok)
	if err := os.Mkdir(work, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := r.writeNote(note{Token: tok, Work: work}); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("sleep", "61.004")
	cmd.Dir, cmd.Env = work, []string{"A=b"}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { _ = cmd.Wait(); close(done) }()
	defer func() { _ = cmd.Process.Kill(); <-done }()
	got, err := r.Recover()
	if err != nil || len(got) != 1 || !got[0].OK {
		t.Errorf("%+v %v", got, err)
	}
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Error("the cleanup says ok, and the program still runs")
	}
}

// The program must come from the fixed PATH that the drill gets, not from the
// PATH of the person who started the agent.
func TestProgramComesFromTheFixedPath(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "true"), []byte("#!/bin/sh\nexit 9\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
	if res := runner(t).Run(context.Background(), tok, &drill.Drill{}, drill.Variant{Run: []string{"true"}}); res.Outcome != Ran {
		t.Errorf("another program ran: %+v", res)
	}
	t.Setenv("PATH", dir)
	if res := runner(t).Run(context.Background(), tok, &drill.Drill{}, drill.Variant{Requires: []string{"touch"}, Run: []string{"touch", "marker"}}); res.Outcome != Ran {
		t.Errorf("a program in the fixed PATH was not found: %+v", res)
	}
}
