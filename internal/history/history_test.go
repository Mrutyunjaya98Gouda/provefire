package history

import (
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"testing"
	"time"

	"github.com/Mrutyunjaya98Gouda/provefire/internal/check"
	"github.com/Mrutyunjaya98Gouda/provefire/internal/drill"
)

func result(target, id, rule string, s check.Status, techniques ...string) check.Result {
	return check.Result{Target: target, Drill: id, Name: id, Rule: rule, Variant: "original", Status: s, Techniques: techniques}
}

func run(name string, rs ...check.Result) Run {
	return Run{Name: name, Report: &check.Report{Schema: 1, Started: Time(name), Results: rs}}
}

func suite(checks ...check.Check) *check.Suite {
	return &check.Suite{Targets: []check.Target{{Name: "a"}, {Name: "b"}}, Checks: checks}
}

func TestRowsSaySinceWhenSomethingIsBroken(t *testing.T) {
	drills := []*drill.Drill{{ID: "x"}, {ID: "y"}, {ID: "z"}}
	s := suite(check.Check{Drill: "x", Rule: "r"}, check.Check{Drill: "y", Rule: "r"})
	rows := Rows([]Run{
		run("20260105T000000Z", result("a", "x", "r", check.StatusMissed), result("a", "y", "r", check.StatusDetected)),
		{Name: "20260104T000000Z"}, // damaged
		run("20260103T000000Z", result("a", "y", "r", check.StatusInconclusive)),
		run("20260102T000000Z", result("a", "x", "r", check.StatusMissed), result("a", "y", "r", check.StatusDetected)),
		run("20260101T000000Z", result("a", "x", "r", check.StatusDetected), result("a", "x", "old rule", check.StatusMissed), result("gone", "x", "r", check.StatusMissed)),
	}, s, drills)
	if len(rows) != 4 {
		t.Fatalf("%d rows", len(rows))
	}
	if r := rows[0]; r.Drill != "x" || !r.Current || r.Since != "20260102T000000Z" || !slices.Equal(r.Cells, []check.Status{"missed", "", "", "missed", "detected"}) {
		t.Errorf("%+v", r)
	}
	// The unclear answer in between ends the time in which it surely worked.
	if r := rows[1]; r.Drill != "y" || r.Since != "20260105T000000Z" {
		t.Errorf("%+v", r)
	}
	// What is not tested any more comes last, although it did not work.
	if rows[2].Current || rows[3].Current {
		t.Errorf("%+v", rows[2:])
	}
}

func find(m Map, id string) Covered {
	for _, c := range m.Tactics {
		for _, x := range c.Techniques {
			if x.ID == id {
				return x
			}
		}
	}
	return Covered{}
}

func TestCoverage(t *testing.T) {
	at := func(id string, techniques ...string) *drill.Drill {
		return &drill.Drill{ID: id, Techniques: techniques}
	}
	drills := []*drill.Drill{at("works", "T1087.001"), at("misses", "T1087.002", "T1087.001"), at("unsure", "T1082"), at("new", "T1049"), at("quiet", "T1057"), at("strange", "T9999"),
		{ID: "win", Platform: drill.Windows, Techniques: []string{"T1012"}}}
	var checks []check.Check
	for _, d := range drills[:6] {
		checks = append(checks, check.Check{Drill: d.ID, Rule: "r"})
	}
	look := result("a", "quiet", "r", check.StatusQuiet, "T1057")
	look.Lookalike = true
	runs := []Run{
		run("20260102T000000Z", result("a", "works", "r", check.StatusDetected, "T1087.001"), result("a", "unsure", "r", check.StatusInconclusive, "T1082"), look),
		run("20260101T000000Z", result("a", "works", "r", check.StatusMissed, "T1087.001"), result("a", "misses", "r", check.StatusMissed, "T1087.002", "T1087.001"),
			result("a", "unsure", "r", check.StatusDetected, "T1082"), result("a", "new", "another rule", check.StatusDetected, "T1049")),
	}
	m := Coverage(runs, suite(checks...), drills)
	for id, want := range map[string]State{"T1087": Missing, "T1082": Unclear, "T1049": Ready, "T1057": Ready, "T1016": None} {
		if got := find(m, id); got.State != want {
			t.Errorf("%s is %q, not %q", id, got.State, want)
		}
	}
	if m.Missing != 1 || m.Unclear != 1 || m.Ready != 2 || m.Working != 0 || !slices.Equal(m.Outside, []string{"T9999"}) {
		t.Errorf("%+v", m)
	}
	// Windows methods only appear with a Windows computer.
	if got := find(m, "T1012"); got.ID != "" {
		t.Errorf("%+v", got)
	}
	s := suite(checks[0])
	s.Targets[1].System = drill.Windows
	m = Coverage(runs, s, drills)
	if find(m, "T1012").State != Ready || find(m, "T1087").State != Working {
		t.Errorf("%+v %+v", find(m, "T1012"), find(m, "T1087"))
	}
	sum := 0
	for _, c := range m.Tactics {
		sum += len(c.Techniques)
	}
	if m.Total == 0 || sum < m.Total {
		t.Errorf("%d in the tactics, %d in all", sum, m.Total)
	}
}

func TestAWorkingTestNeverHidesAnother(t *testing.T) {
	all := []State{Working, Missing, Unclear, Ready, None}
	for _, a := range all {
		for _, b := range all {
			if got := join(a, b); got != join(b, a) || got == Working && (a == Missing || a == Unclear || b == Missing || b == Unclear) {
				t.Errorf("%s and %s give %s", a, b, got)
			}
		}
	}
}

func TestFolder(t *testing.T) {
	f := Folder(t.TempDir())
	if n, err := f.Names(); len(n) != 0 || err != nil {
		t.Fatal(n, err)
	}
	start := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	for range 11 {
		if _, err := f.Save(&check.Report{Schema: 1, Started: start}); err != nil {
			t.Fatal(err)
		}
	}
	n, err := f.Names()
	if err != nil || len(n) != 11 || n[0] != "20260102T030405Z-11" || n[10] != "20260102T030405Z" || !Time(n[0]).Equal(start) {
		t.Fatal(n, err)
	}
	if st, _ := os.Stat(filepath.Join(string(f), "results", n[0]+".json")); runtime.GOOS != "windows" && st.Mode().Perm()&0o077 != 0 { // Windows has no such bits
		t.Errorf("others can read it: %v", st.Mode())
	}
	if _, err := f.Read("../results/" + n[0]); err == nil {
		t.Error("a path was accepted as a name")
	}
	if _, err := f.ReadLook(n[0]); err == nil {
		t.Error("a run was taken for a look")
	}
}
