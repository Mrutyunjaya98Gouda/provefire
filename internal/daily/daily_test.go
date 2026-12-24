package daily

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/Mrutyunjaya98Gouda/provefire/internal/agent"
	"github.com/Mrutyunjaya98Gouda/provefire/internal/check"
	"github.com/Mrutyunjaya98Gouda/provefire/internal/drill"
	"github.com/Mrutyunjaya98Gouda/provefire/internal/notify"
	"github.com/Mrutyunjaya98Gouda/provefire/internal/scope"
	"github.com/Mrutyunjaya98Gouda/provefire/internal/siem"
)

var start = time.Date(2026, 1, 1, 7, 0, 0, 0, time.UTC)

func rep(rs ...check.Result) *check.Report {
	r := &check.Report{Schema: 1}
	for _, x := range rs {
		if x.Target == "" {
			x.Target = "a"
		}
		x.Attempt = &agent.Result{Cleanup: agent.Cleanup{OK: true}}
		r.Results = append(r.Results, x)
	}
	r.Hosts = []check.Host{{Target: "a"}, {Target: "b"}}
	return r
}

func res(id string, s check.Status) check.Result {
	return check.Result{Drill: id, Name: "Test " + id, Rule: "r", Variant: "v", Status: s, Chain: map[check.Step]check.Finding{check.Matched: {State: check.Broken, Detail: "secret detail"}}, Note: "secret note"}
}

// day compares one report with what was known, as Once does.
func (s *State) day(n int, r *check.Report) (notify.Message, bool) {
	now := start.AddDate(0, 0, n)
	bad, fine := map[string]Problem{"run": {Kind: NotRun, Since: now}}, map[string]bool{}
	if r != nil {
		bad, fine = found(r, func(_, name string) string { return name }, now)
	}
	next, news, solved := s.compare(r, bad, fine)
	m, send := s.message(next, news, solved, time.Time{}, now)
	if send {
		s.Told = now
	}
	s.Problems = next
	return m, send
}

func TestOnlyNews(t *testing.T) {
	good, bad, open := check.StatusDetected, check.StatusMissed, check.StatusInconclusive
	s := &State{Problems: map[string]Problem{}}
	away := rep(res("x", open), res("y", open))
	away.Hosts[0].Error = "secret address"
	left := rep(res("x", good), res("y", good))
	left.Results[0].Attempt.Cleanup = agent.Cleanup{Left: []string{"secret path"}}
	gap := res("x", bad)
	gap.KnownGap = "accepted"
	for i, c := range []struct {
		r    *check.Report
		want string // the subject, or nothing
		says string
	}{
		{rep(res("x", good), res("y", good)), "", ""},
		{rep(res("x", bad), res("y", good)), "found 1 new problem", "- Test x on a: the alarm did not go off"},
		{rep(res("x", bad), res("y", good)), "", ""},
		{rep(res("x", bad), res("y", open)), "found 1 new problem", "Still open from before: 1 problem"},
		{rep(res("x", open), res("y", open)), "", ""},
		{rep(res("x", good), res("y", bad)), "found 1 new problem", "Solved:\n- Test x on a\n"},
		{rep(res("x", good), res("y", good)), "no known problem is open", "- Test y on a\n"},
		{away, "found 1 new problem", "- a: this computer could not be tested"},
		{nil, "found 1 new problem", "- the daily check could not run at all"},
		{rep(res("x", good), res("y", good)), "no known problem is open", "- the daily check runs again"},
		{left, "found 1 new problem", "- a: a test left something behind on this computer"},
		{rep(res("x", good), res("y", good)), "no known problem is open", ""},
		{rep(res("x", check.StatusFalseAlarm)), "found 1 new problem", "went off for normal work"},
		{rep(gap), "", ""}, // accepted by a person, which is not the same as solved
		{rep(res("x", "a-word-from-the-future")), "found 1 new problem", "no clear answer"},
		{rep(res("y", good)), "", ""}, // no longer tested
	} {
		m, sent := s.day(i, c.r)
		text := m.Subject + "\n" + strings.Join(m.Lines, "\n") + "\n"
		if sent != (c.want != "") || !strings.Contains(m.Subject, c.want) || !strings.Contains(text, c.says) {
			t.Errorf("day %d: %v\n%s", i, sent, text)
		}
		if strings.Contains(text, "secret") {
			t.Errorf("day %d: technical details in the message:\n%s", i, text)
		}
	}
}

func TestReminderAndSince(t *testing.T) {
	s := &State{Problems: map[string]Problem{}}
	var days []int
	for i := range 16 {
		if m, sent := s.day(i, rep(res("x", check.StatusMissed))); sent {
			days = append(days, i)
			if i > 0 && !strings.Contains(m.Subject, "reminder: 1 problem is still open") {
				t.Error(m.Subject)
			}
		}
	}
	if len(days) != 3 || days[1] != 7 || days[2] != 14 {
		t.Errorf("messages on the days %v", days)
	}
	for _, p := range s.Problems {
		if !p.Since.Equal(start) {
			t.Errorf("since %v", p.Since)
		}
	}
}

func TestLongList(t *testing.T) {
	var rs []check.Result
	for i := range 40 {
		rs = append(rs, res(strings.Repeat("x", i+1), check.StatusMissed))
	}
	m, _ := (&State{}).day(0, rep(rs...))
	if len(m.Lines) > 16 || !strings.Contains(strings.Join(m.Lines, "\n"), "- and 30 more") {
		t.Errorf("%q", m.Lines)
	}
}

func TestOnce(t *testing.T) {
	dir := t.TempDir()
	var sent []notify.Message
	var sendErr error
	now := start
	o := Options{Folder: dir, Now: func() time.Time { return now }, Title: func(_, n string) string { return n }, Ends: start.AddDate(0, 0, 9).Truncate(24 * time.Hour),
		Send: func(_ context.Context, m notify.Message) error { sent = append(sent, m); return sendErr },
		Open: func() (*check.Runner, error) { return nil, errors.New("the password of the SIEM is hunter2") }}
	sendErr = errors.New("no mail today")
	if _, err := Once(t.Context(), o); err == nil {
		t.Error("nobody was told, and that is no error")
	}
	st, err := LoadState(dir)
	if err != nil || st.Undelivered == "" || len(st.Problems) != 0 {
		t.Fatalf("%+v %v", st, err)
	}
	// So the next day tells it again.
	now, sendErr = now.AddDate(0, 0, 1), nil
	_, _ = Once(t.Context(), o)
	if st, _ = LoadState(dir); len(sent) != 2 || st.Undelivered != "" || len(st.Problems) != 1 || strings.Contains(strings.Join(sent[1].Lines, ""), "hunter2") {
		t.Fatalf("%+v %+v", sent, st)
	}
	now = start.AddDate(0, 0, 4) // one message a week before the end, not more
	_, _ = Once(t.Context(), o)
	_, _ = Once(t.Context(), o)
	if len(sent) != 3 || !strings.Contains(sent[2].Subject, "ends soon") {
		t.Fatalf("%+v", sent)
	}
	now = start.AddDate(0, 0, 10)
	o.Open = func() (*check.Runner, error) { t.Error("a check without permission"); return nil, errors.New("x") }
	_, _ = Once(t.Context(), o)
	if len(sent) != 4 || !strings.Contains(strings.Join(sent[3].Lines, ""), "the permission has ended") {
		t.Fatalf("%+v", sent[3:])
	}
	// A shutdown is no news.
	ctx, cancel := context.WithCancel(t.Context())
	o.Ends = time.Time{}
	o.Open = func() (*check.Runner, error) { cancel(); return nil, ctx.Err() }
	if _, err := Once(ctx, o); err == nil || len(sent) != 4 {
		t.Errorf("%v, %d messages", err, len(sent))
	}
	_ = os.WriteFile(filepath.Join(dir, "daily.json"), []byte("{"), 0o600)
	if _, err := Once(t.Context(), o); err == nil {
		t.Error("a damaged file was taken for a new start")
	}
}

func TestSecretsBelongToOneAddress(t *testing.T) {
	dir := t.TempDir()
	su := &check.Suite{}
	su.SIEM.Elastic = &siem.ElasticConfig{Elasticsearch: "https://a", APIKeyEnv: "K"}
	s := Secrets{"K": {Value: "v", For: su.Secret().Address}}
	if err := s.Save(dir); err != nil {
		t.Fatal(err)
	}
	none := func(string) string { return "" }
	if got := Getenv(dir, su, none)("K"); got != "v" {
		t.Errorf("%q", got)
	}
	if got := Getenv(dir, su, none)("OTHER"); got != "" {
		t.Errorf("%q", got)
	}
	su.SIEM.Elastic.Elasticsearch = "https://evil"
	if got := Getenv(dir, su, none)("K"); got != "" {
		t.Error("the key goes to another address")
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(filepath.Join(dir, "secrets.json"), 0o640); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadSecrets(dir); err == nil {
			t.Error("a file that others can read was used")
		}
	}
	if err := (Secrets{}).Save(dir); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "secrets.json")); err == nil {
		t.Error("the file is still there")
	}
}

func TestPlanRefusesOddInput(t *testing.T) {
	for _, x := range [][2]string{{"7:00", "/a"}, {"24:00", "/a"}, {"07:00\n", "/a"}, {"07:00", "/a\nExecStart=/x"}, {"07:00", `/a" x`}} {
		if checkPlan(x[0], x[1]) == nil {
			t.Errorf("%q was accepted", x)
		}
	}
	if got := CronLine("/opt/it's/p", "/a b/50%.yaml", "07:05"); got != `05 07 * * * '/opt/it'\''s/p' daily '/a b/50\%.yaml'` {
		t.Error(got)
	}
}

// One switched-off rule is one problem, however many variants the test has.
func TestOneProblemForEachAlarm(t *testing.T) {
	results := func(plain, other, normal check.Status) *check.Report {
		a, b, c := res("x", plain), res("x", other), res("x", normal)
		b.Variant, c.Variant, c.Lookalike = "other", "normal", true
		return rep(a, b, c)
	}
	accepted := results(check.StatusMissed, check.StatusMissed, check.StatusInconclusive)
	accepted.Results[0].KnownGap, accepted.Results[1].KnownGap = "accepted", "accepted"
	s := &State{Problems: map[string]Problem{}}
	for i, c := range []struct {
		r    *check.Report
		want string
		open int
	}{
		{results(check.StatusMissed, check.StatusMissed, check.StatusInconclusive), "found 1 new problem", 1},
		{results(check.StatusDetected, check.StatusMissed, check.StatusQuiet), "", 1},
		{results(check.StatusInconclusive, check.StatusMissed, check.StatusFalseAlarm), "found 1 new problem", 2},
		{results(check.StatusDetected, check.StatusDetected, check.StatusInconclusive), "", 1},
		{results(check.StatusDetected, check.StatusDetected, check.StatusQuiet), "no known problem is open", 0},
		{accepted, "", 0},
	} {
		m, _ := s.day(i, c.r)
		if !strings.Contains(m.Subject, c.want) || (c.want == "") != (m.Subject == "") || len(s.Problems) != c.open {
			t.Errorf("day %d: %q, %d open: %v", i, m.Subject, len(s.Problems), s.Problems)
		}
	}
}

// A check that never comes to its end must not end in silence every day.
func TestEndlessCheckIsNews(t *testing.T) {
	var sent []notify.Message
	o := Options{Folder: t.TempDir(), Now: func() time.Time { return start }, Limit: 50 * time.Millisecond, Title: func(_, n string) string { return n },
		Send: func(_ context.Context, m notify.Message) error { sent = append(sent, m); return nil },
		Open: func() (*check.Runner, error) {
			d := &drill.Drill{ID: "x", Name: "Test x", Risk: "workspace", Builtin: true, Attack: []drill.Variant{{ID: "a"}}}
			return &check.Runner{Suite: &check.Suite{Targets: []check.Target{{Name: "a", Agent: []string{endless()}}}, Checks: []check.Check{{Drill: "x", Rule: "r"}}},
				Scope: &scope.Scope{Risk: []string{"workspace"}}, Drills: []*drill.Drill{d}, Log: func(string, ...any) {}}, nil
		}}
	if runtime.GOOS == "windows" {
		t.Skip("it needs cat")
	}
	_, err := Once(t.Context(), o)
	if err == nil || len(sent) != 1 || !strings.Contains(strings.Join(sent[0].Lines, " "), "could not be tested") {
		t.Errorf("%v %+v", err, sent)
	}
}

// endless is a program that waits for its input and never answers.
func endless() string { return "/bin/cat" }

func TestDamagedStateIsTold(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "daily.json"), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	var sent []notify.Message
	_, err := Once(t.Context(), Options{Folder: dir, Now: func() time.Time { return start },
		Send: func(_ context.Context, m notify.Message) error { sent = append(sent, m); return nil }})
	if err == nil || len(sent) != 1 || !strings.Contains(strings.Join(sent[0].Lines, " "), "could not run at all") {
		t.Errorf("%v %+v", err, sent)
	}
}

func TestLateAlsoIfNoneEverRan(t *testing.T) {
	dir := t.TempDir()
	if err := Planned(dir, start); err != nil {
		t.Fatal(err)
	}
	s, err := LoadState(dir)
	if err != nil || s.Late(start.Add(20*time.Hour)) || !s.Late(start.Add(30*time.Hour)) {
		t.Errorf("%+v %v", s, err)
	}
	if (&State{}).Late(start) {
		t.Error("nothing is planned, and it is late")
	}
}
