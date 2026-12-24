package siem

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

// splunkd stands in for Splunk. The form of its answers was copied from a real
// one (10.9), which lab/faults.py uses.
type splunkd struct {
	*httptest.Server
	mu       sync.Mutex
	searches []string
	rows     func(query string) []map[string]any
	message  string // of a search
	noIndex  bool
	fired    []map[string]any
	results  map[string][]map[string]any // of the job of an alert
	rank     string                      // the field by which the results are grouped
	saved    map[string]map[string]any
	jobs     map[string]string // the search of each job
}

const (
	auditID = "1798137049.124:494"
	cwdLine = `type=CWD msg=audit(` + auditID + `): cwd="/var/tmp/` + tok + `"`
	exeLine = `type=EXECVE msg=audit(` + auditID + `): argc=2 a0="touch" a1="marker"`
)

func auditRows(q string) []map[string]any {
	line := func(raw string, more map[string]any) map[string]any {
		m := map[string]any{"_raw": raw, "host": "web-1", timeField: "1798137049.124", indexField: "1798137050"}
		for k, v := range more {
			m[k] = v
		}
		return m
	}
	exe := line(exeLine, map[string]any{"type": "EXECVE", "a0": "touch", "a1": "marker", "argc": "2"})
	switch {
	case strings.Contains(q, "a1=marker") && strings.Contains(q, auditID):
		return []map[string]any{exe}
	case strings.Contains(q, `"`+auditID+`"`):
		return []map[string]any{line(cwdLine, map[string]any{"type": "CWD", "cwd": "/var/tmp/" + tok}), exe}
	case strings.HasPrefix(q, "search (index=main) (") && strings.Contains(q, tok):
		return []map[string]any{line(cwdLine, map[string]any{"type": "CWD", "cwd": "/var/tmp/" + tok})}
	}
	return nil
}

func newSplunkd(t *testing.T) (*splunkd, *Splunk) {
	d := &splunkd{rows: auditRows, results: map[string][]map[string]any{}, saved: map[string]map[string]any{}, jobs: map[string]string{}}
	d.Server = httptest.NewServer(http.HandlerFunc(d.serve))
	t.Cleanup(d.Close)
	s, err := NewSplunk(SplunkConfig{URL: d.URL, Events: "main", TokenEnv: "T"}, func(string) string { return "hush" })
	if err != nil {
		t.Fatal(err)
	}
	s.c.wait = time.Millisecond
	return d, s
}

func (d *splunkd) serve(w http.ResponseWriter, r *http.Request) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if r.Header.Get("Authorization") != "Bearer hush" {
		http.Error(w, "no", http.StatusUnauthorized)
		return
	}
	_ = r.ParseForm()
	out := func(v any) { _ = json.NewEncoder(w).Encode(v) }
	entries := func(es []map[string]any) { out(map[string]any{"entry": es}) }
	path, _ := url.PathUnescape(r.URL.EscapedPath())
	switch {
	case strings.HasSuffix(path, "/search/v2/parser"):
		events, reports, commands := r.Form.Get("q"), "", []map[string]any{}
		for i, c := range strings.Split(strings.TrimPrefix(events, "| "), " | ") {
			name, args, _ := strings.Cut(c, " ")
			m := map[string]any{"command": name, "rawargs": args}
			if _, by, ok := strings.Cut(args, " by "); ok {
				m["args"] = map[string]any{"groupby-fields": strings.Fields(by)}
			}
			if (name == "stats" || name == "table") && i > 0 && reports == "" {
				events, reports, _ = strings.Cut(events, " | "+name+" ")
				reports = name + " " + reports
			}
			commands = append(commands, m)
		}
		out(map[string]any{"eventsSearch": events, "reportsSearch": reports, "commands": commands})
	case strings.HasSuffix(path, "/jobs/export"):
		q := r.Form.Get("search")
		d.searches = append(d.searches, q)
		if strings.HasPrefix(q, "| eventcount") {
			if !d.noIndex {
				out(map[string]any{"result": map[string]any{"count": "5"}})
			}
			return
		}
		if d.message != "" {
			out(map[string]any{"messages": []any{map[string]any{"type": "ERROR", "text": d.message}}})
		}
		for _, row := range d.rows(q) {
			out(map[string]any{"preview": false, "result": row})
		}
	case strings.HasSuffix(path, "/fired_alerts/-"):
		entries(d.fired)
	case strings.HasSuffix(path, "/results"):
		sid := strings.Split(path, "/")[5]
		fields := []any{map[string]any{"name": "count"}}
		if d.rank != "" {
			fields = append(fields, map[string]any{"name": d.rank, "groupby_rank": "0"})
		}
		out(map[string]any{"fields": fields, "results": d.results[sid]})
	case strings.Contains(path, "/search/v2/jobs/"):
		sid := path[strings.LastIndex(path, "/")+1:]
		entries([]map[string]any{{"name": d.jobs[sid], "acl": map[string]any{"app": "search"}, "content": map[string]any{"searchEarliestTime": 1798136940, "searchLatestTime": 1798137060}}})
	case strings.HasSuffix(path, "/saved/searches"):
		var es []map[string]any
		for n, c := range d.saved {
			es = append(es, map[string]any{"name": n, "content": c})
		}
		entries(es)
	case strings.Contains(path, "/saved/searches/"):
		name := path[strings.LastIndex(path, "/")+1:]
		if d.saved[name] == nil {
			http.Error(w, `{"messages":[]}`, http.StatusNotFound)
			return
		}
		entries([]map[string]any{{"name": name, "acl": map[string]any{"app": "search"}, "content": d.saved[name]}})
	default:
		http.NotFound(w, r)
	}
}

// alert adds an alert that went off some seconds after the event.
func (d *splunkd) alert(s *Splunk, sid, rule, query string, after int, rows ...map[string]any) {
	s.since = time.Unix(1798137000, 0)
	d.jobs[sid], d.results[sid] = query, rows
	d.fired = append(d.fired, map[string]any{"name": "x", "content": map[string]any{"sid": sid, "savedsearch_name": rule, "trigger_time": 1798137050 + after}})
}

func TestSplunkPutsAuditLinesTogether(t *testing.T) {
	_, s := newSplunkd(t)
	ev, err := s.Events(t.Context(), []string{tok, "pfffffffffffffffff"})
	if err != nil || len(ev) != 1 || len(ev[tok]) != 1 {
		t.Fatalf("%v %v", ev, err)
	}
	e := ev[tok][0]
	if e.Fields["a0"] != "touch" || e.Fields["cwd"] == nil || e.Time.Unix() != 1798137049 {
		t.Errorf("%+v", e)
	}
	if late, ok := e.Late(); !ok || late != 876*time.Millisecond {
		t.Errorf("%v %v", late, ok)
	}
}

// Trouble of Splunk must never look like "no event".
func TestSplunkTroubleIsNotSilence(t *testing.T) {
	d, s := newSplunkd(t)
	d.message = "The search was cancelled"
	if _, err := s.Events(t.Context(), []string{tok}); err == nil || !strings.Contains(err.Error(), "cancelled") {
		t.Error(err)
	}
	d.message = ""
	d.noIndex, s.readable = true, false
	if _, err := s.Events(t.Context(), []string{tok}); err == nil || !strings.Contains(err.Error(), "no index main") {
		t.Error(err)
	}
}

// A connection is known only by the command line, which is one long number.
func TestSplunkFindsATokenInHex(t *testing.T) {
	d, s := newSplunkd(t)
	line := "type=PROCTITLE msg=audit(1798137049.124:500): proctitle=2F746D7000" + strings.ToUpper(fmt.Sprintf("%x", tok))
	d.rows = func(q string) []map[string]any {
		if strings.Contains(q, fmt.Sprintf("(proctitle *%x*)", tok)) || strings.Contains(q, `"1798137049.124:500"`) {
			return []map[string]any{{"_raw": line}}
		}
		return nil
	}
	if ev, err := s.Events(t.Context(), []string{tok}); err != nil || len(ev[tok]) != 1 {
		t.Errorf("%v %v", ev, err)
	}
}

func TestSplunkNoisyTokenHidesNoOther(t *testing.T) {
	d, s := newSplunkd(t)
	const noisy = "pfeeeeeeeeeeeeeeee"
	d.rows = func(q string) []map[string]any {
		var out []map[string]any
		if strings.Contains(q, noisy) {
			for i := range 2 * perToken {
				out = append(out, map[string]any{"_raw": fmt.Sprint(noisy, i)})
			}
		} else if strings.Contains(q, tok) {
			out = append(out, map[string]any{"_raw": tok})
		}
		return out
	}
	ev, err := s.Events(t.Context(), []string{noisy, tok})
	if err != nil || len(ev[tok]) != 1 || len(ev[noisy]) == 0 {
		t.Errorf("%d %d %v", len(ev[tok]), len(ev[noisy]), err)
	}
}

func TestSplunkAlerts(t *testing.T) {
	const find = "search index=main a0=touch a1=marker"
	d, s := newSplunkd(t)
	d.rank = "a0"
	const other = "pfffffffffffffffff"
	d.alert(s, "names", "Names", find, 10, map[string]any{"_raw": exeLine})
	d.alert(s, "groups", "Groups", find+" | stats count by a0", 10, map[string]any{"a0": "touch", "count": "3"})
	d.alert(s, "elsewhere", "Elsewhere", find+" | stats count by a0", 10, map[string]any{"a0": "curl", "count": "1"})
	d.alert(s, "writes", "Writes", find+" | outputlookup x.csv | stats count by a0", 10, map[string]any{"a0": "touch"})
	d.alert(s, "sub", "Sub", "search index=main [ search x | delete ] | stats count by a0", 10, map[string]any{"a0": "touch"})
	got, err := s.Alerts(t.Context(), []string{tok, other})
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, a := range got[tok] {
		names = append(names, a.RuleName)
	}
	if strings.Join(names, " ") != "Names Groups" || len(got[other]) != 0 {
		t.Errorf("%v, other: %v", names, got[other])
	}
	for _, q := range d.searches {
		if strings.Contains(q, "outputlookup") || strings.Contains(q, "delete") {
			t.Errorf("a dangerous search was run: %s", q)
		}
	}
	// The answers of an alert do not change, so they are asked for once.
	n := len(d.searches)
	if _, err := s.Alerts(t.Context(), []string{tok, other}); err != nil {
		t.Fatal(err)
	}
	for _, q := range d.searches[n:] {
		if strings.Contains(q, "_raw IN") {
			t.Errorf("asked again: %s", q)
		}
	}
}

// Looking through the alerts of the last minutes for each test once took longer
// than the wait for the alert, which then looked as if it had never come.
func TestSplunkManyOldAlerts(t *testing.T) {
	d, s := newSplunkd(t)
	for i := range 200 {
		d.alert(s, fmt.Sprint("old", i), "Old", "search index=main a0=touch a1=marker | stats count by a0", -100, map[string]any{"a0": "touch"})
	}
	s.since = time.Unix(1798136000, 0)
	d.alert(s, "new", "New", "search index=main a0=touch a1=marker | stats count by a0", 10, map[string]any{"a0": "touch"})
	s.since = time.Unix(1798136000, 0)
	got, err := s.Alerts(t.Context(), []string{tok})
	if err != nil || len(got[tok]) != 1 || got[tok][0].RuleName != "New" {
		t.Fatalf("%v %v", got, err)
	}
	if len(d.searches) > 10 {
		t.Errorf("%d searches", len(d.searches))
	}
}

func TestSplunkRules(t *testing.T) {
	d, s := newSplunkd(t)
	on := func(q string, change map[string]any) map[string]any {
		m := map[string]any{"search": q, "disabled": false, "is_scheduled": true, "alert.track": true, "dispatch.earliest_time": "-5m", "alert_type": "number of events", "alert_comparator": "greater than", "alert_threshold": "0"}
		for k, v := range change {
			m[k] = v
		}
		return m
	}
	const find = "index=main a0=touch a1=marker"
	d.saved = map[string]map[string]any{
		"good": on(find, nil), "off": on(find, map[string]any{"disabled": true}), "unscheduled": on(find, map[string]any{"is_scheduled": false}),
		"hidden": on(find, map[string]any{"alert.track": false}), "counts": on(find+" | stats count", nil), "writes": on(find+" | outputlookup x", nil),
		"other": on("index=main process_name=curl", nil), "many": on(find, map[string]any{"alert_threshold": "5"}),
	}
	ctx := t.Context()
	ev, _ := s.Events(ctx, []string{tok})
	at := Attempt{Token: tok, Events: ev[tok]}
	for name, want := range map[string]struct {
		enabled               bool
		problem, trace, match string
	}{
		"good": {true, "", "", "ok"}, "off": {false, "", "", "ok"}, "unscheduled": {true, "no schedule", "", "ok"},
		"hidden": {true, "", "triggered alerts", "ok"}, "counts": {true, "", "counts", "error"}, "writes": {true, "", "", "error"},
		"other": {true, "", "", "process_name"}, "many": {true, "", "", "more than 5"},
	} {
		r, err := s.Rule(ctx, name)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if r.Enabled != want.enabled || !strings.Contains(r.Problem, want.problem) || (r.Problem != "") != (want.problem != "") || (r.Untraceable != "") != (want.trace != "") || !strings.Contains(r.Untraceable, want.trace) || r.Lookback != 5*time.Minute {
			t.Errorf("%s: %+v", name, r)
		}
		m, err := s.Match(ctx, r, at)
		switch want.match {
		case "ok":
			if err != nil || !m.OK {
				t.Errorf("%s: %+v %v", name, m, err)
			}
		case "error":
			if !errors.Is(err, ErrCannot) {
				t.Errorf("%s: %+v %v", name, m, err)
			}
		default:
			if err != nil || m.OK || !strings.Contains(m.Detail+strings.Join(m.MissingFields, " "), want.match) {
				t.Errorf("%s: %+v %v", name, m, err)
			}
		}
	}
	if _, err := s.Rule(ctx, "none"); !errors.Is(err, ErrNoRule) {
		t.Error(err)
	}
}

func TestSplunkChanges(t *testing.T) {
	event := Attempt{Token: tok, Events: []Event{{Fields: map[string]any{"a0": "touch", "a1": "marker", "a2": "/tmp/" + tok, "pid": "7", "type": []any{"EXECVE", "CWD"}, "host": "web-1"}}}}
	for search, want := range map[string]string{
		`index=main type=EXECVE a0=touch a1=other`:                   `index=main type=EXECVE a0=touch (a1=other OR a1="marker")`,
		`index=main process_name=touch | stats count by host a1=x`:   `index=main (process_name=touch OR a0="touch") | stats count by host a1=x`,
		`index=main a0="cat" a1="no | pipe"`:                         `index=main (a0="cat" OR a0="touch") (a1="no | pipe" OR a1="marker")`,
		`index=main a0=touch pid=99`:                                 ``, // would only fit this test
		`index=main a0=touch a2=x`:                                   ``, // a name that ProveFire made
		`index=main a0=touch NOT a1=marker`:                          ``,
		`index=main a0=touch a1!=marker`:                             ``,
		`index=main a0=x a1=y b=z`:                                   ``,
		`index=other host=elsewhere a0=touch a1=marker sourcetype=x`: ``,
		`index=main a0=touch "a1=text in a phrase"`:                  ``,
		`index=main a0=touch nothing=*`:                              ``,
		`index=main a0=TOU* a1=other`:                                `index=main a0=TOU* (a1=other OR a1="marker")`,
	} {
		got := ""
		if c := splunkChanges(search, event); len(c) > 0 {
			got = c[0].query
		}
		if got != want {
			t.Errorf("%s\n got %s\nwant %s", search, got, want)
		}
	}
}

func TestSplunkFixIsTried(t *testing.T) {
	d, s := newSplunkd(t)
	base := d.rows
	d.rows = func(q string) []map[string]any {
		if strings.HasSuffix(q, "| stats count") {
			return []map[string]any{{"count": fmt.Sprint(3 + 4*strings.Count(q, " OR a1="))}}
		}
		return base(strings.ReplaceAll(q, `(a1=other OR a1="marker")`, "a1=marker"))
	}
	d.saved["r"] = map[string]any{"search": "index=main a0=touch a1=other", "disabled": false, "is_scheduled": true, "alert.track": true}
	d.saved["off"] = map[string]any{"search": "index=main a0=touch a1=marker", "disabled": true, "alert.track": true}
	ctx := t.Context()
	ev, _ := s.Events(ctx, []string{tok})
	at := Attempt{Token: tok, Events: ev[tok]}
	r, _ := s.Rule(ctx, "r")
	f, err := s.Fix(ctx, r, at, []Named{{"everyday", Attempt{Token: "pfffffffffffffffff", Events: []Event{{Time: time.Now(), Fields: map[string]any{"_raw": "x"}}}}}})
	if err != nil || len(f) != 1 || !f[0].Tested || f[0].After != `index=main a0=touch (a1=other OR a1="marker")` || len(f[0].Quiet) != 1 || !strings.Contains(f[0].Note, "4 more events") {
		t.Errorf("%+v %v", f, err)
	}
	r, _ = s.Rule(ctx, "off")
	if f, err := s.Fix(ctx, r, at, nil); err != nil || len(f) != 1 || !strings.Contains(f[0].Title, "switched on") {
		t.Errorf("%+v %v", f, err)
	}
}

// Splunk got the event of the test only after the alert. So another event of the
// same group set it off, and that must not count as "the alarm works".
func TestSplunkAlertBeforeTheEventArrived(t *testing.T) {
	const find = "search index=main a0=touch a1=marker | stats count by a0"
	for after, want := range map[int]int{-30: 0, -3: 0, 0: 1, 10: 1} {
		d, s := newSplunkd(t)
		d.rank = "a0"
		d.alert(s, "groups", "Groups", find, after, map[string]any{"a0": "touch", "count": "3"})
		if got, err := s.Alerts(t.Context(), []string{tok}); err != nil || len(got[tok]) != want {
			t.Errorf("alert %d seconds after the event: %+v %v", after, got, err)
		}
	}
}

func TestSplunkTooManyAlertsIsNoSilence(t *testing.T) {
	d, s := newSplunkd(t)
	for i := range mostAlerts {
		d.alert(s, fmt.Sprint(i), "Noise", "search index=main x=y", 10)
	}
	if _, err := s.Alerts(t.Context(), []string{tok}); err == nil || !strings.Contains(err.Error(), "could be missing") {
		t.Error(err)
	}
}

// A search that Splunk ended early has a part of the answer.
func TestSplunkEndedEarly(t *testing.T) {
	if bad([]message{{"INFO", "Search auto-finalized after time limit (30 seconds) reached."}}) == nil || bad([]message{{"INFO", "Your timerange was substituted"}}) != nil {
		t.Error("the message of a search that ended early was not understood")
	}
}

func TestSplunkSearchesThatCannotBeTried(t *testing.T) {
	const find = "index=main a0=touch a1=marker"
	d, s := newSplunkd(t)
	s.alerts = "notable"
	on := func(m map[string]any) map[string]any {
		m["is_scheduled"], m["disabled"] = "1", "0"
		if m["alert.track"] == nil {
			m["alert.track"] = "1"
		}
		return m
	}
	d.saved["own time"] = on(map[string]any{"search": find + " earliest=-5m | stats count by a0"})
	d.saved["nowhere"] = on(map[string]any{"search": find, "alert.track": "0", "actions": "email"})
	d.saved["notable"] = on(map[string]any{"search": find, "alert.track": "0", "actions": "email, notable"})
	d.saved["custom"] = on(map[string]any{"search": find, "alert_type": "custom", "alert_condition": "search count > 5"})
	d.saved["fewer"] = on(map[string]any{"search": find, "alert_type": "number of events", "alert_comparator": "less than", "alert_threshold": "5"})
	d.saved["always"] = on(map[string]any{"search": find, "alert_type": "always"})
	d.saved["passed"] = on(map[string]any{"search": "index=main a1=other earliest=-5m"})
	get := func(name string) *Rule {
		r, err := s.Rule(t.Context(), name)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	if get("own time").Untraceable == "" || !get("own time").LookbackUnknown {
		t.Error("a search with its own time was taken for one that can be repeated")
	}
	if get("nowhere").Untraceable == "" || get("notable").Untraceable != "" {
		t.Error("it is not told apart whether an alert can be seen from outside")
	}
	ev, err := s.Events(t.Context(), []string{tok})
	if err != nil {
		t.Fatal(err)
	}
	for name, ok := range map[string]bool{"custom": false, "fewer": false, "passed": false, "always": true} {
		m, err := s.Match(t.Context(), get(name), Attempt{Token: tok, Events: ev[tok]})
		if m.OK != ok || !ok && !errors.Is(err, ErrCannot) {
			t.Errorf("%s: %+v %v", name, m, err)
		}
	}
}

// One event with a wrong date in the future must not look like contact for ever.
func TestSplunkContactInTheFuture(t *testing.T) {
	d, s := newSplunkd(t)
	d.rows = func(string) []map[string]any {
		return []map[string]any{{"host": "web-1", "lastTime": "4102444800", "recentTime": "1798137050"}}
	}
	if c, err := s.Heard(t.Context(), "web-1"); err != nil || c.Last.Unix() != 1798137050 {
		t.Errorf("%+v %v", c, err)
	}
}

// Nobody may take a change for harmless whose look-alike was never seen.
func TestSplunkFixSaysWhatWasNotTried(t *testing.T) {
	_, s := newSplunkd(t)
	f := s.judge(t.Context(), &Rule{raw: map[string]any{"search": "index=main"}}, nil, Fix{}, []Named{{Name: "normal"}})
	if !strings.Contains(f.Note, notTried) {
		t.Errorf("%+v", f)
	}
}
