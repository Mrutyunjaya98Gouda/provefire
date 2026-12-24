package siem

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

const (
	ruleOK    = "73e01a99-5cd7-4139-a149-9f2736ff2ab5"
	ruleOther = "73e01a99-5cd7-4139-a149-000000000002"
	entra     = "00000000-0000-0000-0000-0000000000aa"
)

// azure stands in for three services of Microsoft. Its answers have the form of
// Microsoft's documents, because nobody here has the real one.
type azure struct {
	*httptest.Server
	alerts  []map[string]any
	rules   string // more rules, as JSON
	next    string
	partial bool
	expires int
	signIns int
	queries []string
}

func newAzure(t *testing.T) (*azure, *Sentinel) {
	a := &azure{expires: 3600}
	a.Server = httptest.NewServer(http.HandlerFunc(a.serve))
	t.Cleanup(a.Close)
	s, err := newSentinel(SentinelConfig{Tenant: entra, Client: entra, SecretEnv: "S", Subscription: entra, ResourceGroup: "my(Rg)", Workspace: "ws", WorkspaceID: entra, Tables: []string{"Event", "Syslog"}},
		func(string) string { return "hush" }, a.URL, a.URL, a.URL)
	if err != nil {
		t.Fatal(err)
	}
	s.logs.wait, s.rules.wait, s.login.wait = time.Millisecond, time.Millisecond, time.Millisecond
	return a, s
}

func (a *azure) serve(w http.ResponseWriter, r *http.Request) {
	switch {
	case strings.HasSuffix(r.URL.Path, "/oauth2/v2.0/token"):
		_ = r.ParseForm()
		if r.Form.Get("client_secret") != "hush" || r.Form.Get("grant_type") != "client_credentials" || !strings.HasSuffix(r.Form.Get("scope"), "/.default") {
			http.Error(w, `{"error":"invalid_client"}`, http.StatusUnauthorized)
			return
		}
		a.signIns++
		fmt.Fprintf(w, `{"token_type":"Bearer","expires_in":%d,"access_token":%q}`, a.expires, r.Form.Get("scope"))
	case strings.HasSuffix(r.URL.Path, "/alertRules"):
		if r.Header.Get("Authorization") != "Bearer "+azureRules+"/.default" || r.URL.Query().Get("api-version") == "" || !strings.Contains(r.URL.Path, "/resourceGroups/my(Rg)/") {
			http.Error(w, "no", http.StatusForbidden)
			return
		}
		if r.URL.Query().Get("page") == "" && a.next != "" {
			fmt.Fprintf(w, `{"value":[],"nextLink":%q}`, a.next)
			return
		}
		fmt.Fprintf(w, `{"value":[
{"name":%q,"kind":"Scheduled","properties":{"displayName":"Good","enabled":true,"query":"Event | where EventData has \"marker\" // x","queryPeriod":"P2DT1H30M","triggerOperator":"GreaterThan","triggerThreshold":0,"techniques":["T1059"]}},
{"name":%q,"kind":"Scheduled","properties":{"displayName":"Other","enabled":false,"query":"Event | where EventID == 7","queryPeriod":"PT5M","suppressionEnabled":true,"suppressionDuration":"PT1H"}},
{"name":"f","kind":"Fusion","properties":{"displayName":"Fusion","enabled":true}}%s]}`, ruleOK, ruleOther, a.rules)
	case strings.HasSuffix(r.URL.Path, "/query"):
		if r.Header.Get("Authorization") != "Bearer "+azureLogs+"/.default" {
			http.Error(w, "no", http.StatusForbidden)
			return
		}
		var in struct{ Query, Timespan string }
		_ = json.NewDecoder(r.Body).Decode(&in)
		a.queries = append(a.queries, in.Query+" @ "+in.Timespan)
		a.answer(w, in.Query)
	default:
		http.NotFound(w, r)
	}
}

func (a *azure) answer(w http.ResponseWriter, q string) {
	row := map[string]any{"TimeGenerated": "2026-12-24T10:00:01.5Z", "provefire_indexed": "2026-12-24T10:00:09Z", "Computer": "win1", "EventData": `<Data Name="CurrentDirectory">C:\x\` + tok + `\</Data> marker`, "Empty": ""}
	var rows []map[string]any
	switch {
	case strings.HasPrefix(q, "SecurityAlert"):
		rows = a.alerts
	case strings.Contains(q, "summarize last"):
		rows = []map[string]any{{"last": "2026-12-24T10:00:01Z"}}
	case strings.Contains(q, "EventID == 7"): // the rule for something else
	case strings.Contains(q, tok):
		rows = []map[string]any{row}
	}
	table := map[string]any{"name": "PrimaryResult"}
	var columns []map[string]string
	var data [][]any
	if len(rows) > 0 {
		for k := range rows[0] {
			columns = append(columns, map[string]string{"name": k, "type": "string"})
		}
	}
	for _, r := range rows {
		var d []any
		for _, c := range columns {
			d = append(d, r[c["name"]])
		}
		data = append(data, d)
	}
	table["columns"], table["rows"] = columns, data
	out := map[string]any{"tables": []any{table}}
	if a.partial {
		out["error"] = map[string]any{"code": "PartialError"}
	}
	_ = json.NewEncoder(w).Encode(out)
}

func sentinelAlert(rule, id string, more map[string]any) map[string]any {
	m := map[string]any{"SystemAlertId": id, "AlertName": "A name", "AlertType": entra + "_" + rule, "TimeGenerated": "2026-12-24T10:06:00Z", "StartTime": "2026-12-24T10:00:01.5Z", "EndTime": "2026-12-24T10:00:01.5Z", "ExtendedProperties": "{}"}
	for k, v := range more {
		m[k] = v
	}
	return m
}

func TestSentinelEventsAndAlerts(t *testing.T) {
	a, s := newAzure(t)
	const quiet = "pfffffffffffffffff"
	ev, err := s.Events(t.Context(), []string{tok, quiet})
	if err != nil || len(ev[tok]) != 1 || len(ev[quiet]) != 0 {
		t.Fatalf("%v %v", ev, err)
	}
	e := ev[tok][0]
	if late, ok := e.Late(); !ok || late != 7500*time.Millisecond || e.Fields["Empty"] != nil {
		t.Errorf("%v %+v", late, e)
	}
	if q := a.queries[0]; !strings.Contains(q, "(Event | where * has \""+tok+"\"") || !strings.Contains(q, "(Syslog |") {
		t.Error(q)
	}
	a.alerts = []map[string]any{
		sentinelAlert(ruleOK, "1", nil), sentinelAlert(ruleOK, "1", nil), // the same one, changed later
		sentinelAlert(ruleOther, "2", nil),
		sentinelAlert(entra, "3", map[string]any{"ExtendedProperties": `{"Custom Details":"` + tok + `"}`}), // of a rule that is gone
	}
	got, err := s.Alerts(t.Context(), []string{tok, quiet})
	if err != nil || len(got[tok]) != 2 || len(got[quiet]) != 0 || got[tok][0].RuleID != ruleOK || got[tok][1].RuleID != "" || got[tok][1].RuleName != "A name" {
		t.Errorf("%+v %v", got, err)
	}
	if a.signIns != 2 {
		t.Errorf("%d sign-ins for two services", a.signIns)
	}
	c, err := s.Heard(t.Context(), "win1")
	if err != nil || c.Last.IsZero() {
		t.Errorf("%+v %v", c, err)
	}
	// Half an answer must not look like silence.
	a.partial = true
	if _, err := s.Events(t.Context(), []string{quiet}); err == nil {
		t.Error("a part of an answer was taken as the whole")
	}
	if _, err := s.Alerts(t.Context(), []string{quiet}); err == nil {
		t.Error("a part of an answer was taken as the whole")
	}
}

func TestSentinelRules(t *testing.T) {
	a, s := newAzure(t)
	a.rules = `,{"name":"n1","kind":"NRT","properties":{"displayName":"Fast","enabled":true,"query":"Event\n| where x == \"| summarize\" // | count"}},
{"name":"n2","kind":"Scheduled","properties":{"displayName":"Counts","enabled":true,"query":"Event\n|  summarize count() by Computer","queryPeriod":"PT1H"}},
{"name":"n3","kind":"Scheduled","properties":{"displayName":"Good","enabled":true,"query":"x"}}`
	ctx := t.Context()
	good, err := s.Rule(ctx, ruleOK)
	if err != nil || !good.Enabled || good.Name != "Good" || good.Lookback != 49*time.Hour+30*time.Minute || good.Untraceable != "" {
		t.Fatalf("%+v %v", good, err)
	}
	if _, err := s.Rule(ctx, "Good"); err == nil || errors.Is(err, ErrNoRule) {
		t.Errorf("two rules with one name: %v", err)
	}
	if _, err := s.Rule(ctx, "None"); !errors.Is(err, ErrNoRule) {
		t.Error(err)
	}
	for name, want := range map[string]string{"Fast": "", "Counts": "summarize", "Fusion": "Fusion"} {
		if r, err := s.Rule(ctx, name); err != nil || (r.Untraceable == "") != (want == "") || !strings.Contains(r.Untraceable, want) {
			t.Errorf("%s: %+v %v", name, r, err)
		}
	}
	other, err := s.Rule(ctx, "Other")
	if err != nil || other.Enabled || !strings.Contains(other.Warning, "PT1H") {
		t.Errorf("%+v %v", other, err)
	}
	ev, _ := s.Events(ctx, []string{tok})
	at := Attempt{Token: tok, Events: ev[tok]}
	if m, err := s.Match(ctx, good, at); err != nil || !m.OK {
		t.Errorf("%+v %v", m, err)
	}
	if m, err := s.Match(ctx, other, at); err != nil || m.OK || m.Detail == "" {
		t.Errorf("%+v %v", m, err)
	}
	good.raw["threshold"] = 5
	if _, err := s.Match(ctx, good, at); !errors.Is(err, ErrCannot) {
		t.Errorf("the number of results was not taken into account: %v", err)
	}
	if l, err := s.Rules(ctx, []string{"T1059.001"}, ""); err != nil || len(l) != 1 || l[0].Ref != ruleOK {
		t.Errorf("%+v %v", l, err)
	}
	if l, err := s.Rules(ctx, nil, "o"); err != nil || len(l) != 4 || l[len(l)-1].Enabled {
		t.Errorf("%+v %v", l, err)
	}
	// The next page must not send the token elsewhere.
	a.next = "https://evil.example/x"
	if _, err := s.Rule(ctx, ruleOK); err == nil || errors.Is(err, ErrNoRule) {
		t.Error(err)
	}
	a.next = a.URL + s.path + "?api-version=1&page=2"
	if _, err := s.Rule(ctx, ruleOK); err != nil {
		t.Error(err)
	}
}

func TestSentinelSignInAndSettings(t *testing.T) {
	_, s := newAzure(t)
	s.secret = "wrong"
	if _, err := s.Events(t.Context(), []string{tok}); err == nil || strings.Contains(err.Error(), "wrong") {
		t.Errorf("%v", err)
	}
	ok := SentinelConfig{Tenant: entra, Client: entra, SecretEnv: "S", Subscription: entra, ResourceGroup: "rg", Workspace: "ws", WorkspaceID: entra, Tables: []string{"Event"}}
	full := func(string) string { return "x" }
	if _, err := NewSentinel(ok, full); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*SentinelConfig){
		"tenant": func(c *SentinelConfig) { c.Tenant = "../x" }, "group": func(c *SentinelConfig) { c.ResourceGroup = "a/b" },
		"workspace": func(c *SentinelConfig) { c.Workspace = "" }, "table": func(c *SentinelConfig) { c.Tables = []string{"Event | take 1"} },
		"no table": func(c *SentinelConfig) { c.Tables = nil }, "no secret": func(c *SentinelConfig) { c.SecretEnv = "" },
	} {
		c := ok
		change(&c)
		if _, err := NewSentinel(c, full); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	for in, want := range map[string]time.Duration{"PT5M": 5 * time.Minute, "P1D": 24 * time.Hour, "PT1H30S": time.Hour + 30*time.Second} {
		if d, err := isoDuration(in); err != nil || d != want {
			t.Errorf("%s: %v %v", in, d, err)
		}
	}
	for _, in := range []string{"", "P", "PT", "5m", "P1Y"} {
		if _, err := isoDuration(in); err == nil {
			t.Errorf("%q was accepted", in)
		}
	}
}

// Events reach Sentinel some minutes late. An alert from before that was set off
// by something else, even if the rule would find the event now.
func TestSentinelAlertBeforeTheEventArrived(t *testing.T) {
	for at, want := range map[string]int{"2026-12-24T10:00:05Z": 0, "2026-12-24T10:00:09Z": 1, "2026-12-24T10:06:00Z": 1} {
		a, s := newAzure(t)
		a.alerts = []map[string]any{
			sentinelAlert(ruleOK, "1", map[string]any{"TimeGenerated": "2026-12-24T11:00:00Z"}), // changed later
			sentinelAlert(ruleOK, "1", map[string]any{"TimeGenerated": at}),
		}
		if got, err := s.Alerts(t.Context(), []string{tok}); err != nil || len(got[tok]) != want {
			t.Errorf("alert at %s: %+v %v", at, got, err)
		}
	}
	a, s := newAzure(t)
	for i := range mostAlerts {
		a.alerts = append(a.alerts, sentinelAlert(ruleOther, fmt.Sprint(i), nil))
	}
	a.alerts = a.alerts[:mostAlerts]
	if _, err := s.Alerts(t.Context(), nil); err == nil || !strings.Contains(err.Error(), "could be missing") {
		t.Error(err)
	}
}
