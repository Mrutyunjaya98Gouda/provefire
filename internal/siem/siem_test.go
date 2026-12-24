package siem

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

const tok = "pf0123456789abcdef"

func env(string) string { return "secret" }

func TestClientRefusesUnsafeAddresses(t *testing.T) {
	for _, u := range []string{"", "ftp://a", "http://siem.example", "https://u:p@siem.example", "http://localhost.example"} {
		if _, err := newClient(u, TLS{}, nil); err == nil {
			t.Errorf("accepted %q", u)
		}
	}
	for _, u := range []string{"https://siem.example", "http://127.0.0.1:1", "http://localhost:1", "http://[::1]:1"} {
		if _, err := newClient(u, TLS{}, nil); err != nil {
			t.Errorf("%s: %v", u, err)
		}
	}
}

func fast(c *client) *client { c.wait = time.Millisecond; return c }

func TestClient(t *testing.T) {
	n := 0
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n++
		switch r.URL.Path {
		case "/busy":
			if n < 3 {
				w.WriteHeader(503)
				return
			}
			fmt.Fprint(w, `{"a":1}`)
		case "/move":
			http.Redirect(w, r, "/busy", 302)
		case "/text":
			fmt.Fprint(w, "hello")
		default:
			w.WriteHeader(403)
			fmt.Fprint(w, strings.Repeat("no ", 1000))
		}
	}))
	defer s.Close()
	c, err := newClient(s.URL, TLS{}, func(*http.Request) {})
	if err != nil {
		t.Fatal(err)
	}
	fast(c)
	var out map[string]int
	if err := c.call(context.Background(), "GET", "/busy", nil, &out); err != nil || out["a"] != 1 || n != 3 {
		t.Errorf("%v %v %d", err, out, n)
	}
	n = 0
	err = c.call(context.Background(), "GET", "/no", nil, nil)
	if !isStatus(err, 403) || n != 1 || len(err.Error()) > 500 {
		t.Errorf("%v, %d calls", err, n)
	}
	for _, p := range []string{"/move", "/text"} {
		if err := c.call(context.Background(), "GET", p, nil, &out); err == nil {
			t.Errorf("%s was accepted", p)
		}
	}
}

func TestPinnedCertificate(t *testing.T) {
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "{}") }))
	defer s.Close()
	right := sha256.Sum256(s.Certificate().Raw)
	for _, c := range []struct {
		t  TLS
		ok bool
	}{{TLS{PinSHA256: hex.EncodeToString(right[:])}, true}, {TLS{}, false}, {TLS{PinSHA256: strings.Repeat("0", 64)}, false}} {
		cl, err := newClient(s.URL, c.t, func(*http.Request) {})
		if err != nil {
			t.Fatal(err)
		}
		if err := fast(cl).call(context.Background(), "GET", "/", nil, nil); (err == nil) != c.ok {
			t.Errorf("%+v: %v", c.t, err)
		}
	}
	for _, bad := range []TLS{{PinSHA256: "00"}, {CAFile: "/no"}, {CAFile: "/etc/hostname"}, {CAFile: "a", PinSHA256: "b"}} {
		if _, err := newClient(s.URL, bad, nil); err == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
}

func TestCredentials(t *testing.T) {
	none := func(string) string { return "" }
	for _, c := range []struct {
		key, user, pass string
		get             func(string) string
		ok              bool
	}{
		{"K", "", "", env, true}, {"", "u", "P", env, true},
		{"K", "", "", none, false}, {"", "u", "P", none, false}, {"K", "u", "P", env, false}, {"", "", "", env, false},
	} {
		if _, err := credentials(c.key, c.user, c.pass, c.get); (err == nil) != c.ok {
			t.Errorf("%+v: %v", c, err)
		}
	}
}

func TestQueryFields(t *testing.T) {
	for q, want := range map[string][]string{
		`process.name:touch and process.args:"a:b c:d"`:     {"process.name", "process.args"},
		`@timestamp >= now-1h and not host.name : (a or b)`: {"@timestamp", "host.name"},
		`free text`: nil,
	} {
		if got := queryFields(q); !reflect.DeepEqual(got, want) {
			t.Errorf("%s: %v", q, got)
		}
	}
}

func TestLookup(t *testing.T) {
	m := map[string]any{"a": map[string]any{"b.c": 1.0}, "x.y": 2.0}
	if lookup(m, "a.b.c") != 1.0 || lookup(m, "x.y") != 2.0 || lookup(m, "a.z") != nil {
		t.Error("wrong")
	}
}

// fake answers like the parts of Elastic that ProveFire uses. The real one is
// tested in lab/.
func fake(t *testing.T, rule string, matchWithout bool) *Elastic {
	t.Helper()
	exceptions := true
	doc := `{"_source":{"@timestamp":"2026-12-23T10:00:00Z","process":{"working_directory":"/tmp/` + tok + `","name":"touch"},"kibana.alert.rule.uuid":"u1","kibana.alert.rule.name":"R"}}`
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if a := r.Header.Get("Authorization"); a != "ApiKey secret" {
			t.Errorf("authorization %q", a)
		}
		switch {
		case strings.HasSuffix(r.URL.Path, "/_has_privileges"):
			fmt.Fprint(w, `{"has_all_requested":true}`)
		case strings.HasSuffix(r.URL.Path, "/rules/preview"):
			var b map[string]any
			_ = json.NewDecoder(r.Body).Decode(&b)
			if b["id"] != nil || b["enabled"] != nil {
				t.Error("the preview got fields that Kibana refuses")
			}
			x, _ := b["exceptions_list"].([]any)
			exceptions = len(x) > 0
			fmt.Fprint(w, `{"previewId":"p","logs":[]}`)
		case strings.HasSuffix(r.URL.Path, "/_find"):
			fmt.Fprintf(w, `{"data":[%s]}`, rule)
		case strings.HasSuffix(r.URL.Path, "/rules"):
			w.WriteHeader(map[bool]int{true: 404, false: 400}[r.URL.Query().Has("rule_id")])
		case strings.Contains(r.URL.Path, "preview.alerts"):
			if matchWithout && !exceptions {
				fmt.Fprintf(w, `{"hits":{"hits":[%s]}}`, doc)
				return
			}
			fmt.Fprint(w, `{"hits":{"hits":[]}}`)
		default:
			// The second document does not hold the token and must be dropped.
			fmt.Fprintf(w, `{"hits":{"hits":[%s,{"_source":{"a":1}}]}}`, doc)
		}
	}))
	t.Cleanup(s.Close)
	e, err := NewElastic(ElasticConfig{Elasticsearch: s.URL, Kibana: s.URL, EventsIndex: "e-*", APIKeyEnv: "K", Space: "ops"}, env)
	if err != nil {
		t.Fatal(err)
	}
	fast(e.es)
	fast(e.kb)
	return e
}

func TestElastic(t *testing.T) {
	ctx := context.Background()
	rule := `{"id":"u1","name":"R","type":"query","enabled":true,"from":"now-5m","query":"process.name:touch and process.args:x","exceptions_list":[{"id":"1"}],
	 "execution_summary":{"last_execution":{"status":"failed","message":"boom"}}}`
	e := fake(t, rule, false)
	r, err := e.Rule(ctx, "R")
	if err != nil || r.Lookback != 5*time.Minute || !strings.Contains(r.Problem, "boom") || !r.Enabled {
		t.Fatalf("%+v %v", r, err)
	}
	ev, err := e.Events(ctx, []string{tok})
	if err != nil || len(ev[tok]) != 1 || ev[tok][0].Time.IsZero() {
		t.Fatalf("%+v %v", ev, err)
	}
	al, err := e.Alerts(ctx, []string{tok})
	if err != nil || len(al[tok]) != 1 || !r.Is(al[tok][0]) {
		t.Errorf("%+v %v", al, err)
	}
	a := Attempt{Token: tok, Events: ev[tok]}
	if m, err := e.Match(ctx, r, a); err != nil || m.OK || !reflect.DeepEqual(m.MissingFields, []string{"process.args"}) {
		t.Errorf("%+v %v", m, err)
	}
	if _, err := e.Match(ctx, r, Attempt{Token: tok}); !errors.Is(err, ErrCannot) {
		t.Error(err)
	}
	if _, err := e.Rule(ctx, "other"); !errors.Is(err, ErrNoRule) {
		t.Error(err)
	}
	e = fake(t, rule+","+rule, true)
	if _, err := e.Rule(ctx, "R"); err == nil {
		t.Error("two rules with one name were accepted")
	}
	if m, err := e.Match(ctx, r, a); err != nil || !strings.Contains(m.Detail, "exceptions") {
		t.Errorf("%+v %v", m, err)
	}
	e = fake(t, strings.Replace(rule, `"query","enabled"`, `"threshold","enabled"`, 1), false)
	if r, _ := e.Rule(ctx, "R"); r.Untraceable == "" {
		t.Error("a counting rule was taken as traceable")
	}
}

func TestDateMath(t *testing.T) {
	for s, want := range map[string]time.Duration{"65s": 65 * time.Second, "2h": 2 * time.Hour, "1d": 24 * time.Hour, "": 0, "x": 0, "-5m": 0, "5y": 0} {
		if got, _ := parseDateMath(s); got != want {
			t.Errorf("%q: %v", s, got)
		}
	}
}

func TestWazuh(t *testing.T) {
	ctx := context.Background()
	logins, matched, lowest := 0, "80792", 3
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/security/user/authenticate":
			logins++
			fmt.Fprintf(w, `{"data":{"token":"t%d"}}`, logins)
		case "/rules":
			if r.Header.Get("Authorization") != "Bearer t2" { // t1 has expired
				w.WriteHeader(401)
				return
			}
			if r.URL.Query().Get("rule_ids") == "1" {
				fmt.Fprint(w, `{"data":{"affected_items":[]}}`)
				return
			}
			fmt.Fprint(w, `{"data":{"affected_items":[{"level":3,"status":"enabled","description":"D"}]}}`)
		case "/manager/configuration":
			fmt.Fprintf(w, `{"data":{"affected_items":[{"alerts":{"log_alert_level":"%d"}}]}}`, lowest)
		case "/logtest":
			fmt.Fprintf(w, `{"data":{"output":{"rule":{"id":"%s"}}}}`, matched)
		}
	}))
	defer s.Close()
	dir := t.TempDir()
	p := filepath.Join(dir, "alerts.json")
	line := `{"timestamp":"2026-12-23T10:00:00.123+0000","rule":{"id":"80792","description":"D"},"full_log":"` + tok + `"}`
	_ = os.WriteFile(p, []byte(line+"\nnot json "+tok+"\n{\"half\":\""+tok), 0o600)
	w, err := NewWazuh(WazuhConfig{API: s.URL, User: "u", PasswordEnv: "P", Alerts: Lines{Command: []string{"cat", p}}}, env)
	if err != nil {
		t.Fatal(err)
	}
	r, err := w.Rule(ctx, "80792")
	if err != nil || !r.Enabled || r.Problem != "" || logins != 2 {
		t.Fatalf("%+v %v, %d logins", r, err, logins)
	}
	lowest = 4
	if r, err := w.Rule(ctx, "80792"); err != nil || !strings.Contains(r.Problem, "level 4") {
		t.Errorf("an alert that the manager never writes was not noticed: %+v %v", r, err)
	}
	if _, err := w.Rule(ctx, "1"); !errors.Is(err, ErrNoRule) {
		t.Error(err)
	}
	if _, err := w.Rule(ctx, "1&x=2"); err == nil {
		t.Error("accepted a rule that is not a number")
	}
	al, err := w.Alerts(ctx, []string{tok})
	if err != nil || len(al[tok]) != 1 || !r.Is(al[tok][0]) || al[tok][0].Time.IsZero() {
		t.Errorf("%+v %v", al, err)
	}
	if _, err := w.Events(ctx, []string{tok}); !errors.Is(err, ErrCannot) {
		t.Error(err)
	}
	host := []string{"type=A msg=audit(1.1:7): a", "type=B msg=audit(1.1:7): b", "type=A msg=audit(1.1:8): c"}
	if got := joinAudit(host); len(got) != 2 {
		t.Errorf("%q", got)
	}
	if m, err := w.Match(ctx, r, Attempt{HostLog: host}); err != nil || !m.OK {
		t.Errorf("%+v %v", m, err)
	}
	matched = "5"
	if m, err := w.Match(ctx, r, Attempt{HostLog: host}); err != nil || m.OK || !strings.Contains(m.Detail, "rule 5") {
		t.Errorf("%+v %v", m, err)
	}
	if _, err := w.Match(ctx, r, Attempt{}); !errors.Is(err, ErrCannot) {
		t.Error(err)
	}
}

func TestLinesFailures(t *testing.T) {
	for _, l := range []Lines{{File: "/no/such"}, {Command: []string{"false"}}, {Command: []string{"/no/such"}}} {
		if _, err := l.Find(context.Background(), []string{tok}); err == nil {
			t.Errorf("%+v: a failed read looked like no alert", l)
		}
	}
}

func TestFiles(t *testing.T) {
	p := filepath.Join(t.TempDir(), "a")
	_ = os.WriteFile(p, []byte(`{"rule":"R","time":"2026-12-23T10:00:00Z","output_fields":{"proc.cwd":"/tmp/`+tok+`"}}`+"\n"), 0o600)
	f, err := NewFiles(Lines{File: p}, Lines{}, "rule", "time")
	if err != nil {
		t.Fatal(err)
	}
	al, err := f.Alerts(context.Background(), []string{tok})
	if err != nil || len(al[tok]) != 1 || al[tok][0].RuleID != "R" {
		t.Errorf("%+v %v", al, err)
	}
	if _, err := NewFiles(Lines{}, Lines{}, "", ""); err == nil {
		t.Error("accepted no source")
	}
}

func TestWazuhRuleList(t *testing.T) {
	var asked []string
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/rules" {
			fmt.Fprint(w, `{"data":{"token":"t"}}`)
			return
		}
		q := r.URL.Query()
		asked = append(asked, q.Get("mitre")+q.Get("search"))
		fmt.Fprint(w, `{"data":{"affected_items":[{"id":1,"level":0,"status":"enabled"},{"id":2,"level":3,"status":"disabled"},{"id":3,"level":3,"status":"enabled","description":"D"}]}}`)
	}))
	defer s.Close()
	w, err := NewWazuh(WazuhConfig{API: s.URL, User: "u", PasswordEnv: "P", Alerts: Lines{File: "x"}}, env)
	if err != nil {
		t.Fatal(err)
	}
	l, err := w.Rules(t.Context(), []string{"T1087.001"}, "")
	if err != nil || len(l) != 2 || l[0] != (Listed{"3", "D", true}) || l[1].Enabled {
		t.Errorf("%+v %v", l, err)
	}
	if _, err := w.Rules(t.Context(), nil, "a&b=c"); err != nil || strings.Join(asked, " ") != "T1087.001 T1087 a&b=c" {
		t.Errorf("%q %v", asked, err)
	}
}
