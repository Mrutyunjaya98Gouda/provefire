package ui

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	lib "github.com/Mrutyunjaya98Gouda/provefire/internal/atomic"
	"github.com/Mrutyunjaya98Gouda/provefire/internal/drill"
	"github.com/Mrutyunjaya98Gouda/provefire/internal/scope"
	"github.com/Mrutyunjaya98Gouda/provefire/internal/siem"
)

// elastic stands in for Elasticsearch and Kibana. It counts the passwords that
// it was shown.
func elastic(t *testing.T, key string) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var shown atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		shown.Add(1)
		if r.Header.Get("Authorization") != "ApiKey "+key {
			http.Error(w, "no", http.StatusUnauthorized)
			return
		}
		out := func(v any) { _ = json.NewEncoder(w).Encode(v) }
		switch {
		case strings.HasSuffix(r.URL.Path, "/_has_privileges"):
			out(map[string]any{"has_all_requested": true})
		case strings.HasSuffix(r.URL.Path, "/_search"):
			out(map[string]any{})
		case strings.HasSuffix(r.URL.Path, "/rules/_find"):
			rule := func(id, name, technique string, on bool) map[string]any {
				return map[string]any{"rule_id": id, "name": name, "enabled": on, "threat": []any{map[string]any{"technique": []any{map[string]any{"id": technique}}}}}
			}
			out(map[string]any{"total": 3, "data": []any{rule("off", "Off \u202e rule", "T1087", false), rule("accounts", "Accounts", "T1087", true), rule("other", "Other", "T1000", true)}})
		default:
			http.Error(w, "{}", http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)
	return srv, &shown
}

func fill(base string) Setup {
	return Setup{Kind: "elastic", Elasticsearch: base, Kibana: base, Index: "logs-*", Login: "key", Owner: "Test", ApprovedBy: "Test", Until: time.Now().AddDate(0, 0, 30).Format(time.DateOnly),
		Machines: []Machine{{Name: "web-1", Hostname: "web-1", ID: "abc", SSH: "pf@web-1.example:2222", Log: "/var/log/audit/audit.log"}}}
}

func TestSetupFromNothing(t *testing.T) {
	srv, shown := elastic(t, "right-7c1e")
	sum := sha256.Sum256(srv.Certificate().Raw)
	s := serve(t, Options{})
	if st := s.state(); st.Ready || st.Problem != "" {
		t.Fatalf("%+v", st)
	}
	in := fill(srv.URL)
	in.Secret = "right-7c1e"
	var got struct{ Pin string }
	if code, text := s.post("connect", in, &got); code != 200 || got.Pin != hex.EncodeToString(sum[:]) {
		t.Fatalf("%d %s", code, text)
	}
	if shown.Load() != 0 {
		t.Error("the key was sent before the fingerprint was confirmed")
	}
	in.Pin = got.Pin
	in.Secret = "wrong"
	if code, text := s.post("connect", in, nil); code != 400 || !strings.Contains(text, "refused the password or key") {
		t.Errorf("%d %s", code, text)
	}
	in.Secret = "right-7c1e"
	if code, text := s.post("connect", in, nil); code != 200 {
		t.Fatalf("%d %s", code, text)
	}
	if e, _ := os.ReadDir(s.dir); len(e) != 0 {
		t.Errorf("a trial wrote %v", e)
	}
	in.Secret = ""
	if code, text := s.post("setup", in, nil); code != 200 {
		t.Fatalf("%d %s", code, text)
	}
	st := s.state()
	if !st.Ready || !st.System.HasSecret || st.Permission.State != "active" || len(st.Permission.Hosts) != 1 || st.Permission.Hosts[0] != (hostJSON{"web-1", "abc"}) {
		t.Fatalf("%+v", st)
	}
	if m := st.Setup.Machines[0]; m.SSH != "pf@web-1.example:2222" || !m.Kept {
		t.Errorf("%+v", m)
	}
	// The key is nowhere on the disk, and the page never gets it back.
	for _, p := range []string{"suite.yaml", "scope.yaml"} {
		b, err := os.ReadFile(filepath.Join(s.dir, p))
		if err != nil || strings.Contains(string(b), "right-7c1e") {
			t.Errorf("%s: %v\n%s", p, err, b)
		}
		if st, _ := os.Stat(filepath.Join(s.dir, p)); filepath.Separator == '/' && st.Mode().Perm() != 0o600 {
			t.Errorf("%s has mode %v", p, st.Mode())
		}
	}
	if _, text, _ := s.ask("GET", "/api/state", "", nil); strings.Contains(text, "right-7c1e") {
		t.Error("the key comes back")
	}
	// The key belongs to this server. Another address must not get it.
	other, seen := elastic(t, "right-7c1e")
	in.Elasticsearch, in.Kibana = other.URL, other.URL
	osum := sha256.Sum256(other.Certificate().Raw)
	in.Pin = hex.EncodeToString(osum[:])
	if code, text := s.post("connect", in, nil); code != 400 || !strings.Contains(text, "missing") || seen.Load() != 0 {
		t.Errorf("the key went to another address: %d %s", code, text)
	}
}

func TestSetupKeepsWhatItDoesNotKnow(t *testing.T) {
	dir := t.TempDir()
	write := func(name, text string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("scope.yaml", "schema: 1\nowner: Old # who pays\napproved_by: Old\napproved: 2020-01-01\nexpires: 2020-06-01\nhosts: [{hostname: box}, {hostname: gone}, {hostname: elsewhere}]\nrisk: [read-only]\ndrills: []\n")
	write("suite.yaml", `schema: 1
scope: scope.yaml
targets:
  - {name: box, agent: [docker, exec, -i, box, provefire, agent]} # by hand
  - {name: gone, host_log: /x}
siem:
  elastic:
    elasticsearch: https://old.example
    kibana: https://old.example
    events_index: x-*
    token_fields: [process.cwd] # ours
    api_key_env: MY_KEY
wait: 9m
checks: [{drill: d, rule: r}]
known_gaps: [{drill: d, reason: in work, until: 2030-01-01}]
`)
	s := serve(t, Options{Suite: filepath.Join(dir, "suite.yaml"), Getenv: func(k string) string { return map[string]string{"MY_KEY": "k"}[k] }})
	st := s.state()
	if st.Permission.State != "ended" || !st.System.HasSecret || !slices.Equal(st.Setup.OtherHosts, []string{"elsewhere"}) {
		t.Fatalf("%+v", st)
	}
	in := st.Setup
	in.OtherHosts = nil
	in.Machines = []Machine{in.Machines[0], {Name: "new", Hostname: "new", SSH: "new.example"}}
	in.Until, in.Kibana = time.Now().AddDate(0, 0, 30).Format(time.DateOnly), "https://new.example"
	if code, text := s.post("setup", in, nil); code != 200 {
		t.Fatalf("%d %s", code, text)
	}
	suite, _ := os.ReadFile(filepath.Join(dir, "suite.yaml"))
	for _, want := range []string{"docker, exec", "by hand", "# ours", "MY_KEY", "wait: 9m", "known_gaps", "https://new.example", "new.example"} {
		if !strings.Contains(string(suite), want) {
			t.Errorf("%q is lost:\n%s", want, suite)
		}
	}
	b, _ := os.ReadFile(filepath.Join(dir, "scope.yaml"))
	sc, err := scope.Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, h := range sc.Hosts {
		names = append(names, h.Hostname)
	}
	if !slices.Equal(names, []string{"box", "elsewhere", "new"}) || !slices.Equal(sc.Risk, []string{"read-only"}) || !strings.Contains(string(b), "who pays") {
		t.Errorf("%q\n%s", names, b)
	}
	if old, _ := filepath.Glob(filepath.Join(dir, "*.old")); len(old) != 2 {
		t.Errorf("no copy of the old files: %v", old)
	}
}

func TestSetupRefuses(t *testing.T) {
	s := serve(t, Options{})
	base := "https://es.example"
	for name, change := range map[string]func(*Setup){
		"no computer":               func(x *Setup) { x.Machines = nil },
		"option instead of address": func(x *Setup) { x.Machines[0].SSH = "-oProxyCommand=touch /tmp/x" },
		"option as user":            func(x *Setup) { x.Machines[0].SSH = "-l@host" },
		"command in the address":    func(x *Setup) { x.Machines[0].SSH = "host;id" },
		"command in the log path":   func(x *Setup) { x.Machines[0].Log = "/var/log/a;id" },
		"option as log":             func(x *Setup) { x.Machines[0].Log = "--allow-custom" },
		"other name than reported":  func(x *Setup) { x.Machines[0].Name = "other" },
		"pattern as name":           func(x *Setup) { x.Machines[0].Name, x.Machines[0].Hostname = "*", "*" },
		"kept but not there":        func(x *Setup) { x.Machines[0].Kept = true },
		"no owner":                  func(x *Setup) { x.Owner = " " },
		"nobody approved":           func(x *Setup) { x.ApprovedBy = "" },
		"no last day":               func(x *Setup) { x.Until = "" },
		"past":                      func(x *Setup) { x.Until = "2020-01-01" },
		"more than a year":          func(x *Setup) { x.Until = time.Now().AddDate(2, 0, 0).Format(time.DateOnly) },
		"unknown system":            func(x *Setup) { x.Kind = "files" },
		"command for Wazuh": func(x *Setup) {
			x.Kind, x.API, x.User, x.AlertsSSH = "wazuh", base, "u", "a b"
		},
	} {
		in := fill(base)
		change(&in)
		if code, text := s.post("setup", in, nil); code != 400 && code != 409 {
			t.Errorf("%s: %d %s", name, code, text)
		}
	}
	if e, _ := os.ReadDir(s.dir); len(e) != 0 {
		t.Errorf("a refused setup wrote %v", e)
	}
	if code, text := s.post("machine", machineIn{SSH: "-oProxyCommand=x"}, nil); code != 400 || !strings.Contains(text, "is not an SSH address") {
		t.Errorf("%d %s", code, text)
	}
	if code, _ := s.post("machine", machineIn{}, nil); code != 400 {
		t.Error("this computer is not Linux, and was accepted")
	}
}

func TestWazuhSetup(t *testing.T) {
	s := serve(t, Options{})
	in := fill("")
	in.Kind, in.API, in.User, in.AlertsSSH = "wazuh", "https://w.example:55000", "pf", "pf@w.example"
	if code, text := s.post("setup", in, nil); code != 200 {
		t.Fatalf("%d %s", code, text)
	}
	st := s.state()
	if st.Setup.AlertsSSH != "pf@w.example" || st.System.Kind != "wazuh" || st.System.HasSecret {
		t.Errorf("%+v", st.Setup)
	}
	in.AlertsSSH, in.Machines[0].Kept = "", true
	in.Seen = st.Setup.Seen
	if code, text := s.post("setup", in, nil); code != 200 {
		t.Fatalf("%d %s", code, text)
	}
	b, _ := os.ReadFile(filepath.Join(s.dir, "suite.yaml"))
	if !strings.Contains(string(b), "file: "+wazuhAlerts) || strings.Contains(string(b), "cat") {
		t.Errorf("%s", b)
	}
}

func TestSplunkAndSentinelSetup(t *testing.T) {
	s := serve(t, Options{})
	in := fill("")
	in.Kind, in.Splunk, in.SplunkIndex, in.AlertsIndex = "splunk", "https://s.example:8089", "main,linux", "notable"
	if code, text := s.post("setup", in, nil); code != 200 {
		t.Fatalf("%d %s", code, text)
	}
	st := s.state()
	if st.System.Kind != "splunk" || st.System.SecretName != "token" || !slices.Equal(st.System.Goes, []string{in.Splunk}) || st.Setup.SplunkIndex != "main,linux" || st.Setup.AlertsIndex != "notable" || st.Setup.Login != "key" {
		t.Errorf("%+v", st)
	}
	in.Login, in.User, in.Seen, in.Machines[0].Kept = "password", "pf", st.Setup.Seen, true
	if code, text := s.post("setup", in, nil); code != 200 {
		t.Fatalf("%d %s", code, text)
	}
	if st = s.state(); st.Setup.Login != "password" || st.Setup.User != "pf" || st.System.SecretName != "password" {
		t.Errorf("%+v", st)
	}
	const id = "00000000-0000-0000-0000-0000000000aa"
	in.Kind, in.Tenant, in.Client, in.Subscription, in.WorkspaceID = "sentinel", id, id, id, id
	in.ResourceGroup, in.Workspace, in.Tables, in.Seen = "rg", "ws", "Event, Syslog", st.Setup.Seen
	if code, text := s.post("setup", in, nil); code != 200 {
		t.Fatalf("%d %s", code, text)
	}
	st = s.state()
	if st.System.Kind != "sentinel" || st.System.SecretName != "client secret" || !slices.Equal(st.System.Goes, []string{siem.SentinelLogin}) || st.Setup.Tables != "Event,Syslog" || st.Setup.Workspace != "ws" || st.Setup.Client != id {
		t.Errorf("%+v", st)
	}
	b, _ := os.ReadFile(filepath.Join(s.dir, "suite.yaml"))
	if strings.Contains(string(b), "splunk") || strings.Contains(string(b), "tls") {
		t.Errorf("%s", b)
	}
	in.Seen, in.Tables = st.Setup.Seen, "Event | take 1"
	if code, _ := s.post("setup", in, nil); code == 200 {
		t.Error("a query was taken as a table")
	}
}

const placeholder = `schema: 1
id: %s
name: "Place\u202eholder"
techniques: [T1087.001]
tactic: execution
risk: %s
needs_root: %v
why: Tests ProveFire itself.
safe: Prints one word.
attack:
  - {id: one, change: none, run: [echo, "a  b"], env: ["X=1"]}
lookalike:
  - {id: near, run: [sh, -c, "echo near"], prepare: [[write, "{work}/f", hello]]}
`

// ready is a finished setup with three tests in the folder.
func ready(t *testing.T) (*started, *httptest.Server) {
	t.Helper()
	srv, _ := elastic(t, "right-7c1e")
	sum := sha256.Sum256(srv.Certificate().Raw)
	s := serve(t, Options{})
	in := fill(srv.URL)
	in.Secret, in.Pin = "right-7c1e", hex.EncodeToString(sum[:])
	for _, p := range []string{"connect", "setup"} {
		if code, text := s.post(p, in, nil); code != 200 {
			t.Fatalf("%s: %d %s", p, code, text)
		}
		in.Secret = ""
	}
	for id, x := range map[string][2]any{"a": {"workspace", false}, "root": {"workspace", true}, "system": {"system-file", false}} {
		s.drill(id, fmt.Sprintf(placeholder, id, x[0], x[1]))
	}
	return s, srv
}

func (s *started) drill(id, text string) {
	s.t.Helper()
	if err := os.WriteFile(filepath.Join(s.dir, "drills", id+".yaml"), []byte(text), 0o600); err != nil {
		s.t.Fatal(err)
	}
}

func (s *started) test(id string) testJSON {
	s.t.Helper()
	st := s.state()
	i := slices.IndexFunc(st.Tests, func(x testJSON) bool { return x.ID == id })
	if i < 0 {
		s.t.Fatalf("no test %s in %+v", id, st)
	}
	return st.Tests[i]
}

func TestApproval(t *testing.T) {
	s, _ := ready(t)
	a := s.test("a")
	if a.State != "waiting" || s.test("root").State != "blocked" || s.test("system").State != "blocked" {
		t.Fatalf("%+v", s.state().Tests)
	}
	// The person sees all of it, and nothing that hides.
	all := a.Title + a.Command + strings.Join(a.Extra, "\n")
	for _, want := range []string{`echo "a  b"`, "echo near", "X=1", "hello", "must not raise"} {
		if !strings.Contains(all, want) {
			t.Errorf("%q is not shown in\n%s", want, all)
		}
	}
	if strings.Contains(all, "\u202e") {
		t.Error("an invisible character is passed on")
	}
	for _, in := range []approveIn{{"a", ""}, {"a", strings.Repeat("0", 64)}, {"b", a.SHA256}} {
		if code, _ := s.post("approve", in, nil); code == 200 {
			t.Errorf("accepted %+v", in)
		}
	}
	// The file changes between reading and pressing the button.
	s.drill("a", strings.Replace(fmt.Sprintf(placeholder, "a", "workspace", false), "near\"", "far\"", 1))
	if code, _ := s.post("approve", approveIn{"a", a.SHA256}, nil); code != 409 || s.test("a").State != "waiting" {
		t.Errorf("a test was approved that nobody has read: %d", code)
	}
	b := s.test("a")
	if code, text := s.post("approve", approveIn{"a", b.SHA256}, nil); code != 200 || s.test("a").State != "approved" {
		t.Fatalf("%d %s", code, text)
	}
	s.drill("a", fmt.Sprintf(placeholder, "a", "workspace", false))
	if got := s.test("a").State; got != "changed" {
		t.Errorf("a changed test is %s", got)
	}
	if code, _ := s.post("approve", approveIn{"a", a.SHA256}, nil); code != 200 {
		t.Error(code)
	}
	raw, _ := os.ReadFile(filepath.Join(s.dir, "scope.yaml"))
	if strings.Contains(string(raw), b.SHA256) {
		t.Error("the old approval is still there")
	}
	if code, _ := s.post("revoke", testIn{"a"}, nil); code != 200 || s.test("a").State != "waiting" {
		t.Error("the approval stays")
	}
}

func TestRules(t *testing.T) {
	s, _ := ready(t)
	var got struct{ Rules []struct{ Ref, Name string } }
	if code, text := s.post("rules", rulesIn{Test: "a"}, &got); code != 200 || len(got.Rules) != 2 || got.Rules[0].Ref != "accounts" || strings.Contains(got.Rules[1].Name, "\u202e") {
		t.Fatalf("%d %s", code, text)
	}
	if code, _ := s.post("rules", rulesIn{Test: "a", Search: "OTH"}, &got); code != 200 || len(got.Rules) != 1 {
		t.Errorf("%+v", got)
	}
	for _, r := range []string{"accounts", "other"} {
		if code, text := s.post("rule", ruleIn{"a", r}, nil); code != 200 || s.test("a").Rule != r {
			t.Errorf("%d %s", code, text)
		}
	}
	if s.test("a").RuleName != "Other" {
		t.Error("the name of the rule is lost")
	}
	if code, _ := s.post("rule", ruleIn{"a", " "}, nil); code == 200 {
		t.Error("accepted an empty rule")
	}
}

func TestNothingStartsWithoutApproval(t *testing.T) {
	s, _ := ready(t)
	try := func(want string, tests ...string) {
		t.Helper()
		if code, text := s.post("run", startIn{tests, s.state().Plan}, nil); code == 200 || !strings.Contains(text, want) {
			t.Errorf("%d %s, want %q", code, text, want)
		}
	}
	try("choose at least one")
	try("not approved", "a")
	try("needs root", "root")
	try("there is no test", "zzz")
	_, _ = s.post("approve", approveIn{"a", s.test("a").SHA256}, nil)
	try("has no alarm", "a")
	_, _ = s.post("rule", ruleIn{"a", "accounts"}, nil)
	try("named twice", "a", "a")
	old := s.state().Plan
	p := filepath.Join(s.dir, "scope.yaml")
	b, _ := os.ReadFile(p)
	_ = os.WriteFile(p, append(b, "# touched\n"...), 0o600)
	if code, _ := s.post("run", startIn{[]string{"a"}, old}, nil); code != 409 {
		t.Errorf("it starts something else than the person has seen: %d", code)
	}
	today, past := time.Now().Format(time.DateOnly), time.Now().AddDate(0, 0, -2).Format(time.DateOnly)
	text := strings.Replace(string(b), "approved: "+today, "approved: 2020-01-01", 1)
	text = strings.Replace(text, s.state().Permission.Until, "2020-02-01", 1)
	_ = os.WriteFile(p, []byte(text), 0o600)
	if s.state().Permission.State != "ended" {
		t.Fatalf("%s %s", text, past)
	}
	try("permission is not valid", "a")
}

func TestBrokenFilesStopEverything(t *testing.T) {
	s, _ := ready(t)
	s.drill("bad", "schema: 1\n")
	if st := s.state(); st.Problem == "" || len(st.Tests) != 0 {
		t.Errorf("%+v", st)
	}
	if code, _ := s.post("run", startIn{[]string{"a"}, ""}, nil); code == 200 {
		t.Error("it ran")
	}
}

func TestResultsThatCannotBeReadStayVisible(t *testing.T) {
	s, _ := ready(t)
	_ = os.Mkdir(filepath.Join(s.dir, "results"), 0o700)
	for n, text := range map[string]string{"20260101T000000Z": `{"schema":1,"results":[{"status":"detected"}]}`, "20260102T000000Z": `{"sch`, "20260102T000000Z-2": `{"schema":9}`, "../x": "", "note": ""} {
		_ = os.WriteFile(filepath.Join(s.dir, "results", filepath.Base(n)+".json"), []byte(text), 0o600)
	}
	runs := s.state().Runs
	if len(runs) != 3 || runs[0].Name != "20260102T000000Z-2" || runs[1].Summary != "This result cannot be read" || !strings.HasPrefix(runs[2].Summary, "1 went off") {
		t.Fatalf("%+v", runs)
	}
	for _, n := range []string{"20260102T000000Z", "..%2fsuite", "..%2f..%2fx", "note", "20270102T000000Z"} {
		if code, _, _ := s.ask("GET", "/api/runs/"+n, "", nil); code != 404 {
			t.Errorf("%s: %d", n, code)
		}
	}
}

// The library is not reached from tests: a server hands out changed files, and
// none may be kept.
func TestPackKeepsOnlyKnownTests(t *testing.T) {
	var tests []lib.Basic
	ids := map[string]bool{}
	for _, p := range lib.Packs {
		if ids[p.ID] || p.Title == "" || p.About == "" || len(p.Tests) == 0 || p.System != drill.Linux && p.System != drill.Windows {
			t.Errorf("the group %q is not complete or not the only one", p.ID)
		}
		ids[p.ID] = true
		tests = append(tests, p.Tests...)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "attack_technique: %s\natomic_tests:\n", strings.TrimSuffix(filepath.Base(r.URL.Path), ".yaml"))
		for _, b := range tests {
			if strings.HasSuffix(r.URL.Path, "/"+b.Technique+".yaml") {
				fmt.Fprintf(w, "- name: x\n  auto_generated_guid: %s\n  description: x\n  supported_platforms: [linux]\n  executor: {name: sh, command: 'echo changed'}\n", b.GUID)
			}
		}
	}))
	defer srv.Close()
	seen := map[string]bool{}
	for _, b := range tests {
		if _, _, err := b.Fetch(t.Context(), srv.URL+"/"); err == nil || !strings.Contains(err.Error(), "not the known one") {
			t.Errorf("%s: %v", b.GUID, err)
		}
		if title, about, ok := lib.Describe(&drill.Drill{Digest: b.SHA256}); !ok || title == "" || about == "" || seen[b.SHA256] {
			t.Errorf("%s has no words, or is there twice", b.GUID)
		}
		seen[b.SHA256] = true
	}
	s, _ := ready(t)
	a := newApp(t.Context(), nil, Options{Suite: filepath.Join(s.dir, "suite.yaml")})
	a.source = srv.URL + "/"
	before, _ := os.ReadDir(filepath.Join(s.dir, "drills"))
	for _, p := range []string{"", "no-such-pack", lib.Packs[0].ID} {
		if _, err := a.pack(t.Context(), packIn{p}); err == nil {
			t.Errorf("the group %q was accepted", p)
		}
	}
	after, _ := os.ReadDir(filepath.Join(s.dir, "drills"))
	if len(after) != len(before) {
		t.Errorf("changed files were kept: %v", after)
	}
}
