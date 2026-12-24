package siem

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func fields(s string) map[string]any {
	var m map[string]any
	if err := json.Unmarshal([]byte(s), &m); err != nil {
		panic(err)
	}
	return m
}

const catEvent = `{"process":{"name":"cat","executable":"/usr/bin/cat","pid":7,"working_directory":"/var/tmp/` + tok + `","args":["cat","--show-all","/tmp/` + tok + `/x"],"parent":{"name":"bash"}},
"event":{"action":"executed","category":["process"],"type":["start"]},"host.os.type":"linux"}`

func TestKQL(t *testing.T) {
	ev := fields(catEvent)
	for q, want := range map[string]string{
		// "" means that it matches, otherwise the parts that are not true.
		`process.name: "cat"`:                                                   ``,
		`process.name: cat and event.category : process`:                        ``,
		`process.name:(dog or "cat")`:                                           ``,
		`process.name:c*t and host.os.type:"linux"`:                             ``,
		`process.name: "c*t"`:                                                   `process.name: "c*t"`,
		`event.action: (exec or fork) and process.name: "cat"`:                  `event.action: (exec or fork)`,
		`event.action:exec AND process.name:"dog"`:                              `event.action:exec|process.name:"dog"`,
		`(process.name:"dog" and event.action:"x") or process.name:"bird"`:      `process.name:"bird"`,
		`process.name:"dog" and not event.type:"end"`:                           `process.name:"dog"`,
		`process.name:"dog" and not event.type:"start"`:                         `never`,
		`not (event.type:"start" and process.name:"dog") and process.name:bird`: `process.name:bird`,
		`process.pid >= 7 and process.name:"dog"`:                               `process.name:"dog"`,
		`process.pid < 7`:                                                       `never`,
		`process.args:("a" and "b")`:                                            `process.args:("a" and "b")`,
		`process.args:(* and not "--show-all")`:                                 `process.args:(* and not "--show-all")`,
		`process.name: "say \"hi\" \\ and"`:                                     `process.name: "say \"hi\" \\ and"`,
	} {
		n, err := parseKQL(q)
		if err != nil {
			t.Errorf("%s: %v", q, err)
			continue
		}
		l, ok := n.lacking(ev)
		var got []string
		for _, x := range l {
			got = append(got, q[x.start:x.end])
		}
		if !ok {
			got = []string{"never"}
		}
		if strings.Join(got, "|") != want {
			t.Errorf("%s: %q", q, got)
		}
	}
	for _, q := range []string{"", "cat", "a:", ":b", "a:b c", "a:{b:c}", `a:"b`, "(a:b", "a:b)", "a:b and", "a*:b", `a:b\*c`, `a:"\u0041"`, "not", "a: b or", "a:b:c", strings.Repeat("(", 5000) + "a:b", strings.Repeat("not ", 5000) + "a:b"} {
		if n, err := parseKQL(q); err == nil {
			t.Errorf("%.40q was read as %+v", q, n)
		}
	}
}

func FuzzKQL(f *testing.F) {
	f.Add(`a:(b or "c") and not d >= 3`)
	f.Fuzz(func(t *testing.T, q string) {
		n, err := parseKQL(q)
		if err != nil {
			return
		}
		l, _ := n.lacking(map[string]any{"a": "x", "process.name": "cat"})
		for _, x := range l {
			if x.start < 0 || x.end > len(q) || x.start >= x.end {
				t.Fatalf("%q: %d to %d", q, x.start, x.end)
			}
		}
		for _, c := range changes(q, n, Attempt{Token: tok, Events: []Event{{Fields: map[string]any{"a": "x", "process.name": "cat"}}}}) {
			if _, err := parseKQL(c.query); err != nil {
				t.Fatalf("%q became %q, which cannot be read", q, c.query)
			}
		}
	})
}

func TestChanges(t *testing.T) {
	for q, want := range map[string]string{
		`process.name: "dog" and event.type: "start"`:                `(process.name: "dog" or process.name: "cat") and event.type: "start"`,
		`proc.exe: "/usr/bin/cat"`:                                   `(proc.exe: "/usr/bin/cat" or process.executable: "/usr/bin/cat")`,
		`event.action:"exec" and process.name:"dog"`:                 `(event.action:"exec" or event.action: "executed") and (process.name:"dog" or process.name: "cat")`,
		`process.args: "-A"`:                                         `(process.args: "-A" or process.args: "--show-all")`,
		`process.name:"dog" and event.action:"x" and event.type:"y"`: ``, // too much is different
		`process.parent.name: "zsh"`:                                 ``, // a rule for bash would fire all day
		`process.working_directory: "/root"`:                         ``, // it would only fit this test
		`process.pid: 3`:                                             ``,
		`not process.name: "cat"`:                                    ``,
		`unknown.field: *`:                                           ``,
	} {
		tree, err := parseKQL(q)
		if err != nil {
			t.Fatal(err)
		}
		got := ""
		for _, c := range changes(q, tree, Attempt{Token: tok, Events: []Event{{Fields: fields(catEvent)}}}) {
			got = c.query
			if strings.Contains(got, tok) {
				t.Errorf("%s: the mark of the test is in the change: %s", q, got)
			}
			break
		}
		if got != want {
			t.Errorf("%s\n got %s\nwant %s", q, got, want)
		}
	}
	// What a computer reports is text, never a part of the query.
	tree, _ := parseKQL(`process.name: "dog"`)
	c := changes(`process.name: "dog"`, tree, Attempt{Token: tok, Events: []Event{{Fields: map[string]any{"process.name": `x" or process.name: * or a: "`}}}})
	if len(c) != 1 || c[0].query != `(process.name: "dog" or process.name: "x\" or process.name: * or a: \"")` {
		t.Errorf("%+v", c)
	}
}

// kibana answers previews by reading the query itself.
func kibana(t *testing.T, events map[string]map[string]any, flood int) (*Elastic, *[]string) {
	t.Helper()
	var asked []string
	last := map[string]any{}
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var in map[string]any
		_ = json.NewDecoder(r.Body).Decode(&in)
		switch {
		case strings.HasSuffix(r.URL.Path, "_has_privileges"):
			fmt.Fprint(w, `{"has_all_requested":true}`)
		case strings.HasSuffix(r.URL.Path, "/rules/preview"):
			last = in
			asked = append(asked, in["query"].(string)+" "+in["from"].(string))
			fmt.Fprint(w, `{"previewId":"p1","logs":[]}`)
		case strings.HasSuffix(r.URL.Path, "/_count"):
			n := 3
			if strings.Contains(last["query"].(string), " or ") {
				n = flood
			}
			fmt.Fprintf(w, `{"count":%d,"_shards":{"failed":0}}`, n)
		case strings.HasSuffix(r.URL.Path, "/_search"):
			tree, err := parseKQL(last["query"].(string))
			if err != nil {
				t.Errorf("%v: %v", last["query"], err)
				return
			}
			q, _ := json.Marshal(in)
			for token, ev := range events {
				if l, ok := tree.lacking(ev); strings.Contains(string(q), token) && ok && len(l) == 0 {
					b, _ := json.Marshal(map[string]any{"hits": map[string]any{"hits": []any{map[string]any{"_source": map[string]any{"x": token}}}}})
					_, _ = w.Write(b)
					return
				}
			}
			fmt.Fprint(w, `{"hits":{"hits":[]}}`)
		default:
			t.Errorf("%s %s", r.Method, r.URL.Path)
		}
	}))
	t.Cleanup(s.Close)
	e, err := NewElastic(ElasticConfig{Elasticsearch: s.URL, Kibana: s.URL, EventsIndex: "logs-*", APIKeyEnv: "K"}, env)
	if err != nil {
		t.Fatal(err)
	}
	return e, &asked
}

func TestElasticFix(t *testing.T) {
	const other = "pffedcba9876543210"
	missed := Attempt{Token: tok, Events: []Event{{Time: time.Now(), Fields: fields(catEvent)}}}
	look := Named{"backup", Attempt{Token: other, Events: []Event{{Time: time.Now(), Fields: fields(strings.ReplaceAll(catEvent, tok, other))}}}}
	quiet := Named{"tail", Attempt{Token: "pf1111111111111111", Events: []Event{{Time: time.Now(), Fields: map[string]any{"process.name": "tail"}}}}}
	e, asked := kibana(t, map[string]map[string]any{tok: missed.Events[0].Fields, other: look.Events[0].Fields, quiet.Token: quiet.Events[0].Fields}, 100)
	raw := map[string]any{"id": "1", "type": "query", "language": "kuery", "query": `process.name: "dog"`, "max_signals": 100.0}
	got, err := e.Fix(t.Context(), &Rule{ID: "1", Enabled: true, raw: raw}, missed, []Named{look, quiet})
	if err != nil || len(got) != 1 {
		t.Fatalf("%+v %v", got, err)
	}
	f := got[0]
	if !f.Tested || f.After != `(process.name: "dog" or process.name: "cat")` || f.Before != `process.name: "dog"` || len(f.Wrong) != 1 || len(f.Quiet) != 1 || f.Quiet[0] != "tail" || f.Extra == nil || *f.Extra != 97 || !f.Many {
		t.Errorf("%+v", f)
	}
	if raw["query"] != `process.name: "dog"` {
		t.Error("the rule itself was changed")
	}
	if last := (*asked)[len(*asked)-1]; !strings.HasSuffix(last, "now-86400s") {
		t.Error(last)
	}
	// A rule that is only switched off needs no change of its query.
	raw["query"] = `process.name: "cat"`
	got, err = e.Fix(t.Context(), &Rule{ID: "1", raw: raw}, missed, nil)
	if err != nil || len(got) != 1 || got[0].After != "" || !strings.Contains(got[0].Title, "Switch the rule on") {
		t.Errorf("%+v %v", got, err)
	}
	for name, r := range map[string]map[string]any{
		"another language":  {"type": "query", "language": "lucene", "query": "a:b"},
		"no small change":   {"type": "query", "query": `user.name: "x"`},
		"not to be changed": {"type": "query", "query": `a:{b:c}`},
	} {
		if got, _ := e.Fix(t.Context(), &Rule{ID: "1", Enabled: true, raw: r}, missed, nil); len(got) != 0 {
			t.Errorf("%s: %+v", name, got)
		}
	}
}

func TestWazuhFixIsNotCalledTested(t *testing.T) {
	exe := "/usr/bin/cat"
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "authenticate") {
			fmt.Fprint(w, `{"data":{"token":"x"}}`)
			return
		}
		fmt.Fprintf(w, `{"data":{"output":{"rule":{"id":"80700"},"data":{"audit":{"exe":%q}}}}}`, exe)
	}))
	defer s.Close()
	w, err := NewWazuh(WazuhConfig{API: s.URL, User: "u", PasswordEnv: "P", Alerts: Lines{File: "x"}}, env)
	if err != nil {
		t.Fatal(err)
	}
	a := Attempt{HostLog: []string{"type=SYSCALL msg=audit(1.1:1): x"}}
	got, err := w.Fix(t.Context(), &Rule{ID: "1", Enabled: true}, a, nil)
	if err != nil || len(got) != 1 || got[0].Tested || !strings.Contains(got[0].After, "<if_sid>80700</if_sid>") || !strings.Contains(got[0].After, `^/usr/bin/cat$`) {
		t.Fatalf("%+v %v", got, err)
	}
	for _, exe = range []string{"/usr/bin/bash", "/tmp/a</field>", "/tmp/../x y", ""} {
		if got, _ := w.Fix(t.Context(), &Rule{ID: "1", Enabled: true}, a, nil); len(got) != 0 {
			t.Errorf("%s: %+v", exe, got)
		}
	}
}
