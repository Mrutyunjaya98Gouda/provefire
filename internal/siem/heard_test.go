package siem

import (
	"context"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestElasticHeard(t *testing.T) {
	for name, c := range map[string]struct {
		answer string
		fails  bool
		last   bool
	}{
		"an event":       {`{"hits":{"hits":[{"_source":{"@timestamp":"2026-12-24T10:00:00Z"}}]}}`, false, true},
		"no event":       {`{"hits":{"hits":[]}}`, false, false},
		"only a part":    {`{"_shards":{"failed":1},"hits":{"hits":[]}}`, true, false},
		"not in time":    {`{"timed_out":true,"hits":{"hits":[]}}`, true, false},
		"may not read":   {"rights", true, false},
		"without a time": {`{"hits":{"hits":[{"_source":{}}]}}`, false, false},
	} {
		s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.HasSuffix(r.URL.Path, "_has_privileges") {
				fmt.Fprintf(w, `{"has_all_requested":%t}`, c.answer != "rights")
				return
			}
			fmt.Fprint(w, c.answer)
		}))
		e, err := NewElastic(ElasticConfig{Elasticsearch: s.URL, Kibana: s.URL, EventsIndex: "e-*", APIKeyEnv: "K"}, env)
		if err != nil {
			t.Fatal(err)
		}
		got, err := e.Heard(context.Background(), "web-1")
		if (err != nil) != c.fails || got.Last.IsZero() == c.last || got.Cut {
			t.Errorf("%s: %+v %v", name, got, err)
		}
		s.Close()
	}
}

func TestWazuhHeard(t *testing.T) {
	for items, c := range map[string]struct{ cut, fails bool }{
		`{"id":"1","status":"active","lastKeepAlive":"2026-12-24T10:00:00+00:00"}`:       {},
		`{"id":"1","status":"disconnected","lastKeepAlive":"2026-12-24T10:00:00+00:00"}`: {cut: true},
		`{"id":"1","status":"never_connected"}`:                                          {cut: true},
		``:                                                                               {fails: true},
		`{"id":"1","status":"active"},{"id":"2","status":"active"}`:                      {fails: true},
	} {
		s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/agents" {
				if r.URL.Query().Get("name") != "web 1" {
					t.Errorf("asked for %q", r.URL.RawQuery)
				}
				fmt.Fprintf(w, `{"data":{"affected_items":[%s]}}`, items)
				return
			}
			fmt.Fprint(w, `{"data":{"token":"t"}}`)
		}))
		w, err := NewWazuh(WazuhConfig{API: s.URL, User: "u", PasswordEnv: "P", Alerts: Lines{File: "x"}}, env)
		if err != nil {
			t.Fatal(err)
		}
		got, err := w.Heard(context.Background(), "web 1")
		if (err != nil) != c.fails || got.Cut != c.cut || !got.Last.IsZero() {
			t.Errorf("%s: %+v %v", items, got, err)
		}
		s.Close()
	}
}

// Linux audit writes the command line in hexadecimal, and only there is the token
// of a network connection.
func TestTokenInHexadecimal(t *testing.T) {
	p := filepath.Join(t.TempDir(), "archives.json")
	_ = os.WriteFile(p, []byte(`{"full_log":"proctitle=2F62696E00`+strings.ToUpper(hex.EncodeToString([]byte(tok)))+`"}`+"\n"), 0o600)
	got, err := Lines{File: p}.Find(context.Background(), []string{tok, "pf0000000000000000"})
	if err != nil || len(got[tok]) != 1 || len(got) != 1 {
		t.Errorf("%v %v", got, err)
	}
}
