package siem

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Elasticsearch answers 200 in all of these cases, and the list is empty or
// incomplete. That is not "no alert".
func TestIncompleteAnswerIsAnError(t *testing.T) {
	for name, c := range map[string]struct{ search, rights string }{
		"timed out":     {`{"timed_out":true,"hits":{"hits":[]}}`, `{"has_all_requested":true}`},
		"failed shards": {`{"_shards":{"total":2,"failed":1},"hits":{"hits":[]}}`, `{"has_all_requested":true}`},
		"no rights":     {`{"hits":{"hits":[]}}`, `{"has_all_requested":false}`},
	} {
		s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.HasSuffix(r.URL.Path, "_has_privileges") {
				fmt.Fprint(w, c.rights)
				return
			}
			fmt.Fprint(w, c.search)
		}))
		e, err := NewElastic(ElasticConfig{Elasticsearch: s.URL, Kibana: s.URL, EventsIndex: "e-*", APIKeyEnv: "K"}, env)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := e.Alerts(context.Background(), []string{tok}); err == nil {
			t.Errorf("%s: alerts looked complete", name)
		}
		if _, err := e.Events(context.Background(), []string{tok}); err == nil {
			t.Errorf("%s: events looked complete", name)
		}
		s.Close()
	}
}

// A line that holds the token and cannot be read may be the alert.
func TestUnreadableLineIsNotSilence(t *testing.T) {
	p := filepath.Join(t.TempDir(), "a")
	_ = os.WriteFile(p, []byte(`{"rule":"R","cwd":"/tmp/`+tok), 0o600)
	if _, err := (Lines{File: p}).Find(context.Background(), []string{tok}); err == nil {
		t.Error("a half line looked like no alert")
	}
}

func TestUnknownLookback(t *testing.T) {
	r, err := elasticRule(map[string]any{"id": "1", "type": "query", "from": "now/d"})
	if err != nil || !r.LookbackUnknown {
		t.Errorf("%+v %v", r, err)
	}
}
