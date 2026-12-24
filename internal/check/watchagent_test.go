//go:build linux

package check

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/Mrutyunjaya98Gouda/provefire/internal/activity"
	"github.com/Mrutyunjaya98Gouda/provefire/internal/agent"
)

// scripted is an agent that gives one fixed answer.
func scripted(t *testing.T, reply string) *session {
	t.Helper()
	hello, _ := json.Marshal(agent.Hello{Protocol: agent.Protocol, Time: time.Now(), Hostname: "h"})
	s, err := dial(context.Background(), []string{"/bin/sh", "-c", `printf '%s\n' "$1"; read x; eval "$2"; cat >/dev/null`, "sh", string(hello), reply})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.close)
	return s
}

// A machine that leaves out what it was asked for, or sends masses of data, is
// not believed.
func TestBrokenAnswersAboutSensors(t *testing.T) {
	const start = `{"sensors":{"time":"2026-12-24T12:00:00Z","sensors":[`
	for name, reply := range map[string]string{
		"nothing about auditd": `printf '%s\n' '` + start + `]}}'`,
		"another sensor":       `printf '%s\n' '` + start + `{"id":"falco","name":"Falco","state":"running"}]}}'`,
		"too much":             `printf '%s' '` + start + `{"id":"auditd","state":"running","detail":"'; head -c 3000000 /dev/zero | tr '\0' x; echo '"}]}}'`,
		"no time":              `printf '%s\n' '{"sensors":{"sensors":[{"id":"auditd","state":"stopped"}]}}'`,
		"an error":             `echo '{"error":"no"}'`,
	} {
		got := lookAtSensors(context.Background(), scripted(t, reply), []string{"auditd"})
		w := Watched{After: got, Kinds: []Kind{{Kind: activity.Program, Name: "P", State: Seen}}}
		w.judge()
		if w.State == Watching {
			t.Errorf("%s: %s", name, w.State)
		}
		if b, _ := json.Marshal(got); len(b) > maxAnswer {
			t.Errorf("%s: %d bytes were kept", name, len(b))
		}
	}
}

// An answer that belongs to another attempt says nothing about this one.
func TestAnswerForAnotherAttempt(t *testing.T) {
	for name, reply := range map[string]string{
		"another token": `{"result":{"token":"pf0000000000000000","outcome":"ran","cleanup":{"ok":true}}}`,
		"no result":     `{}`,
	} {
		s := scripted(t, `printf '%s\n' '`+reply+`'`)
		k := Kind{Kind: activity.Program, token: newToken()}
		(&Runner{}).attempt(context.Background(), s, &k, activity.Drill("linux", activity.Program))
		if k.ran() {
			t.Errorf("%s was taken as an attempt", name)
		}
	}
}
