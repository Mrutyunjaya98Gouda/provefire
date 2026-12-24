package siem

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/http"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Fix is a change that would let a rule notice what it missed. ProveFire only
// shows it: a person decides and makes the change.
type Fix struct {
	// Title says what to change, for a person.
	Title  string `json:"title"`
	Before string `json:"before,omitempty"`
	After  string `json:"after,omitempty"`
	// Tested is set if the alarm system tried the changed rule on the recorded
	// test, and it matched. Without it, the change is only a proposal.
	Tested bool `json:"tested"`
	// Quiet and Wrong name the look-alikes for which the changed rule stays
	// quiet, or would raise an alarm.
	Quiet []string `json:"quiet,omitempty"`
	Wrong []string `json:"wrong,omitempty"`
	// Extra is how many more alarms the changed rule would have raised in the
	// last 24 hours, if that could be counted. Many means that there are at
	// least so many, because the count stops there.
	Extra *int   `json:"extra,omitempty"`
	Many  bool   `json:"many,omitempty"`
	Note  string `json:"note,omitempty"`
}

// Named is an attempt with a name for people.
type Named struct {
	Name string
	Attempt
}

// Fixer is a system for which ProveFire can work out a change.
type Fixer interface {
	// Fix looks for a small change after a miss. No answer means that there is
	// none that could be found.
	Fix(ctx context.Context, r *Rule, missed Attempt, lookalikes []Named) ([]Fix, error)
}

const (
	maxTries = 4 // each one is a preview, which takes some seconds
	maxFixes = 2
)

// Fix tries changes of the query in the rule preview. The rule stays as it is.
func (e *Elastic) Fix(ctx context.Context, r *Rule, missed Attempt, lookalikes []Named) ([]Fix, error) {
	if r.Untraceable != "" || len(missed.Events) == 0 {
		return nil, ErrCannot
	}
	if !r.Enabled {
		f := Fix{Title: "Switch the rule on. Its query fits this event."}
		ok, err := e.preview(ctx, r.raw, missed)
		if err != nil {
			return nil, err
		}
		if ok {
			return []Fix{e.judge(ctx, r.raw, nil, f, lookalikes)}, nil
		}
	}
	query := text(r.raw, "query")
	if language := cmp.Or(text(r.raw, "language"), "kuery"); language != "kuery" || query == "" {
		return nil, fmt.Errorf("%w: only queries in KQL can be changed", ErrCannot)
	}
	tree, err := parseKQL(query)
	if err != nil {
		return nil, err
	}
	before := r.raw
	if !r.Enabled {
		before = nil // it raises nothing now
	}
	var out []Fix
	for _, c := range changes(query, tree, missed) {
		if len(out) == maxFixes {
			break
		}
		raw := clone(r.raw)
		raw["query"] = c.query
		ok, err := e.preview(ctx, raw, missed)
		if err != nil {
			return out, err
		}
		if !ok {
			continue
		}
		title := "Let the rule also accept " + strings.Join(c.added, " and ") + "."
		if !r.Enabled {
			title += " The rule must also be switched on."
		}
		out = append(out, e.judge(ctx, raw, before, Fix{Title: title, Before: query, After: c.query}, lookalikes))
	}
	return out, nil
}

const notTried = "It could not be checked whether it stays quiet for every everyday action"

// judge says what a change that works would do besides that.
func (e *Elastic) judge(ctx context.Context, raw, before map[string]any, f Fix, lookalikes []Named) Fix {
	f.Tested = true
	for _, l := range lookalikes {
		if len(l.Events) == 0 {
			f.Note = notTried
			continue
		}
		switch ok, err := e.preview(ctx, raw, l.Attempt); {
		case err != nil:
			f.Note = notTried
		case ok:
			f.Wrong = append(f.Wrong, l.Name)
		default:
			f.Quiet = append(f.Quiet, l.Name)
		}
	}
	after, many, err := e.daily(ctx, raw)
	was := 0
	if err == nil && before != nil {
		was, _, err = e.daily(ctx, before)
	}
	if err == nil {
		extra := max(0, after-was)
		f.Extra, f.Many = &extra, many
	}
	return f
}

// daily counts the alarms that a rule would have raised in the last 24 hours.
func (e *Elastic) daily(ctx context.Context, raw map[string]any) (n int, many bool, err error) {
	limit := 100
	if x, ok := raw["max_signals"].(float64); ok && x >= 1 {
		limit = int(x)
	}
	id, err := e.startPreview(ctx, raw, 24*time.Hour, time.Now())
	if err != nil {
		return 0, false, err
	}
	index := ".preview.alerts-security.alerts-" + e.space
	if err := e.mayRead(ctx, index); err != nil {
		return 0, false, err
	}
	var c struct {
		Count  int `json:"count"`
		Shards struct {
			Failed int `json:"failed"`
		} `json:"_shards"`
	}
	q := map[string]any{"query": map[string]any{"term": map[string]any{"kibana.alert.rule.uuid": id}}}
	if err := e.es.call(ctx, http.MethodPost, "/"+index+"/_count?ignore_unavailable=true&allow_no_indices=true", q, &c); err != nil {
		return 0, false, err
	}
	if c.Shards.Failed > 0 {
		return 0, false, errors.New("only a part was counted")
	}
	return c.Count, c.Count >= limit, nil
}

type change struct {
	query string
	added []string
}

// changes lists queries that also accept one of the events, the smallest first.
func changes(query string, tree *kql, a Attempt) []change {
	var out []change
	for _, ev := range a.Events {
		missing, ok := tree.lacking(ev.Fields)
		// More than two differences mean that the rule is about something else.
		if !ok || len(missing) == 0 || len(missing) > 2 {
			continue
		}
		options := make([][]string, len(missing))
		for i, l := range missing {
			options[i] = alternatives(query, l, ev.Fields, a.Token)
		}
		for i := range 2 {
			c := change{query: query}
			for k := len(missing) - 1; k >= 0; k-- { // from the end, so that places stay right
				if i >= len(options[k]) && (len(options[k]) == 0 || i > 0 && len(missing) == 1) {
					c.added = nil
					break
				}
				l, add := missing[k], options[k][min(i, len(options[k])-1)]
				c.query = c.query[:l.start] + "(" + c.query[l.start:l.end] + " or " + add + ")" + c.query[l.end:]
				c.added = append([]string{add}, c.added...)
			}
			if len(c.added) == len(missing) && !slices.ContainsFunc(out, func(x change) bool { return x.query == c.query }) {
				out = append(out, c)
			}
		}
	}
	slices.SortStableFunc(out, func(a, b change) int { return len(a.added) - len(b.added) })
	return out[:min(len(out), maxTries)]
}

// usable are the fields whose value says what happened. Others, for example a
// process number or a user, would only fit this one test.
var usable = regexp.MustCompile(`^(process\.(name|executable|args)|process\.parent\.(name|executable)|event\.(action|category|type|dataset|module|kind|outcome|code)|host\.os\.(type|family|platform|name)|file\.(name|extension)|winlog\.event_id|auditd\.(message_type|data\.syscall))$`)

// general are programs that start other programs. A rule for one of them would
// fire all day.
var general = regexp.MustCompile(`(?i)^(sh|bash|dash|ash|zsh|ksh|fish|busybox|env|sudo|ssh|sshd|systemd|init|python[0-9.]*|perl|ruby|node|cmd|powershell|pwsh|conhost|explorer|svchost|services|provefire)(\.exe)?$`)

// alternatives gives conditions that the event satisfies in place of the leaf.
func alternatives(query string, l *kql, event map[string]any, token string) []string {
	own := func(s string) bool {
		return strings.Contains(s, token) || strings.Contains(strings.ToLower(s), "provefire")
	}
	have := values(lookup(event, l.field))
	var out []string
	if len(have) == 0 {
		// The field is not there. Perhaps another one holds the same.
		if l.values.holds([]string{"\x00"}) {
			return nil // it would accept anything, so nothing can be found by it
		}
		near := func(f string) int {
			n := 0
			for n < len(f) && n < len(l.field) && f[n] == l.field[n] {
				n++
			}
			return -n
		}
		var fields []string
		each(event, "", func(f string, v []string) {
			if l.values.holds(v) {
				fields = append(fields, f)
			}
		})
		slices.SortFunc(fields, func(a, b string) int { return cmp.Or(cmp.Compare(near(a), near(b)), cmp.Compare(a, b)) })
		for _, f := range fields {
			out = append(out, f+": "+query[l.values.start:l.values.end])
		}
		return out
	}
	if !usable.MatchString(l.field) {
		return nil
	}
	for i, v := range have {
		name := path.Base(strings.ReplaceAll(v, `\`, "/"))
		if v == "" || len(v) > 200 || own(v) || general.MatchString(name) || strings.HasSuffix(l.field, "process.args") && i == 0 && len(have) > 1 {
			continue
		}
		out = append(out, l.field+": "+kqlQuote(v))
	}
	return out
}

// each calls f for every field of an event.
func each(m map[string]any, prefix string, f func(string, []string)) {
	for k, v := range m {
		if sub, ok := v.(map[string]any); ok {
			each(sub, prefix+k+".", f)
		} else {
			f(prefix+k, values(v))
		}
	}
}

// Fix proposes a rule of one's own below the one that takes the event now.
// Wazuh can only test rules that are already loaded, so it is not tested.
func (w *Wazuh) Fix(ctx context.Context, r *Rule, missed Attempt, _ []Named) ([]Fix, error) {
	if !r.Enabled || r.Problem != "" || len(missed.HostLog) == 0 {
		return nil, ErrCannot
	}
	for _, event := range joinAudit(missed.HostLog) {
		var res struct {
			Data struct {
				Output map[string]any `json:"output"`
			} `json:"data"`
		}
		in := map[string]any{"event": event, "log_format": "audit", "location": "provefire"}
		if err := w.call(ctx, http.MethodPut, "/logtest", in, &res); err != nil {
			return nil, err
		}
		id, exe := text(res.Data.Output, "rule.id"), text(res.Data.Output, "data.audit.exe")
		if n, err := strconv.Atoi(id); err != nil || n <= 0 || !plainPath.MatchString(exe) || general.MatchString(path.Base(exe)) {
			continue
		}
		return []Fix{{
			Title: "Add this rule of your own to local_rules.xml. It notices each start of " + exe + ".",
			After: "<group name=\"local,audit,\">\n  <rule id=\"100900\" level=\"7\">\n    <if_sid>" + id + "</if_sid>\n    <field name=\"audit.exe\">^" + regexp.QuoteMeta(exe) + "$</field>\n    <description>" + path.Base(exe) + " was started</description>\n  </rule>\n</group>",
			Note:  "Use a number that is still free, and restart the manager. Then choose this rule as the alarm of the test and run it again",
		}}, nil
	}
	return nil, nil
}

var plainPath = regexp.MustCompile(`^(/[A-Za-z0-9_+-][A-Za-z0-9._+-]*)+$`)

var _ Fixer = (*Elastic)(nil)
var _ Fixer = (*Wazuh)(nil)
