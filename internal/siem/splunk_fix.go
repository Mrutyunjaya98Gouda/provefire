package siem

import (
	"cmp"
	"context"
	"fmt"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

var _ Fixer = (*Splunk)(nil)

// condition is one "field=value" in the text of a search.
type condition struct {
	start, end   int
	field, value string
}

var (
	pair = regexp.MustCompile(`([A-Za-z_][\w.{}:-]*)=("(?:[^"\\]|\\.)*"|[^\s()|"\[\]=<>]+)`)
	// place are the fields that say where to look, not what happened.
	place = []string{"index", "source", "sourcetype", "host", "splunk_server", "eventtype", "tag", "earliest", "latest", "_time", "linecount", "punct", "timestartpos", "timeendpos", timeField, indexField}
	// tellingSplunk are the fields whose value says what happened. Others, for
	// example a process number, would only fit this one test.
	tellingSplunk = regexp.MustCompile(`^(a[0-9]+|exe|comm|type|syscall|process(_name|_path|_exec)?|parent_process(_name|_path)?|original_file_name|Image|ParentImage|OriginalFileName|NewProcessName|ParentProcessName|EventCode|EventID|signature_id|action|file_name)$`)
)

// conditions reads those that the filter of a search asks for. What stands after
// NOT or != is left alone.
func conditions(search string) []condition {
	end := len(search)
	blank := quoted.ReplaceAllStringFunc(search, func(s string) string { return strings.Repeat("x", len(s)) })
	if i := strings.Index(blank, "|"); i > 0 {
		end = i
	}
	var out []condition
	for _, m := range pair.FindAllStringSubmatchIndex(search[:end], -1) {
		c := condition{m[0], m[1], search[m[2]:m[3]], search[m[4]:m[5]]}
		before := strings.TrimRight(search[:m[0]], " (")
		if slices.Contains(place, c.field) || strings.HasSuffix(before, "NOT") || blank[m[0]] != search[m[0]] && blank[m[0]] == 'x' {
			continue
		}
		if u, err := strconv.Unquote(c.value); err == nil {
			c.value = u
		}
		out = append(out, c)
	}
	return out
}

// like compares as Splunk does: without regard to case, with * for anything.
func like(pattern string, have []string) bool {
	parts := strings.Split(pattern, "*")
	for i := range parts {
		parts[i] = regexp.QuoteMeta(parts[i])
	}
	re, err := regexp.Compile(`(?is)^` + strings.Join(parts, ".*") + `$`)
	return err == nil && slices.ContainsFunc(have, re.MatchString)
}

// instead gives conditions that the event satisfies in place of c.
func (c condition) instead(event map[string]any, token string) []string {
	have := values(event[c.field])
	var out []string
	if len(have) > 0 {
		if !tellingSplunk.MatchString(c.field) {
			return nil
		}
		for _, v := range have {
			name := path.Base(strings.ReplaceAll(v, `\`, "/"))
			if v == "" || len(v) > 200 || strings.Contains(v, token) || strings.Contains(strings.ToLower(v), "provefire") || general.MatchString(name) {
				continue
			}
			out = append(out, c.field+"="+quote(v))
		}
		return out
	}
	if strings.Trim(c.value, "*") == "" {
		return nil // it would accept anything, so nothing can be found by it
	}
	for f := range event {
		if !strings.HasPrefix(f, "_") && !slices.Contains(place, f) && like(c.value, values(event[f])) {
			out = append(out, f)
		}
	}
	slices.SortFunc(out, func(a, b string) int {
		rank := func(f string) int {
			if tellingSplunk.MatchString(f) {
				return 0
			}
			return 1
		}
		return cmp.Or(cmp.Compare(rank(a), rank(b)), cmp.Compare(a, b))
	})
	for i, f := range out {
		out[i] = f + "=" + quote(c.value)
	}
	return out
}

// Fix tries changes of the search on the events of the test. The saved search
// stays as it is.
func (s *Splunk) Fix(ctx context.Context, r *Rule, missed Attempt, lookalikes []Named) ([]Fix, error) {
	if r.Untraceable != "" || len(missed.Events) == 0 {
		return nil, ErrCannot
	}
	text, sleeps := str(r.raw, "search"), ""
	switch {
	case yes(r.raw["disabled"]):
		sleeps = "switched on"
	case !runs(entry{Content: r.raw}):
		sleeps = "given a schedule"
	}
	if sleeps != "" {
		m, err := s.Match(ctx, r, missed)
		if err != nil {
			return nil, err
		}
		if m.OK {
			return []Fix{s.judge(ctx, r, nil, Fix{Title: "This search must be " + sleeps + ". It fits this event."}, lookalikes)}, nil
		}
	}
	if strings.HasPrefix(strings.TrimSpace(text), "|") {
		return nil, fmt.Errorf("%w: only searches that begin with a filter can be changed", ErrCannot)
	}
	var out []Fix
	for _, c := range splunkChanges(text, missed) {
		if len(out) == maxFixes {
			break
		}
		changed := *r
		changed.raw = clone(r.raw)
		changed.raw["search"] = c.query
		delete(changed.raw, "qualifiedSearch") // it is the old text
		m, err := s.Match(ctx, &changed, missed)
		if err != nil {
			return out, err
		}
		if !m.OK {
			continue
		}
		title := "Let the search also accept " + strings.Join(c.added, " and ") + "."
		if sleeps != "" {
			title += " It must also be " + sleeps + "."
		}
		out = append(out, s.judge(ctx, &changed, r, Fix{Title: title, Before: text, After: c.query}, lookalikes))
	}
	return out, nil
}

// splunkChanges lists searches that may also accept an event, those with one
// change first. Whether they do is tried later.
func splunkChanges(search string, a Attempt) []change {
	var one, two []change
	add := func(l *[]change, c change) {
		if !slices.ContainsFunc(*l, func(x change) bool { return x.query == c.query }) {
			*l = append(*l, c)
		}
	}
	for _, e := range a.Events {
		var lacks []condition
		for _, c := range conditions(search) {
			if !like(c.value, values(e.Fields[c.field])) {
				lacks = append(lacks, c)
			}
		}
		// More than two differences mean that the search is about something else.
		if len(lacks) == 0 || len(lacks) > 2 {
			continue
		}
		put := func(q string, c condition, with string) string {
			return q[:c.start] + "(" + q[c.start:c.end] + " OR " + with + ")" + q[c.end:]
		}
		for _, c := range lacks {
			for _, w := range c.instead(e.Fields, a.Token) {
				add(&one, change{put(search, c, w), []string{w}})
			}
		}
		if len(lacks) == 2 {
			x, y := lacks[0].instead(e.Fields, a.Token), lacks[1].instead(e.Fields, a.Token)
			for i := range min(len(x), len(y), 2) {
				add(&two, change{put(put(search, lacks[1], y[i]), lacks[0], x[i]), []string{x[i], y[i]}})
			}
		}
	}
	// With two differences, one change can only help if the search has an OR.
	if len(two) > 0 && !strings.Contains(search, " OR ") {
		one = nil
	}
	out := append(one, two...)
	return out[:min(len(out), maxTries)]
}

// judge says what a change that works would do besides that.
func (s *Splunk) judge(ctx context.Context, r, before *Rule, f Fix, lookalikes []Named) Fix {
	f.Tested = true
	var notes []string
	for _, l := range lookalikes {
		if len(l.Events) == 0 {
			continue
		}
		switch m, err := s.Match(ctx, r, l.Attempt); {
		case err != nil:
			notes = []string{"It could not be checked whether it stays quiet for every everyday action"}
		case m.OK:
			f.Wrong = append(f.Wrong, l.Name)
		default:
			f.Quiet = append(f.Quiet, l.Name)
		}
	}
	// One alert of Splunk can stand for many events, so alarms cannot be
	// counted here, only the events.
	after, err := s.daily(ctx, r)
	was := 0
	if err == nil && before != nil {
		was, err = s.daily(ctx, before)
	}
	if err == nil {
		notes = append(notes, fmt.Sprintf("In the last 24 hours, the changed search would have taken %d more events. The tests are among them", max(0, after-was)))
	}
	f.Note = strings.Join(notes, ". ")
	return f
}

// daily counts the events that the filter of a search took in the last 24 hours.
func (s *Splunk) daily(ctx context.Context, r *Rule) (int, error) {
	p, err := s.parse(ctx, r)
	if err != nil {
		return 0, err
	}
	if err := p.safe(); err != nil {
		return 0, err
	}
	rows, err := s.search(ctx, str(r.raw, "app"), p.Events+" | stats count", time.Now().Add(-24*time.Hour), time.Now())
	if err != nil {
		return 0, err
	}
	if len(rows) != 1 {
		return 0, fmt.Errorf("Splunk did not count")
	}
	return strconv.Atoi(str(rows[0], "count"))
}
