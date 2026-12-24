package siem

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// SplunkConfig describes Splunk Enterprise or Splunk Cloud, by its management
// interface, which usually listens on port 8089.
type SplunkConfig struct {
	URL string `yaml:"url"`
	// Events are the indexes with the events, for example main,linux.
	Events string `yaml:"events_index"`
	// AlertsIndex is the index of Enterprise Security for its findings, usually
	// notable. Without it only the list "Triggered Alerts" is read.
	AlertsIndex string `yaml:"alerts_index"`
	// App is where searches run that belong to no rule. Without it: search.
	App         string `yaml:"app"`
	TokenEnv    string `yaml:"token_env"`
	User        string `yaml:"user"`
	PasswordEnv string `yaml:"password_env"`
	TLS         TLS    `yaml:"tls"`
}

// Splunk reads events, alerts and saved searches.
type Splunk struct {
	c      *client
	app    string
	events []string
	alerts string
	since  time.Time

	mu       sync.Mutex
	readable bool
	// jobs holds the results of alerts, which do not change any more.
	jobs map[string]*fired
}

var (
	indexName = regexp.MustCompile(`^[a-z0-9_][a-z0-9_*-]*$`)
	appName   = regexp.MustCompile(`^[A-Za-z0-9_.-]+$`)
)

// NewSplunk connects lazily: nothing is sent until the first question.
func NewSplunk(c SplunkConfig, getenv func(string) string) (*Splunk, error) {
	s := &Splunk{app: cmp.Or(c.App, "search"), alerts: c.AlertsIndex, since: time.Now(), jobs: map[string]*fired{}}
	for _, i := range strings.Split(c.Events, ",") {
		if i = strings.TrimSpace(i); !indexName.MatchString(i) {
			return nil, errors.New("events_index is missing or not valid, for example main,linux")
		}
		s.events = append(s.events, i)
	}
	if s.alerts != "" && !indexName.MatchString(s.alerts) {
		return nil, fmt.Errorf("alerts_index %q is not valid, for example notable", s.alerts)
	}
	if !appName.MatchString(s.app) {
		return nil, fmt.Errorf("app %q is not valid", s.app)
	}
	var auth func(*http.Request)
	if c.TokenEnv != "" && c.User == "" && c.PasswordEnv == "" {
		token := getenv(c.TokenEnv)
		if token == "" {
			return nil, fmt.Errorf("the environment variable %s is empty", c.TokenEnv)
		}
		auth = func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+token) }
	} else if c.TokenEnv != "" || c.User == "" || c.PasswordEnv == "" {
		return nil, errors.New("set either token_env, or user and password_env")
	} else {
		var err error
		if auth, err = credentials("", c.User, c.PasswordEnv, getenv); err != nil {
			return nil, err
		}
	}
	var err error
	if s.c, err = newClient(c.URL, c.TLS, auth); err != nil {
		return nil, fmt.Errorf("splunk: %w", err)
	}
	return s, nil
}

// form sends a form, which is how Splunk takes questions, and reads JSON.
func (s *Splunk) form(ctx context.Context, path string, in url.Values) ([]byte, error) {
	in.Set("output_mode", "json")
	return s.c.retry(ctx, http.MethodPost, path, "application/x-www-form-urlencoded", []byte(in.Encode()))
}

func (s *Splunk) get(ctx context.Context, path string, q url.Values, out any) error {
	q.Set("output_mode", "json")
	return s.c.call(ctx, http.MethodGet, path+"?"+q.Encode(), nil, out)
}

func space(app string) string { return "/servicesNS/nobody/" + url.PathEscape(app) }

type message struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

// bad turns messages of a search into an error. A search that had problems can
// have an incomplete answer, which must not look like "nothing found".
func bad(ms []message) error {
	for _, m := range ms {
		// Splunk calls it only an information when it ends a search early.
		if m.Type == "FATAL" || m.Type == "ERROR" || m.Type == "WARN" || cutShort.MatchString(m.Text) {
			return fmt.Errorf("Splunk says: %.300s", m.Text)
		}
	}
	return nil
}

var cutShort = regexp.MustCompile(`(?i)auto-?(finali[sz]ed|cancell?ed)`)

func epoch(t time.Time) string { return strconv.FormatFloat(float64(t.UnixMilli())/1000, 'f', 3, 64) }

// search runs a search to its end and returns the rows.
func (s *Splunk) search(ctx context.Context, app, query string, from, to time.Time) ([]map[string]any, error) {
	in := url.Values{"search": {query}, "earliest_time": {epoch(from)}, "adhoc_search_level": {"verbose"}, "preview": {"false"}}
	if !to.IsZero() {
		in.Set("latest_time", epoch(to))
	}
	b, err := s.form(ctx, space(app)+"/search/v2/jobs/export", in)
	if err != nil {
		return nil, err
	}
	var out []map[string]any
	for l := range strings.Lines(string(b)) {
		if l = strings.TrimSpace(l); l == "" {
			continue
		}
		var row struct {
			Preview  bool           `json:"preview"`
			Result   map[string]any `json:"result"`
			Messages []message      `json:"messages"`
		}
		if err := json.Unmarshal([]byte(l), &row); err != nil {
			return nil, fmt.Errorf("the answer of Splunk is not the expected JSON: %w", err)
		}
		if err := bad(row.Messages); err != nil {
			return nil, err
		}
		if row.Result != nil && !row.Preview {
			out = append(out, row.Result)
		}
	}
	return out, nil
}

// indexes is the part of a search that names where the events are.
func indexes(names []string) string {
	return "(index=" + strings.Join(names, " OR index=") + ")"
}

// mayRead checks that each index is there and can be read. A search in one that
// is not gives no error, and the empty answer would look like "no event".
func (s *Splunk) mayRead(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.readable {
		return nil
	}
	want := slices.Clone(s.events)
	if s.alerts != "" {
		want = append(want, s.alerts)
	}
	for _, i := range want {
		rows, err := s.search(ctx, s.app, "| eventcount summarize=false index="+i, time.Unix(0, 0), time.Time{})
		if err != nil {
			return err
		}
		if len(rows) == 0 {
			return fmt.Errorf("Splunk has no index %s, or this account may not read it", i)
		}
	}
	s.readable = true
	return nil
}

// auditEvent is the number that Linux audit gives to all lines of one event.
var auditEvent = regexp.MustCompile(`\bmsg=audit\(([0-9]+\.[0-9]+:[0-9]+)\)`)

// oldest is how far back events are searched. All tokens are made for one run,
// and clocks can be wrong by some hours.
const oldest = 24 * time.Hour

// Events finds the events of each token. Linux audit writes one event as several
// lines, of which only one has the token, and Splunk keeps each line for itself.
// They are put together again here.
func (s *Splunk) Events(ctx context.Context, tokens []string) (map[string][]Event, error) {
	if err := s.mayRead(ctx); err != nil {
		return nil, err
	}
	out := map[string][]Event{}
	for len(tokens) > 0 {
		some := tokens[:min(len(tokens), perSearch)]
		tokens = tokens[len(some):]
		evs, full, err := s.eventsOf(ctx, some)
		if err != nil {
			return nil, err
		}
		if full && len(some) > 1 {
			// One noisy token must not hide the others.
			evs = map[string][]Event{}
			for _, t := range some {
				one, _, err := s.eventsOf(ctx, []string{t})
				if err != nil {
					return nil, err
				}
				evs[t] = one[t]
			}
		}
		for t, e := range evs {
			if len(e) > 0 {
				out[t] = e
			}
		}
	}
	return out, nil
}

// perSearch is how many tokens one search looks for.
const perSearch = 25

const (
	timeField  = "provefire_time"
	indexField = "provefire_indexed"
	keepTimes  = " | eval " + timeField + "=_time, " + indexField + "=_indextime"
)

// eventsOf looks for some tokens at once. full means that there may be more
// than was read.
func (s *Splunk) eventsOf(ctx context.Context, tokens []string) (out map[string][]Event, full bool, err error) {
	from := time.Now().Add(-oldest)
	to := time.Now().Add(oldest) // a clock that is ahead must not hide events
	find := func(terms, more []string, limit int) ([]map[string]any, error) {
		phrases := make([]string, len(terms))
		for i, t := range terms {
			phrases[i] = quote(t)
		}
		phrases = append(phrases, more...)
		return s.search(ctx, s.app, "search "+indexes(s.events)+" ("+strings.Join(phrases, " OR ")+")"+keepTimes+" | head "+itoa(limit)+" | fields *", from, to)
	}
	limit := perToken * len(tokens)
	// An event of a connection names no folder. The token is only in the command
	// line, which Linux audit writes as one long number.
	hexed := make([]string, len(tokens))
	for i, t := range tokens {
		hexed[i] = fmt.Sprintf("(proctitle *%x*)", t)
	}
	rows, err := find(tokens, hexed, limit)
	if err != nil || len(rows) == 0 {
		return nil, false, err
	}
	full = len(rows) >= limit
	var ids []string
	for _, r := range rows {
		if m := auditEvent.FindStringSubmatch(rawOf(r)); m != nil && !slices.Contains(ids, m[1]) {
			ids = append(ids, m[1])
		}
	}
	if len(ids) > 0 {
		plain := slices.DeleteFunc(rows, func(r map[string]any) bool { return auditEvent.MatchString(rawOf(r)) })
		if rows, err = find(ids, nil, 40*limit); err != nil {
			return nil, false, err
		}
		rows = append(rows, plain...)
	}
	var all []Event
	at := map[string]int{}
	for _, r := range rows {
		if m := auditEvent.FindStringSubmatch(rawOf(r)); m != nil {
			key := m[1] + "\n" + fmt.Sprint(r["host"])
			if i, ok := at[key]; ok {
				join(all[i].Fields, r)
				continue
			}
			at[key] = len(all)
		}
		all = append(all, Event{Time: unix(r[timeField]), Ingested: unix(r[indexField]), Fields: r})
	}
	slices.SortStableFunc(all, func(a, b Event) int { return a.Time.Compare(b.Time) })
	out = map[string][]Event{}
	for _, e := range all {
		for _, t := range tokens {
			if raw := rawOf(e.Fields); strings.Contains(raw, t) || hasHex(raw, t) {
				out[t] = append(out[t], e)
			}
		}
	}
	return out, full, nil
}

func hasHex(raw, token string) bool {
	return strings.Contains(strings.ToLower(raw), fmt.Sprintf("%x", token))
}

func rawOf(r map[string]any) string { s, _ := r["_raw"].(string); return s }

// join adds the fields of another line of the same event.
func join(have, more map[string]any) {
	for k, v := range more {
		switch old, ok := have[k]; {
		case !ok:
			have[k] = v
		case k == "_raw":
			have[k] = rawOf(have) + "\n" + rawOf(more)
		case !strings.HasPrefix(k, "_") && k != timeField && k != indexField:
			var all []any
			for _, x := range append(values(old), values(v)...) {
				if !slices.Contains(all, any(x)) {
					all = append(all, x)
				}
			}
			have[k] = all
			if len(all) == 1 {
				have[k] = all[0]
			}
		}
	}
}

func unix(v any) time.Time {
	f, err := strconv.ParseFloat(fmt.Sprint(v), 64)
	if err != nil || f <= 0 || f > 1e11 {
		return time.Time{}
	}
	sec, frac := math.Modf(f)
	return time.Unix(int64(sec), int64(math.Round(frac*1e6))*1000)
}

// quote makes a phrase of Splunk's search language.
func quote(s string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(s) + `"`
}

// Heard asks for the newest event from a host.
func (s *Splunk) Heard(ctx context.Context, hostname string) (Contact, error) {
	if err := s.mayRead(ctx); err != nil {
		return Contact{}, err
	}
	rows, err := s.search(ctx, s.app, "| metadata type=hosts "+strings.Join(prefixed("index=", s.events), " ")+" | search host="+quote(hostname), time.Unix(0, 0), time.Time{})
	if err != nil {
		return Contact{}, err
	}
	var last time.Time
	for _, r := range rows {
		t := unix(r["lastTime"])
		// One event with a date in the future would look like contact for ever. Then
		// the time counts at which Splunk got the newest event.
		if seen := unix(r["recentTime"]); !seen.IsZero() && t.After(seen) {
			t = seen
		}
		if t.After(last) {
			last = t
		}
	}
	if last.IsZero() {
		return Contact{Detail: "Splunk has no event at all with the host " + hostname}, nil
	}
	return Contact{Last: last, Detail: "the newest event of this machine in Splunk is from " + last.UTC().Format(time.DateTime) + " UTC"}, nil
}

func prefixed(p string, in []string) []string {
	out := make([]string, len(in))
	for i, x := range in {
		out[i] = p + x
	}
	return out
}

type entry struct {
	Name string `json:"name"`
	ACL  struct {
		App string `json:"app"`
	} `json:"acl"`
	Content map[string]any `json:"content"`
}

func (s *Splunk) list(ctx context.Context, path string, q url.Values) ([]entry, error) {
	var a struct {
		Entry    []entry   `json:"entry"`
		Messages []message `json:"messages"`
	}
	if err := s.get(ctx, path, q, &a); err != nil {
		return nil, err
	}
	return a.Entry, bad(a.Messages)
}

func yes(v any) bool {
	b, ok := v.(bool)
	return ok && b || slices.Contains([]string{"1", "true"}, fmt.Sprint(v))
}

func str(m map[string]any, k string) string {
	if m[k] == nil {
		return ""
	}
	return fmt.Sprint(m[k])
}

// Rule reads a saved search by its name.
func (s *Splunk) Rule(ctx context.Context, ref string) (*Rule, error) {
	es, err := s.list(ctx, "/servicesNS/-/-/saved/searches/"+url.PathEscape(ref), url.Values{})
	if isStatus(err, http.StatusNotFound) {
		return nil, ErrNoRule
	}
	if err != nil {
		return nil, err
	}
	es = slices.DeleteFunc(es, func(e entry) bool { return e.Name != ref })
	if len(es) == 0 {
		return nil, ErrNoRule
	}
	// Two apps can have a search of the same name. The one that runs counts.
	slices.SortStableFunc(es, func(a, b entry) int { return cmp.Compare(rank(a), rank(b)) })
	return s.rule(ctx, es[0]), nil
}

func runs(e entry) bool { return !yes(e.Content["disabled"]) && yes(e.Content["is_scheduled"]) }

func rank(e entry) int {
	if runs(e) {
		return 0
	}
	return 1
}

func (s *Splunk) rule(ctx context.Context, e entry) *Rule {
	c := e.Content
	r := &Rule{ID: e.Name, Name: e.Name, Enabled: runs(e), raw: map[string]any{"app": cmp.Or(e.ACL.App, s.app)}}
	for k, v := range c {
		r.raw[k] = v
	}
	if !r.Enabled && !yes(c["disabled"]) {
		r.Enabled, r.Problem = true, "the search has no schedule, so it never runs by itself"
	}
	var notes []string
	r.Lookback, r.LookbackUnknown = lookbackOf(str(c, "dispatch.earliest_time"))
	if l := str(c, "dispatch.latest_time"); l != "" && l != "now" && l != "rt" {
		notes = append(notes, "it leaves out the newest events (latest time "+l+"), so its alert comes later")
	}
	if yes(c["alert.suppress"]) {
		notes = append(notes, "it is throttled: after one alert it stays quiet for "+cmp.Or(str(c, "alert.suppress.period"), "some time"))
	}
	r.Warning = strings.Join(notes, ". ")
	p, err := s.parse(ctx, r)
	if err == nil && p.moves() {
		r.LookbackUnknown = true // what the search says wins over its settings
	}
	switch {
	case !yes(c["alert.track"]) && (s.alerts == "" || !notable(c)):
		r.Untraceable = "this search does not add its alerts to the list of triggered alerts, so nobody can see from outside whether it went off. Switch on the action \"Add to Triggered Alerts\""
	case err != nil:
		r.Problem = cmp.Or(r.Problem, "Splunk cannot read the search: "+err.Error())
	case p.first() != "search" && p.counts():
		r.Untraceable = "this search reads summaries (" + p.first() + "), so its alert does not name the events behind it"
	case p.moves() && p.Reports != "":
		r.Untraceable = "this search names its own span of time, so it finds something else when ProveFire runs it later"
	case p.counts() && !p.groups():
		r.Untraceable = "this search counts, and its alert does not name the events behind it"
	case p.Reports != "":
		if err := p.safe(); err != nil {
			r.Untraceable = "it cannot be told which events an alert of this search stands for: " + err.Error()
		}
	}
	return r
}

// notable tells whether a saved search writes into the index of Enterprise
// Security.
func notable(c map[string]any) bool {
	return yes(c["action.notable"]) || slices.ContainsFunc(strings.Split(str(c, "actions"), ","), func(a string) bool { return strings.TrimSpace(a) == "notable" })
}

var relative = regexp.MustCompile(`^-([0-9]*)(s|sec|secs|m|min|mins|h|hr|hrs|d|day|days|w|week|weeks)?(@[a-z0-9]+)?$`)

// lookbackOf reads a relative time of Splunk such as -5m@m.
func lookbackOf(s string) (d time.Duration, unknown bool) {
	if strings.HasPrefix(s, "rt") {
		return 0, false // it reads events as they arrive
	}
	if s == "" || s == "0" {
		return 100 * 365 * 24 * time.Hour, false // all time
	}
	m := relative.FindStringSubmatch(s)
	if m == nil {
		return 0, true
	}
	n := 1
	if m[1] != "" {
		var err error
		if n, err = strconv.Atoi(m[1]); err != nil || n > 100000 {
			return 0, true
		}
	}
	unit := map[byte]time.Duration{'s': time.Second, 'm': time.Minute, 'h': time.Hour, 'd': 24 * time.Hour, 'w': 7 * 24 * time.Hour}
	u := time.Second
	if m[2] != "" {
		u = unit[m[2][0]]
	}
	return time.Duration(n) * u, false
}

// parsed is a search as Splunk understands it, with all macros written out.
type parsed struct {
	Events   string    `json:"eventsSearch"`
	Reports  string    `json:"reportsSearch"`
	Messages []message `json:"messages"`
	Commands []struct {
		Command string          `json:"command"`
		Raw     string          `json:"rawargs"`
		Args    json.RawMessage `json:"args"`
	} `json:"commands"`
}

func (p *parsed) first() string {
	if len(p.Commands) == 0 {
		return ""
	}
	return p.Commands[0].Command
}

// moving is a time in a search that depends on when it runs.
var moving = regexp.MustCompile(`(?i)\b(_index_)?(earliest|latest)\s*=|\b(now|relative_time|time)\s*\(`)

func (p *parsed) moves() bool {
	return slices.ContainsFunc([]string{p.Events, p.Reports}, func(q string) bool { return moving.MatchString(quoted.ReplaceAllString(q, `""`)) })
}

func (p *parsed) counts() bool {
	for _, c := range p.Commands {
		if slices.Contains(counting, c.Command) {
			return true
		}
	}
	return false
}

// by returns the fields by which the first step that counts makes its groups.
func (p *parsed) by() []string {
	for _, c := range p.Commands {
		if !slices.Contains(counting, c.Command) {
			continue
		}
		var a struct {
			By []string `json:"groupby-fields"`
		}
		if json.Unmarshal(c.Args, &a) != nil {
			return nil
		}
		return a.By
	}
	return nil
}

// groups tells whether the results name the values of single events. A group for
// each span of time does not, because the times are rounded. After a second
// count or another name for a field, nothing is certain either.
func (p *parsed) groups() bool {
	by, counted := p.by(), false
	for _, c := range p.Commands {
		switch {
		case !slices.Contains(counting, c.Command):
			if counted && (c.Command == "rename" || c.Command == "eval" || c.Command == "rex") &&
				slices.ContainsFunc(by, func(f string) bool { return slices.Contains(word.FindAllString(c.Raw, -1), f) }) {
				return false
			}
		case counted:
			return false
		default:
			counted = true
		}
	}
	return len(by) > 0 && !slices.Contains(by, "_time")
}

// counting are the steps after which a row is no longer an event.
var counting = []string{"stats", "chart", "timechart", "top", "rare", "sistats", "tstats"}

func (s *Splunk) parse(ctx context.Context, r *Rule) (*parsed, error) {
	q := str(r.raw, "qualifiedSearch")
	if q == "" {
		if q = strings.TrimSpace(str(r.raw, "search")); !strings.HasPrefix(q, "|") {
			q = "search " + q
		}
	}
	return s.parseSearch(ctx, str(r.raw, "app"), q)
}

func (s *Splunk) parseSearch(ctx context.Context, app, q string) (*parsed, error) {
	b, err := s.form(ctx, space(app)+"/search/v2/parser", url.Values{"q": {q}})
	if err != nil {
		return nil, err
	}
	var p parsed
	if err := json.Unmarshal(b, &p); err != nil {
		return nil, fmt.Errorf("the answer of Splunk is not the expected JSON: %w", err)
	}
	if err := bad(p.Messages); err != nil {
		return nil, err
	}
	if len(p.Commands) == 0 || p.Events == "" {
		return nil, errors.New("Splunk did not take the search apart")
	}
	return &p, nil
}

// readOnly are the commands that only read and calculate. Others can write
// files, send mail or start scripts, so ProveFire never runs a search that has
// one of them.
var readOnly = []string{
	"search", "where", "eval", "fields", "table", "rename", "rex", "regex", "spath", "xpath", "kv", "extract", "stats", "eventstats",
	"streamstats", "chart", "timechart", "top", "rare", "dedup", "sort", "head", "tail", "reverse", "bin", "bucket", "fillnull", "filldown",
	"makemv", "mvexpand", "mvcombine", "nomv", "convert", "fieldformat", "replace", "strcat", "transaction", "iplocation", "lookup", "tags",
	"typer", "addinfo", "addtotals", "accum", "autoregress", "delta", "abstract", "uniq", "foreach", "noop", "localop",
}

func (p *parsed) safe() error {
	for _, c := range p.Commands {
		if !slices.Contains(readOnly, c.Command) {
			return fmt.Errorf("%w: ProveFire does not run searches with the command %s", ErrCannot, c.Command)
		}
		// A subsearch in square brackets has commands of its own, which the
		// parser does not list.
		if strings.ContainsAny(quoted.ReplaceAllString(c.Raw, `""`), "[]") && c.Command != "rex" && c.Command != "regex" {
			return fmt.Errorf("%w: ProveFire does not run searches with a search inside", ErrCannot)
		}
		if strings.Contains(c.Raw, "`") {
			return fmt.Errorf("%w: a macro was left in the search", ErrCannot)
		}
	}
	return nil
}

// fired is one alert: a job of the scheduler that found something.
type fired struct {
	sid, rule string
	time      time.Time
	rows      []map[string]any
	// texts are the rows as text, to look for a test in them.
	texts   []string
	groupBy []string
	// query and the times are those of the job.
	query, app string
	from, to   time.Time
	// counts is set if a row can stand for several events.
	counts bool
	// parsed is the search taken apart, or nil if it must not run.
	parsed *parsed
	// parts holds what the filter of the search lets through for each token,
	// and for how many events of the test that is known.
	parts map[string][]Event
	known map[string]int
}

func (f *fired) show(rows []map[string]any) error {
	f.rows, f.texts = rows, make([]string, len(rows))
	for i, r := range rows {
		b, err := json.Marshal(r)
		if err != nil {
			return err
		}
		f.texts[i] = string(b)
	}
	return nil
}

// Alerts looks into the results of every alert since this program started. An
// alert belongs to a test if a result names it, if a result is a line of its
// event, or if a result counts a group that has the event in it.
func (s *Splunk) Alerts(ctx context.Context, tokens []string) (map[string][]Alert, error) {
	events, err := s.Events(ctx, tokens)
	if err != nil {
		return nil, err
	}
	fs, err := s.fired(ctx)
	out := map[string][]Alert{}
	for _, f := range fs {
		ours, problem := s.belongs(ctx, f, events)
		for _, t := range tokens {
			if ours[t] {
				out[t] = append(out[t], Alert{RuleID: f.rule, RuleName: f.rule, Time: f.time})
			}
		}
		err = cmp.Or(err, problem)
	}
	return out, err
}

// mostAlerts is how many alerts are looked at.
const mostAlerts = 1000

// fired lists the alerts since this program started, with their results.
func (s *Splunk) fired(ctx context.Context) ([]*fired, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	since := s.since.Add(-10 * time.Minute) // the clock there can be behind
	es, err := s.list(ctx, "/servicesNS/-/-/alerts/fired_alerts/-", url.Values{"count": {itoa(mostAlerts)}, "sort_key": {"trigger_time"}, "sort_dir": {"desc"}})
	if err != nil && !isStatus(err, http.StatusNotFound) {
		return nil, err
	}
	var problem error
	if len(es) >= mostAlerts && !unix(es[len(es)-1].Content["trigger_time"]).Before(since) {
		problem = fmt.Errorf("Splunk has more than %d alerts of this time, so one of a test could be missing", mostAlerts)
	}
	var out []*fired
	add := func(sid, rule string, at time.Time) {
		if sid != "" && !at.Before(since) && !slices.ContainsFunc(out, func(f *fired) bool { return f.sid == sid }) {
			out = append(out, &fired{sid: sid, rule: rule, time: at})
		}
	}
	for _, e := range es {
		add(str(e.Content, "sid"), str(e.Content, "savedsearch_name"), unix(e.Content["trigger_time"]))
	}
	if s.alerts != "" {
		rows, err := s.search(ctx, s.app, "search index="+s.alerts+keepTimes+" | head "+itoa(mostAlerts)+" | fields orig_sid search_name source "+timeField+" "+indexField, since, time.Time{})
		if err != nil {
			return nil, err
		}
		if len(rows) >= mostAlerts {
			problem = fmt.Errorf("the index %s has more than %d alerts of this time, so one of a test could be missing", s.alerts, mostAlerts)
		}
		for _, r := range rows {
			add(str(r, "orig_sid"), cmp.Or(str(r, "search_name"), str(r, "source")), unix(r[indexField]))
		}
	}
	for i, f := range out {
		if known := s.jobs[f.sid]; known != nil {
			out[i] = known
			continue
		}
		if err := s.load(ctx, f); err != nil {
			problem = cmp.Or(problem, fmt.Errorf("the results of an alert of %q cannot be read: %w", f.rule, err))
			out[i] = nil
			continue
		}
		s.jobs[f.sid] = f
	}
	return slices.DeleteFunc(out, func(f *fired) bool { return f == nil }), problem
}

func (s *Splunk) load(ctx context.Context, f *fired) error {
	job := "/services/search/v2/jobs/" + url.PathEscape(f.sid)
	es, err := s.list(ctx, job, url.Values{})
	if err != nil {
		return err
	}
	if len(es) != 1 {
		return errors.New("the job is gone")
	}
	f.query, f.app, f.parts = strings.TrimSpace(es[0].Name), cmp.Or(es[0].ACL.App, s.app), map[string][]Event{}
	f.known = map[string]int{}
	if q := str(es[0].Content, "search"); q != "" {
		f.query = q
	}
	f.from, f.to = unix(es[0].Content["searchEarliestTime"]), unix(es[0].Content["searchLatestTime"])
	var a struct {
		Fields []struct {
			Name string `json:"name"`
			Rank string `json:"groupby_rank"`
		} `json:"fields"`
		Results []map[string]any `json:"results"`
	}
	if err := s.get(ctx, job+"/results", url.Values{"count": {"10000"}}, &a); err != nil {
		return err
	}
	if err := f.show(a.Results); err != nil {
		return err
	}
	for _, x := range a.Fields {
		if x.Rank != "" {
			f.groupBy = append(f.groupBy, x.Name)
		}
	}
	// What a dangerous search counted is not known. It is one of all alerts
	// there: if a test is about its rule, the rule says so.
	if p, err := s.parseSearch(ctx, f.app, f.query); err == nil && p.safe() == nil {
		f.parsed, f.counts = p, p.counts() && !p.groups()
	}
	return nil
}

// marksOf are the marks by which a line of a test is known: its token, and the
// number that Linux gives to all lines of one event.
func marksOf(token string, events []Event) []string {
	out := []string{token}
	for _, e := range events {
		for _, m := range auditEvent.FindAllStringSubmatch(rawOf(e.Fields), -1) {
			if id := "audit(" + m[1] + ")"; !slices.Contains(out, id) {
				out = append(out, id)
			}
		}
	}
	return out
}

func anyOf(text string, marks []string) bool {
	return slices.ContainsFunc(marks, func(m string) bool { return strings.Contains(text, m) })
}

// belongs tells to which tests an alert belongs. A result can name a test, or
// count a group that has an event of it. For the second, the filter of the
// search must let the event through, and the event must have all values by which
// the results are grouped.
func (s *Splunk) belongs(ctx context.Context, f *fired, events map[string][]Event) (map[string]bool, error) {
	ours, ask := map[string]bool{}, map[string][]Event{}
	for t, es := range events {
		marks := marksOf(t, es)
		switch {
		case slices.ContainsFunc(f.texts, func(x string) bool { return anyOf(x, marks) }):
			ours[t] = true
		case len(es) == 0 || len(f.rows) == 0 || f.known[t] == len(es) || f.before(es):
		default:
			ask[t] = es
		}
	}
	if len(ask) > 0 && f.parsed != nil && !f.counts {
		// One search for all tests: there can be many alerts, and little time.
		part, err := s.through(ctx, f.app, f.parsed, ask, f.from, f.to)
		if err != nil {
			return ours, err
		}
		for t, es := range ask {
			f.parts[t] = slices.DeleteFunc(part[t], func(e Event) bool { return f.missedIt(e, es) })
			f.known[t] = len(es)
		}
	}
	for t := range events {
		for _, e := range f.parts[t] {
			ours[t] = ours[t] || slices.ContainsFunc(f.rows, func(r map[string]any) bool { return f.holds(r, e.Fields) })
		}
	}
	return ours, nil
}

// before tells whether the alert is older than the events. The clocks of two
// servers of one Splunk can differ a little.
func (f *fired) before(events []Event) bool {
	return !f.time.IsZero() && !slices.ContainsFunc(events, func(e Event) bool {
		at := unix(e.Fields[indexField])
		return at.IsZero() || !f.time.Add(time.Minute).Before(at)
	})
}

// clocks is how much the clocks of two servers of one Splunk may differ.
const clocks = 2 * time.Second

// missedIt tells whether Splunk got an event only after the alert. Then another
// event of the same group set it off, and nobody knows whether this one would.
func (f *fired) missedIt(e Event, known []Event) bool {
	at := unix(e.Fields[indexField])
	for _, k := range known {
		// A step of the search can drop the time.
		if at.IsZero() && rawOf(e.Fields) != "" && strings.Contains(rawOf(k.Fields), rawOf(e.Fields)) {
			at = k.Ingested
		}
	}
	return !f.time.IsZero() && at.After(f.time.Add(clocks))
}

// holds tells whether a row stands for an event that came through the filter. A
// row of a table without counting has no groups. Then all its columns count.
func (f *fired) holds(row, event map[string]any) bool {
	keys := f.groupBy
	if len(keys) == 0 {
		if _, whole := row["_raw"]; whole || f.counts {
			return false // it was compared as a whole, or it cannot be told
		}
		for k := range row {
			if !strings.HasPrefix(k, "_") {
				keys = append(keys, k)
			}
		}
	}
	for _, k := range keys {
		if x := values(row[k]); len(x) > 0 && !same(row[k], event[k]) {
			return false
		}
	}
	return len(keys) > 0
}

func same(a, b any) bool {
	x, y := values(a), values(b)
	return len(x) > 0 && len(y) > 0 && slices.ContainsFunc(x, func(v string) bool { return slices.Contains(y, v) })
}

// through runs the filter of a search, which is everything before the first
// step that counts, and returns the events of each test that come through.
func (s *Splunk) through(ctx context.Context, app string, p *parsed, events map[string][]Event, from, to time.Time) (map[string][]Event, error) {
	marks, terms := map[string][]string{}, []string{}
	for _, t := range slices.Sorted(maps.Keys(events)) {
		marks[t] = marksOf(t, events[t])
		for _, m := range marks[t] {
			terms = append(terms, quote(m))
		}
	}
	// Our filter comes last, because a step before it may need all events.
	const most = 10000
	rows, err := s.search(ctx, app, fmt.Sprintf("%s | search _raw IN (%s)%s | head %d | fields *", p.Events, strings.Join(stars(terms), ", "), keepTimes, most), from, to)
	if err != nil {
		return nil, err
	}
	if len(rows) == most {
		return nil, fmt.Errorf("%w: the search finds too many events of the tests", ErrCannot)
	}
	out := map[string][]Event{}
	for _, r := range rows {
		for t, m := range marks {
			if anyOf(rawOf(r), m) {
				out[t] = append(out[t], Event{Fields: r})
			}
		}
	}
	return out, nil
}

// stars makes a phrase match anywhere in the text of an event.
func stars(terms []string) []string {
	out := make([]string, len(terms))
	for i, t := range terms {
		out[i] = `"*` + t[1:len(t)-1] + `*"`
	}
	return out
}

// Match runs the search of a rule over the time of an attempt.
func (s *Splunk) Match(ctx context.Context, r *Rule, a Attempt) (Match, error) {
	if len(a.Events) == 0 {
		return Match{}, fmt.Errorf("%w: there is no event to match", ErrCannot)
	}
	p, err := s.parse(ctx, r)
	if err != nil {
		return Match{}, err
	}
	return s.match(ctx, r, p, a)
}

func (s *Splunk) match(ctx context.Context, r *Rule, p *parsed, a Attempt) (Match, error) {
	if err := p.safe(); err != nil {
		return Match{}, err
	}
	if p.counts() && !p.groups() {
		return Match{}, fmt.Errorf("%w: the search counts, and its result does not name the events behind it", ErrCannot)
	}
	if p.first() != "search" {
		return Match{}, fmt.Errorf("%w: the search reads summaries, not events", ErrCannot)
	}
	from, to := span(a.Events)
	app := str(r.raw, "app")
	mine := map[string][]Event{a.Token: a.Events}
	parts, err := s.through(ctx, app, p, mine, from, to)
	if err != nil {
		return Match{}, err
	}
	if len(parts[a.Token]) == 0 && p.moves() {
		return Match{}, fmt.Errorf("%w: the search names its own span of time, which has passed the event by now", ErrCannot)
	}
	if len(parts[a.Token]) == 0 {
		m := Match{Detail: "the search does not find the event"}
		for _, f := range p.fields() {
			if !slices.ContainsFunc(a.Events, func(e Event) bool { return e.Fields[f] != nil }) {
				m.MissingFields = append(m.MissingFields, f)
			}
		}
		return m, nil
	}
	rows := len(parts[a.Token])
	if p.Reports != "" {
		// The steps after the filter can count, so they get as much time as the
		// rule gives them.
		if l := r.Lookback; l > to.Sub(from) && l <= 7*24*time.Hour {
			from = to.Add(-l)
		}
		found, err := s.search(ctx, app, p.Events+" | "+p.Reports, from, to)
		if err != nil {
			return Match{}, err
		}
		f := fired{groupBy: p.by(), parts: parts, known: map[string]int{a.Token: len(a.Events)}}
		if err := f.show(found); err != nil {
			return Match{}, err
		}
		if ours, err := s.belongs(ctx, &f, mine); err != nil || !ours[a.Token] {
			return Match{Detail: "the search finds the event, but a later step drops it: " + clip(p.Reports)}, err
		}
		rows = len(found)
	}
	if n, err := strconv.Atoi(str(r.raw, "alert_threshold")); err == nil && str(r.raw, "alert_type") == "number of events" &&
		str(r.raw, "alert_comparator") == "greater than" && rows <= n {
		return Match{Detail: fmt.Sprintf("the search finds the event, but the alert asks for more than %d results", n)}, nil
	}
	if kind := str(r.raw, "alert_type"); kind != "" && kind != "always" && (kind != "number of events" || str(r.raw, "alert_comparator") != "greater than") {
		return Match{}, fmt.Errorf("%w: the search finds the event, but the alert has a condition that ProveFire cannot try (%s)", ErrCannot, clip(strings.TrimSpace(kind+" "+str(r.raw, "alert_comparator")+" "+str(r.raw, "alert_threshold")+str(r.raw, "alert_condition"))))
	}
	return Match{OK: true}, nil
}

func clip(s string) string {
	if s = strings.TrimSpace(s); len(s) > 200 {
		return s[:200] + "..."
	}
	return s
}

// span is the time of all events, with a little more on both sides.
func span(events []Event) (from, to time.Time) {
	from, to = events[0].Time, events[0].Time
	for _, e := range events {
		if e.Time.Before(from) {
			from = e.Time
		}
		if e.Time.After(to) {
			to = e.Time
		}
	}
	return from.Add(-time.Minute), to.Add(time.Minute)
}

var (
	compared = regexp.MustCompile(`([A-Za-z_][\w.{}:]*)\s*(?:!=|>=|<=|=|<|>|(?i:\bIN\s*\())`)
	// always are the fields that every event has.
	always = []string{"index", "sourcetype", "source", "host", "eventtype", "tag", "earliest", "latest", "splunk_server", "_time", "_raw", "linecount", "TERM", "CASE"}
)

// fields lists the fields that the filter compares and that no earlier step
// makes.
func (p *parsed) fields() []string {
	var out []string
	made := slices.Clone(always)
	for _, c := range p.Commands {
		if slices.Contains(counting, c.Command) {
			break
		}
		raw := quoted.ReplaceAllString(c.Raw, `""`)
		switch c.Command {
		case "search", "where":
			for _, m := range compared.FindAllStringSubmatch(raw, -1) {
				if !slices.Contains(made, m[1]) && !slices.Contains(out, m[1]) {
					out = append(out, m[1])
				}
			}
		case "fields", "table", "head", "dedup", "sort":
		default:
			// A name that this step makes is not one that the event must have.
			for _, m := range word.FindAllString(raw+" "+strings.Join(quoted.FindAllString(c.Raw, -1), " "), -1) {
				made = append(made, m)
			}
		}
	}
	return out
}

var word = regexp.MustCompile(`[A-Za-z_][\w.{}:]*`)

// Rules lists saved searches that alert.
func (s *Splunk) Rules(ctx context.Context, techniques []string, search string) ([]Listed, error) {
	es, err := s.list(ctx, "/servicesNS/-/-/saved/searches", url.Values{"count": {"5000"}, "sort_key": {"name"},
		"f": {"disabled", "is_scheduled", "alert.track", "actions", "description", "action.correlationsearch.annotations"}})
	if err != nil {
		return nil, err
	}
	var out []Listed
	for _, e := range es {
		c := e.Content
		if !yes(c["alert.track"]) && str(c, "actions") == "" {
			continue // a report, which raises no alert
		}
		var notes any
		_ = json.Unmarshal([]byte(str(c, "action.correlationsearch.annotations")), &notes)
		hit := has(e.Name, search)
		if search == "" {
			hit = names(notes, techniques) || slices.ContainsFunc(techniques, func(t string) bool { return has(e.Name+" "+str(c, "description"), t) })
		}
		if hit && !slices.ContainsFunc(out, func(l Listed) bool { return l.Ref == e.Name }) {
			out = append(out, Listed{e.Name, e.Name, runs(e)})
		}
	}
	return shorten(out), nil
}
