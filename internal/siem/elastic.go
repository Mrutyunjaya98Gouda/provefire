package siem

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// ElasticConfig points at Elasticsearch and Kibana with Elastic Security.
type ElasticConfig struct {
	Elasticsearch string `yaml:"elasticsearch"`
	Kibana        string `yaml:"kibana"`
	Space         string `yaml:"space"`
	EventsIndex   string `yaml:"events_index"`
	// TokenFields are searched for the token.
	TokenFields []string `yaml:"token_fields"`
	APIKeyEnv   string   `yaml:"api_key_env"`
	User        string   `yaml:"user"`
	PasswordEnv string   `yaml:"password_env"`
	TLS         TLS      `yaml:"tls"`
}

var defaultTokenFields = []string{"process.working_directory", "process.command_line", "process.args", "process.title", "file.path", "process.executable", "winlog.event_data.CurrentDirectory", "winlog.event_data.Image"}

// Elastic is Elastic Security 9.
type Elastic struct {
	es, kb        *client
	space, events string
	fields        []string
	readable      map[string]bool
}

var spacePattern = regexp.MustCompile(`^[a-z0-9_-]+$`)

// NewElastic checks the settings. getenv returns secrets by name.
func NewElastic(c ElasticConfig, getenv func(string) string) (*Elastic, error) {
	if c.Space == "" {
		c.Space = "default"
	}
	if !spacePattern.MatchString(c.Space) {
		return nil, fmt.Errorf("space %q is not valid", c.Space)
	}
	if c.EventsIndex == "" || strings.ContainsAny(c.EventsIndex, "/?#% ") {
		return nil, errors.New("events_index is missing or not valid, for example logs-*,auditbeat-*")
	}
	if len(c.TokenFields) == 0 {
		c.TokenFields = defaultTokenFields
	}
	auth, err := credentials(c.APIKeyEnv, c.User, c.PasswordEnv, getenv)
	if err != nil {
		return nil, err
	}
	es, err := newClient(c.Elasticsearch, c.TLS, auth)
	if err != nil {
		return nil, fmt.Errorf("elasticsearch: %w", err)
	}
	kb, err := newClient(c.Kibana, c.TLS, func(r *http.Request) {
		auth(r)
		r.Header.Set("kbn-xsrf", "provefire")
		r.Header.Set("elastic-api-version", "2023-10-31")
	})
	if err != nil {
		return nil, fmt.Errorf("kibana: %w", err)
	}
	if c.Space != "default" {
		kb.base += "/s/" + c.Space
	}
	return &Elastic{es: es, kb: kb, space: c.Space, events: c.EventsIndex, fields: c.TokenFields, readable: map[string]bool{}}, nil
}

func credentials(keyEnv, user, passEnv string, getenv func(string) string) (func(*http.Request), error) {
	switch {
	case keyEnv != "" && user == "" && passEnv == "":
		key := getenv(keyEnv)
		if key == "" {
			return nil, fmt.Errorf("the environment variable %s is empty", keyEnv)
		}
		return func(r *http.Request) { r.Header.Set("Authorization", "ApiKey "+key) }, nil
	case keyEnv == "" && user != "" && passEnv != "":
		pass := getenv(passEnv)
		if pass == "" {
			return nil, fmt.Errorf("the environment variable %s is empty", passEnv)
		}
		return func(r *http.Request) { r.SetBasicAuth(user, pass) }, nil
	}
	return nil, errors.New("set either api_key_env, or user and password_env")
}

type hits struct {
	TimedOut bool `json:"timed_out"`
	Shards   struct {
		Failed int `json:"failed"`
	} `json:"_shards"`
	Hits struct {
		Hits []struct {
			Source map[string]any `json:"_source"`
		} `json:"hits"`
	} `json:"hits"`
}

const perToken = 50

// search returns the documents for each token. The token is checked again here,
// because a wildcard can match in an unexpected field.
func (e *Elastic) search(ctx context.Context, index string, tokens []string, filter ...any) (map[string][]map[string]any, error) {
	if err := e.mayRead(ctx, index); err != nil {
		return nil, err
	}
	out := map[string][]map[string]any{}
	// One request for each token keeps one noisy token from hiding another.
	for _, t := range tokens {
		var should []any
		for _, f := range e.fields {
			should = append(should, map[string]any{"wildcard": map[string]any{f: map[string]any{"value": "*" + t + "*"}}})
		}
		q := map[string]any{
			"size": perToken, "sort": []any{map[string]any{"@timestamp": "asc"}},
			"query": map[string]any{"bool": map[string]any{"should": should, "minimum_should_match": 1, "filter": filter}},
		}
		var h hits
		path := "/" + index + "/_search?ignore_unavailable=true&allow_no_indices=true"
		if err := e.es.call(ctx, http.MethodPost, path, q, &h); err != nil {
			return nil, err
		}
		if h.TimedOut || h.Shards.Failed > 0 {
			return nil, fmt.Errorf("elasticsearch searched only a part of %s", index)
		}
		for _, d := range h.Hits.Hits {
			if b, err := json.Marshal(d.Source); err == nil && strings.Contains(string(b), t) {
				out[t] = append(out[t], d.Source)
			}
		}
	}
	return out, nil
}

// mayRead checks the rights for an index. A search leaves out an index that the
// account may not read, and the empty answer looks like "no alert".
func (e *Elastic) mayRead(ctx context.Context, index string) error {
	if e.readable[index] {
		return nil
	}
	var names []string
	for _, n := range strings.Split(index, ",") {
		// Rights on other clusters cannot be asked for here. "-name" leaves out.
		if n != "" && !strings.HasPrefix(n, "-") && !strings.Contains(n, ":") {
			names = append(names, n)
		}
	}
	if len(names) > 0 {
		var res struct {
			All bool `json:"has_all_requested"`
		}
		q := map[string]any{"index": []any{map[string]any{"names": names, "privileges": []string{"read"}}}}
		if err := e.es.call(ctx, http.MethodPost, "/_security/user/_has_privileges", q, &res); err != nil {
			return fmt.Errorf("the rights for %s could not be checked: %w", index, err)
		}
		if !res.All {
			return fmt.Errorf("this account may not read all of %s", index)
		}
	}
	e.readable[index] = true
	return nil
}

// Events finds the raw records.
func (e *Elastic) Events(ctx context.Context, tokens []string) (map[string][]Event, error) {
	docs, err := e.search(ctx, e.events, tokens)
	out := map[string][]Event{}
	for t, ds := range docs {
		for _, d := range ds {
			out[t] = append(out[t], Event{Time: stamp(lookup(d, "@timestamp")), Ingested: stamp(lookup(d, "event.ingested")), Fields: d})
		}
	}
	return out, err
}

// Heard finds the newest event of a machine, whatever it is about.
func (e *Elastic) Heard(ctx context.Context, hostname string) (Contact, error) {
	if err := e.mayRead(ctx, e.events); err != nil {
		return Contact{}, err
	}
	q := map[string]any{
		"size": 1, "sort": []any{map[string]any{"@timestamp": map[string]any{"order": "desc", "unmapped_type": "date"}}},
		"query": map[string]any{"bool": map[string]any{"minimum_should_match": 1, "should": []any{
			map[string]any{"term": map[string]any{"host.name": hostname}},
			map[string]any{"term": map[string]any{"host.hostname": hostname}},
		}}},
	}
	var h hits
	if err := e.es.call(ctx, http.MethodPost, "/"+e.events+"/_search?ignore_unavailable=true&allow_no_indices=true", q, &h); err != nil {
		return Contact{}, err
	}
	if h.TimedOut || h.Shards.Failed > 0 {
		return Contact{}, fmt.Errorf("elasticsearch searched only a part of %s", e.events)
	}
	if len(h.Hits.Hits) == 0 {
		return Contact{Detail: "Elastic has no event at all with the name " + hostname}, nil
	}
	t := stamp(lookup(h.Hits.Hits[0].Source, "@timestamp"))
	return Contact{Last: t, Detail: "the newest event of this machine in Elastic is from " + t.UTC().Format(time.DateTime) + " UTC"}, nil
}

// Alerts finds the alerts of Elastic Security.
func (e *Elastic) Alerts(ctx context.Context, tokens []string) (map[string][]Alert, error) {
	docs, err := e.search(ctx, ".alerts-security.alerts-"+e.space, tokens)
	out := map[string][]Alert{}
	for t, ds := range docs {
		for _, d := range ds {
			out[t] = append(out[t], Alert{
				RuleID: text(d, "kibana.alert.rule.uuid"), RuleName: text(d, "kibana.alert.rule.name"),
				Time: stamp(lookup(d, "@timestamp")),
			})
		}
	}
	return out, err
}

// Rule finds a rule by rule_id, by id, or by its exact name.
func (e *Elastic) Rule(ctx context.Context, ref string) (*Rule, error) {
	var raw map[string]any
	for _, key := range []string{"rule_id", "id"} {
		err := e.kb.call(ctx, http.MethodGet, "/api/detection_engine/rules?"+key+"="+url.QueryEscape(ref), nil, &raw)
		if err == nil {
			return elasticRule(raw)
		}
		// Kibana answers 400 when an id is not a UUID.
		if !isStatus(err, http.StatusNotFound) && !(key == "id" && isStatus(err, http.StatusBadRequest)) {
			return nil, err
		}
	}
	var list struct {
		Data []map[string]any `json:"data"`
	}
	q := url.Values{"per_page": {"100"}, "filter": {"alert.attributes.name: " + strconv.Quote(ref)}}
	if err := e.kb.call(ctx, http.MethodGet, "/api/detection_engine/rules/_find?"+q.Encode(), nil, &list); err != nil {
		return nil, err
	}
	var found []map[string]any
	for _, r := range list.Data {
		if r["name"] == ref {
			found = append(found, r)
		}
	}
	switch len(found) {
	case 0:
		return nil, ErrNoRule
	case 1:
		return elasticRule(found[0])
	}
	return nil, fmt.Errorf("%d rules are named %q. Use the rule_id", len(found), ref)
}

func elasticRule(raw map[string]any) (*Rule, error) {
	r := &Rule{ID: text(raw, "id"), Name: text(raw, "name"), raw: raw}
	r.Enabled, _ = raw["enabled"].(bool)
	if r.ID == "" {
		return nil, errors.New("kibana returned a rule without an id")
	}
	last := text(raw, "execution_summary.last_execution.message")
	switch text(raw, "execution_summary.last_execution.status") {
	case "failed":
		r.Problem = "its last run failed: " + last
	case "partial failure":
		r.Warning = last
	}
	if kind := text(raw, "type"); !slices.Contains(traceable, kind) {
		r.Untraceable = "an alert of a " + kind + " rule does not name the event that caused it"
	}
	from, ok := strings.CutPrefix(text(raw, "from"), "now-")
	var err error
	r.Lookback, err = parseDateMath(from)
	r.LookbackUnknown = !ok || err != nil
	return r, nil
}

func parseDateMath(s string) (time.Duration, error) {
	if s == "" {
		return 0, errors.New("empty")
	}
	n, err := strconv.Atoi(s[:len(s)-1])
	unit := map[byte]time.Duration{'s': time.Second, 'm': time.Minute, 'h': time.Hour, 'H': time.Hour, 'd': 24 * time.Hour, 'w': 7 * 24 * time.Hour}[s[len(s)-1]]
	if err != nil || unit == 0 || n < 0 {
		return 0, fmt.Errorf("%q is not a time span", s)
	}
	return time.Duration(n) * unit, nil
}

// Only these rule types copy the source event, and with it the token, into the
// alert. The others count or combine events.
var traceable = []string{"query", "saved_query", "new_terms"}

var notForPreview = []string{
	"id", "updated_at", "updated_by", "created_at", "created_by", "revision", "immutable", "rule_source",
	"execution_summary", "required_fields", "related_integrations", "enabled", "output_index", "actions",
}

// Match lets Elastic run the rule once more, as a preview, over the time of the
// attempt. The rule itself is not touched and no real alert is made.
func (e *Elastic) Match(ctx context.Context, r *Rule, a Attempt) (Match, error) {
	if r.Untraceable != "" {
		return Match{}, fmt.Errorf("%w: %s", ErrCannot, r.Untraceable)
	}
	if len(a.Events) == 0 {
		return Match{}, fmt.Errorf("%w: there is no event to match", ErrCannot)
	}
	ok, err := e.preview(ctx, r.raw, a)
	if err != nil {
		return Match{}, err
	}
	if ok {
		return Match{OK: true}, nil
	}
	if x, _ := r.raw["exceptions_list"].([]any); len(x) > 0 {
		without := clone(r.raw)
		without["exceptions_list"] = []any{}
		if ok, err := e.preview(ctx, without, a); err == nil && ok {
			return Match{Detail: "the rule matches, but one of its exceptions hides the event"}, nil
		}
	}
	m := Match{Detail: "the query does not match the event"}
	for _, f := range queryFields(text(r.raw, "query")) {
		if !slices.ContainsFunc(a.Events, func(ev Event) bool { return lookup(ev.Fields, f) != nil }) {
			m.MissingFields = append(m.MissingFields, f)
		}
	}
	return m, nil
}

func clone(m map[string]any) map[string]any {
	out := make(map[string]any, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

func (e *Elastic) preview(ctx context.Context, raw map[string]any, a Attempt) (bool, error) {
	first, last := a.Events[0].Time, a.Events[0].Time
	for _, ev := range a.Events {
		if ev.Time.Before(first) {
			first = ev.Time
		}
		if ev.Time.After(last) {
			last = ev.Time
		}
	}
	id, err := e.startPreview(ctx, raw, last.Sub(first)+2*time.Minute, last.Add(time.Minute))
	if err != nil {
		return false, err
	}
	docs, err := e.search(ctx, ".preview.alerts-security.alerts-"+e.space, []string{a.Token},
		map[string]any{"term": map[string]any{"kibana.alert.rule.uuid": id}})
	return len(docs[a.Token]) > 0, err
}

// startPreview lets Elastic run a rule once over a span of time, and returns the
// id of the result.
func (e *Elastic) startPreview(ctx context.Context, raw map[string]any, span time.Duration, end time.Time) (string, error) {
	body := clone(raw)
	for _, k := range notForPreview {
		delete(body, k)
	}
	// Some fields come back as null and are not accepted as null.
	for k, v := range body {
		if v == nil {
			delete(body, k)
		}
	}
	body["interval"] = strconv.Itoa(int(span.Seconds())) + "s"
	body["from"] = "now-" + strconv.Itoa(int(span.Seconds())) + "s"
	body["to"] = "now"
	body["invocationCount"] = 1
	body["timeframeEnd"] = end.UTC().Format(time.RFC3339)
	var res struct {
		PreviewID string `json:"previewId"`
		IsAborted bool   `json:"isAborted"`
		Logs      []struct {
			Errors []any `json:"errors"`
		} `json:"logs"`
	}
	if err := e.kb.call(ctx, http.MethodPost, "/api/detection_engine/rules/preview", body, &res); err != nil {
		return "", err
	}
	for _, l := range res.Logs {
		if len(l.Errors) > 0 {
			b, _ := json.Marshal(l.Errors)
			return "", fmt.Errorf("the rule failed in a preview: %.300s", b)
		}
	}
	if res.IsAborted || res.PreviewID == "" {
		return "", errors.New("the rule preview did not finish")
	}
	return res.PreviewID, nil
}

var (
	quoted    = regexp.MustCompile(`"(?:[^"\\]|\\.)*"`)
	fieldName = regexp.MustCompile(`(@?[A-Za-z_][\w.\-]*)\s*(?::|>=|<=|<|>)`)
)

// queryFields lists the fields that a KQL or Lucene query names.
func queryFields(q string) []string {
	var out []string
	for _, m := range fieldName.FindAllStringSubmatch(quoted.ReplaceAllString(q, `""`), -1) {
		if !slices.Contains(out, m[1]) {
			out = append(out, m[1])
		}
	}
	return out
}

// lookup finds a.b.c in nested objects and in objects with dotted names.
func lookup(m map[string]any, path string) any {
	if v, ok := m[path]; ok {
		return v
	}
	for i := range path {
		if path[i] != '.' {
			continue
		}
		if sub, ok := m[path[:i]].(map[string]any); ok {
			if v := lookup(sub, path[i+1:]); v != nil {
				return v
			}
		}
	}
	return nil
}

func text(m map[string]any, path string) string {
	s, _ := lookup(m, path).(string)
	return s
}

func stamp(v any) time.Time {
	s, _ := v.(string)
	for _, layout := range []string{time.RFC3339Nano, "2006-01-02T15:04:05.999-0700"} {
		if t, err := time.Parse(layout, s); err == nil {
			return t
		}
	}
	return time.Time{}
}
