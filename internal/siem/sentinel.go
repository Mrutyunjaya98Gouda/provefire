package siem

import (
	"cmp"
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
	"sync"
	"time"
)

// SentinelConfig describes a workspace of Microsoft Sentinel. The account is an
// application in Microsoft Entra ID that may read the logs and the rules.
type SentinelConfig struct {
	Tenant    string `yaml:"tenant"`
	Client    string `yaml:"client"`
	SecretEnv string `yaml:"secret_env"`
	// Subscription, ResourceGroup and Workspace lead to the rules, WorkspaceID
	// to the logs.
	Subscription  string `yaml:"subscription"`
	ResourceGroup string `yaml:"resource_group"`
	Workspace     string `yaml:"workspace"`
	WorkspaceID   string `yaml:"workspace_id"`
	// Tables hold the events, for example [Event, DeviceProcessEvents].
	Tables []string `yaml:"tables"`
}

// The addresses of Microsoft's public cloud. The secret goes only to the first.
const (
	SentinelLogin = "https://login.microsoftonline.com"
	azureLogs     = "https://api.loganalytics.azure.com"
	azureRules    = "https://management.azure.com"
	rulesAPI      = "2025-09-01"
)

// Sentinel reads events, alerts and analytics rules. It was written from
// Microsoft's documents and has only met a stand-in, never the real service.
type Sentinel struct {
	login, logs, rules *client
	tenant, id, secret string
	workspace, path    string
	tables             []string
	since              time.Time

	mu     sync.Mutex
	tokens map[string]accessToken
}

type accessToken struct {
	value string
	until time.Time
}

var (
	guid      = regexp.MustCompile(`^[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$`)
	groupName = regexp.MustCompile(`^[\w.()-]{1,90}$`)
	spaceName = regexp.MustCompile(`^[A-Za-z0-9-]{1,63}$`)
	tableName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
)

// NewSentinel connects lazily: nothing is sent until the first question.
func NewSentinel(c SentinelConfig, getenv func(string) string) (*Sentinel, error) {
	return newSentinel(c, getenv, SentinelLogin, azureLogs, azureRules)
}

func newSentinel(c SentinelConfig, getenv func(string) string, login, logs, rules string) (*Sentinel, error) {
	for name, v := range map[string]string{"tenant": c.Tenant, "client": c.Client, "subscription": c.Subscription, "workspace_id": c.WorkspaceID} {
		if !guid.MatchString(v) {
			return nil, fmt.Errorf("%s is missing or is not an id such as 00000000-0000-0000-0000-000000000000", name)
		}
	}
	if !groupName.MatchString(c.ResourceGroup) || !spaceName.MatchString(c.Workspace) {
		return nil, errors.New("resource_group or workspace is missing or not valid")
	}
	if len(c.Tables) == 0 || slices.ContainsFunc(c.Tables, func(t string) bool { return !tableName.MatchString(t) }) {
		return nil, errors.New("tables is missing or not valid, for example [Event, DeviceProcessEvents]")
	}
	s := &Sentinel{tenant: c.Tenant, id: c.Client, workspace: c.WorkspaceID, tables: c.Tables, since: time.Now(), tokens: map[string]accessToken{},
		path: "/subscriptions/" + c.Subscription + "/resourceGroups/" + url.PathEscape(c.ResourceGroup) + "/providers/Microsoft.OperationalInsights/workspaces/" + c.Workspace + "/providers/Microsoft.SecurityInsights/alertRules"}
	if s.secret = getenv(c.SecretEnv); c.SecretEnv == "" || s.secret == "" {
		return nil, fmt.Errorf("secret_env is missing, or the environment variable %s is empty", c.SecretEnv)
	}
	var err error
	if s.login, err = newClient(login, TLS{}, func(*http.Request) {}); err != nil {
		return nil, err
	}
	signed := func(scope string) func(*http.Request) {
		return func(r *http.Request) {
			s.mu.Lock()
			defer s.mu.Unlock()
			r.Header.Set("Authorization", "Bearer "+s.tokens[scope].value)
		}
	}
	if s.logs, err = newClient(logs, TLS{}, signed(azureLogs)); err != nil {
		return nil, err
	}
	s.rules, err = newClient(rules, TLS{}, signed(azureRules))
	return s, err
}

// signIn gets a token for one of the services, which is valid for about an hour.
func (s *Sentinel) signIn(ctx context.Context, scope string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if time.Now().Before(s.tokens[scope].until) {
		return nil
	}
	in := url.Values{"grant_type": {"client_credentials"}, "client_id": {s.id}, "client_secret": {s.secret}, "scope": {scope + "/.default"}}
	b, err := s.login.retry(ctx, http.MethodPost, "/"+s.tenant+"/oauth2/v2.0/token", "application/x-www-form-urlencoded", []byte(in.Encode()))
	if err != nil {
		return fmt.Errorf("Microsoft did not accept the sign-in: %w", err)
	}
	var a struct {
		Token   string `json:"access_token"`
		Seconds int    `json:"expires_in"`
	}
	if err := json.Unmarshal(b, &a); err != nil || a.Token == "" {
		return errors.New("Microsoft's answer to the sign-in has no token")
	}
	s.tokens[scope] = accessToken{a.Token, time.Now().Add(time.Duration(a.Seconds)*time.Second - 5*time.Minute)}
	return nil
}

// query runs a query in KQL. It can only read: the service takes no commands
// that change something.
func (s *Sentinel) query(ctx context.Context, q string, from, to time.Time) ([]map[string]any, error) {
	if err := s.signIn(ctx, azureLogs); err != nil {
		return nil, err
	}
	in := map[string]string{"query": q, "timespan": from.UTC().Format(time.RFC3339Nano) + "/" + to.UTC().Format(time.RFC3339Nano)}
	var a struct {
		Tables []struct {
			Name    string `json:"name"`
			Columns []struct {
				Name string `json:"name"`
			} `json:"columns"`
			Rows [][]any `json:"rows"`
		} `json:"tables"`
		Error json.RawMessage `json:"error"`
	}
	if err := s.logs.call(ctx, http.MethodPost, "/v1/workspaces/"+s.workspace+"/query", in, &a); err != nil {
		return nil, err
	}
	// An incomplete answer comes with the code 200 and an error beside the rows.
	if len(a.Error) > 0 && string(a.Error) != "null" {
		return nil, fmt.Errorf("Sentinel gave only a part of the answer: %.300s", a.Error)
	}
	var out []map[string]any
	for _, t := range a.Tables {
		if t.Name != "PrimaryResult" {
			continue
		}
		for _, row := range t.Rows {
			if len(row) != len(t.Columns) {
				return nil, errors.New("a row of Sentinel's answer has not as many values as columns")
			}
			m := map[string]any{}
			for i, v := range row {
				if v != nil && v != "" {
					m[t.Columns[i].Name] = v
				}
			}
			out = append(out, m)
		}
		return out, nil
	}
	return nil, errors.New("Sentinel's answer holds no table")
}

func kustoTime(v any) time.Time {
	t, _ := time.Parse(time.RFC3339Nano, fmt.Sprint(v))
	return t
}

// eachTable writes one step for every table. A table that does not exist gives an
// error, which is right: an empty answer would look like "no event".
func (s *Sentinel) eachTable(step string) string {
	legs := make([]string, len(s.tables))
	for i, t := range s.tables {
		legs[i] = "(" + t + " | " + step + ")"
	}
	return "union withsource=provefire_table " + strings.Join(legs, ", ")
}

// Events looks for the tokens in all columns of the tables.
func (s *Sentinel) Events(ctx context.Context, tokens []string) (map[string][]Event, error) {
	out := map[string][]Event{}
	now := time.Now()
	for _, t := range tokens {
		rows, err := s.query(ctx, s.eachTable("where * has "+kqlQuote(t)+" | extend provefire_indexed=ingestion_time()")+" | order by TimeGenerated asc | take "+itoa(perToken), now.Add(-oldest), now.Add(oldest))
		if err != nil {
			return nil, err
		}
		for _, r := range rows {
			if b, err := json.Marshal(r); err == nil && strings.Contains(string(b), t) {
				out[t] = append(out[t], Event{Time: kustoTime(r["TimeGenerated"]), Ingested: kustoTime(r["provefire_indexed"]), Fields: r})
			}
		}
	}
	return out, nil
}

// Heard asks for the newest event from a machine.
func (s *Sentinel) Heard(ctx context.Context, hostname string) (Contact, error) {
	q := s.eachTable(`extend provefire_host=tostring(coalesce(column_ifexists("Computer", ""), column_ifexists("DeviceName", "")))`) +
		" | where provefire_host =~ " + kqlQuote(hostname) + " or provefire_host startswith " + kqlQuote(hostname+".") + " | summarize last=max(TimeGenerated)"
	now := time.Now()
	rows, err := s.query(ctx, q, now.Add(-30*24*time.Hour), now.Add(oldest))
	if err != nil {
		return Contact{}, err
	}
	var last time.Time
	if len(rows) > 0 {
		last = kustoTime(rows[0]["last"])
	}
	if last.IsZero() {
		return Contact{Detail: "Sentinel has no event of the last 30 days from " + hostname}, nil
	}
	return Contact{Last: last, Detail: "the newest event of this machine in Sentinel is from " + last.UTC().Format(time.DateTime) + " UTC"}, nil
}

type azureRule struct {
	Name       string `json:"name"`
	Kind       string `json:"kind"`
	Properties struct {
		DisplayName        string   `json:"displayName"`
		Enabled            bool     `json:"enabled"`
		Query              string   `json:"query"`
		QueryPeriod        string   `json:"queryPeriod"`
		TriggerOperator    string   `json:"triggerOperator"`
		TriggerThreshold   int      `json:"triggerThreshold"`
		SuppressionEnabled bool     `json:"suppressionEnabled"`
		SuppressionFor     string   `json:"suppressionDuration"`
		Techniques         []string `json:"techniques"`
	} `json:"properties"`
}

func (s *Sentinel) allRules(ctx context.Context) ([]azureRule, error) {
	if err := s.signIn(ctx, azureRules); err != nil {
		return nil, err
	}
	var out []azureRule
	path := s.path + "?api-version=" + rulesAPI
	for range 100 {
		var a struct {
			Value []azureRule `json:"value"`
			Next  string      `json:"nextLink"`
		}
		if err := s.rules.call(ctx, http.MethodGet, path, nil, &a); err != nil {
			return nil, err
		}
		out = append(out, a.Value...)
		if a.Next == "" {
			return out, nil
		}
		// The token goes only to the address that was named here.
		var ok bool
		if path, ok = strings.CutPrefix(a.Next, s.rules.base); !ok || !strings.HasPrefix(path, "/") {
			return nil, errors.New("the list of rules goes on at another address")
		}
	}
	return nil, errors.New("the list of rules has no end")
}

// Rule finds a rule by its id or by its name.
func (s *Sentinel) Rule(ctx context.Context, ref string) (*Rule, error) {
	all, err := s.allRules(ctx)
	if err != nil {
		return nil, err
	}
	var found []azureRule
	for _, r := range all {
		if strings.EqualFold(r.Name, ref) || r.Properties.DisplayName == ref {
			found = append(found, r)
		}
	}
	switch len(found) {
	case 0:
		return nil, ErrNoRule
	case 1:
		return sentinelRule(found[0]), nil
	}
	return nil, fmt.Errorf("%d rules have the name %q. Use the id of the right one", len(found), ref)
}

// shaping are the steps of KQL after which a row need not name its event.
var shaping = regexp.MustCompile(`(?i)\|\s*(summarize|make-series|count|distinct|top-nested|reduce|evaluate|project|project-keep|project-away)\b`)

func sentinelRule(a azureRule) *Rule {
	p := a.Properties
	r := &Rule{ID: strings.ToLower(a.Name), Name: p.DisplayName, Enabled: p.Enabled, raw: map[string]any{"query": p.Query, "operator": p.TriggerOperator, "threshold": p.TriggerThreshold}}
	switch a.Kind {
	case "Scheduled":
		var err error
		if r.Lookback, err = isoDuration(p.QueryPeriod); err != nil {
			r.LookbackUnknown = true
		}
	case "NRT": // it reads events as they arrive
	default:
		r.Untraceable = "a rule of the kind " + a.Kind + " does not say which events it needs"
		return r
	}
	if p.SuppressionEnabled {
		r.Warning = "it is suppressed: after one alert it stays quiet for " + cmp.Or(p.SuppressionFor, "some time")
	}
	if m := shaping.FindStringSubmatch(withoutText(p.Query)); m != nil {
		r.Untraceable = "the query of this rule has the step " + strings.ToLower(m[1]) + ", so its result need not name the events behind it"
	}
	return r
}

var kustoText = regexp.MustCompile(`@"[^"]*"|@'[^']*'|"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'|//[^\n]*`)

func withoutText(q string) string { return kustoText.ReplaceAllString(q, `""`) }

var isoPattern = regexp.MustCompile(`^P(?:([0-9]{1,4})D)?(?:T(?:([0-9]{1,5})H)?(?:([0-9]{1,6})M)?(?:([0-9]{1,8})(?:\.[0-9]+)?S)?)?$`)

// isoDuration reads a duration such as P2DT1H30M.
func isoDuration(s string) (time.Duration, error) {
	m := isoPattern.FindStringSubmatch(s)
	if m == nil || strings.Join(m[1:], "") == "" {
		return 0, fmt.Errorf("%q is not a duration", s)
	}
	var d time.Duration
	for i, unit := range []time.Duration{24 * time.Hour, time.Hour, time.Minute, time.Second} {
		if m[i+1] != "" {
			n, err := strconv.Atoi(m[i+1])
			if err != nil {
				return 0, err
			}
			d += time.Duration(n) * unit
		}
	}
	return d, nil
}

// Alerts reads the table SecurityAlert. An alert belongs to a test if it names
// the test itself, or if the query of its rule finds an event of the test in
// the time that the alert covers and had arrived when the alert was made.
func (s *Sentinel) Alerts(ctx context.Context, tokens []string) (map[string][]Alert, error) {
	now := time.Now()
	rows, err := s.query(ctx, "SecurityAlert | order by TimeGenerated desc | take "+itoa(mostAlerts), s.since.Add(-10*time.Minute), now.Add(time.Hour))
	if err != nil {
		return nil, err
	}
	out := map[string][]Alert{}
	if len(rows) == 0 {
		return out, nil
	}
	all, err := s.allRules(ctx)
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	var problem error
	if len(rows) >= mostAlerts {
		problem = fmt.Errorf("Sentinel has more than %d alerts of this time, so one of a test could be missing", mostAlerts)
	}
	came := map[string][2]time.Time{}
	made := map[string]time.Time{} // when an alert was new
	for _, r := range rows {
		if at, id := kustoTime(r["TimeGenerated"]), str(r, "SystemAlertId"); !at.IsZero() && (made[id].IsZero() || at.Before(made[id])) {
			made[id] = at
		}
	}
	for _, r := range rows {
		// Each change of an alert adds a row with the same id.
		id := str(r, "SystemAlertId")
		if id != "" && seen[id] {
			continue
		}
		seen[id] = true
		// The type of an alert holds the id of its rule.
		i := slices.IndexFunc(all, func(x azureRule) bool {
			return guid.MatchString(x.Name) && strings.Contains(strings.ToLower(str(r, "AlertType")), strings.ToLower(x.Name))
		})
		a := Alert{RuleName: str(r, "AlertName"), Time: kustoTime(r["TimeGenerated"])}
		if i >= 0 {
			a.RuleID, a.RuleName = strings.ToLower(all[i].Name), all[i].Properties.DisplayName
		}
		b, err := json.Marshal(r)
		if err != nil {
			return nil, err
		}
		var ask []string
		for _, t := range tokens {
			if strings.Contains(string(b), t) {
				out[t] = append(out[t], a)
			} else {
				ask = append(ask, t)
			}
		}
		from, to := kustoTime(r["StartTime"]), kustoTime(r["EndTime"])
		if i < 0 || all[i].Properties.Query == "" || from.IsZero() || to.Before(from) || len(ask) == 0 {
			continue
		}
		hits, err := s.hits(ctx, all[i].Properties.Query, ask, from.Add(-time.Second), to.Add(time.Second))
		if err != nil {
			return out, fmt.Errorf("the query of the rule %q failed: %w", a.RuleName, err)
		}
		at := made[id]
		if id == "" {
			at = a.Time
		}
		for t := range hits {
			if _, ok := came[t]; !ok {
				first, last, err := s.arrived(ctx, t)
				if err != nil {
					return out, err
				}
				came[t] = [2]time.Time{first, last}
			}
			first, last := came[t][0], came[t][1]
			switch {
			case at.IsZero() || first.IsZero() || !at.Before(first) && at.Before(last):
				problem = cmp.Or(problem, fmt.Errorf("it cannot be told whether the event was there when %q raised an alert", a.RuleName))
			case !at.Before(last):
				out[t] = append(out[t], a)
			}
			// Otherwise something else set it off, before the event of the test came.
		}
	}
	return out, problem
}

// arrived says when the events of a test came into the logs.
func (s *Sentinel) arrived(ctx context.Context, token string) (first, last time.Time, err error) {
	evs, err := s.Events(ctx, []string{token})
	for _, e := range evs[token] {
		if e.Ingested.IsZero() {
			return time.Time{}, time.Time{}, err
		}
		if first.IsZero() || e.Ingested.Before(first) {
			first = e.Ingested
		}
		if e.Ingested.After(last) {
			last = e.Ingested
		}
	}
	return first, last, err
}

// hits runs the query of a rule and tells which tokens its result names.
func (s *Sentinel) hits(ctx context.Context, query string, tokens []string, from, to time.Time) (map[string]bool, error) {
	list := make([]string, len(tokens))
	for i, t := range tokens {
		list[i] = "* has " + kqlQuote(t)
	}
	// A line of its own, because the query can end with a remark.
	rows, err := s.query(ctx, strings.TrimRight(strings.TrimSpace(query), ";")+"\n| where "+strings.Join(list, " or ")+"\n| take 1000", from, to)
	if err != nil {
		return nil, err
	}
	out := map[string]bool{}
	for _, r := range rows {
		b, err := json.Marshal(r)
		if err != nil {
			return nil, err
		}
		for _, t := range tokens {
			if strings.Contains(string(b), t) {
				out[t] = true
			}
		}
	}
	return out, nil
}

// Match runs the query of a rule over the time of an attempt.
func (s *Sentinel) Match(ctx context.Context, r *Rule, a Attempt) (Match, error) {
	query, _ := r.raw["query"].(string)
	switch {
	case r.Untraceable != "":
		return Match{}, fmt.Errorf("%w: %s", ErrCannot, r.Untraceable)
	case query == "":
		return Match{}, fmt.Errorf("%w: the rule shows no query", ErrCannot)
	case len(a.Events) == 0:
		return Match{}, fmt.Errorf("%w: there is no event to match", ErrCannot)
	}
	from, to := span(a.Events)
	found, err := s.hits(ctx, query, []string{a.Token}, from, to)
	if err != nil {
		return Match{}, err
	}
	if !found[a.Token] {
		return Match{Detail: "the query of the rule does not find the event"}, nil
	}
	if op, _ := r.raw["operator"].(string); op != "" {
		if n, _ := r.raw["threshold"].(int); op != "GreaterThan" || n > 0 {
			return Match{}, fmt.Errorf("%w: the query finds the event, but the alert also depends on the number of results (%s %d)", ErrCannot, op, n)
		}
	}
	return Match{OK: true}, nil
}

// Rules lists the rules that have a query.
func (s *Sentinel) Rules(ctx context.Context, techniques []string, search string) ([]Listed, error) {
	all, err := s.allRules(ctx)
	if err != nil {
		return nil, err
	}
	var out []Listed
	for _, r := range all {
		p := r.Properties
		if p.Query == "" {
			continue
		}
		var ids []any
		for _, t := range p.Techniques {
			ids = append(ids, t)
		}
		if search == "" && names(ids, techniques) || search != "" && (has(p.DisplayName, search) || has(r.Name, search)) {
			out = append(out, Listed{r.Name, p.DisplayName, p.Enabled})
		}
	}
	return shorten(out), nil
}

var (
	_ SIEM       = (*Sentinel)(nil)
	_ Hearer     = (*Sentinel)(nil)
	_ RuleLister = (*Sentinel)(nil)
	_ SIEM       = (*Splunk)(nil)
	_ Hearer     = (*Splunk)(nil)
	_ RuleLister = (*Splunk)(nil)
)
