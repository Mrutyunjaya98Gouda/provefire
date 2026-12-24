package siem

import (
	"bufio"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

// WazuhConfig points at a Wazuh 4 manager.
type WazuhConfig struct {
	API         string `yaml:"api"`
	User        string `yaml:"user"`
	PasswordEnv string `yaml:"password_env"`
	TLS         TLS    `yaml:"tls"`
	// Alerts is where alerts.json can be read, Archives is archives.json if the
	// manager has logall_json switched on.
	Alerts   Lines `yaml:"alerts"`
	Archives Lines `yaml:"archives"`
}

// Lines is a source of JSON lines: a file, or a command that prints them.
type Lines struct {
	File    string   `yaml:"file"`
	Command []string `yaml:"command"`
}

func (l Lines) set() bool { return l.File != "" || len(l.Command) > 0 }

const maxLine = 4 << 20

// Find returns the lines that hold a token.
func (l Lines) Find(ctx context.Context, tokens []string) (map[string][]map[string]any, error) {
	var in io.Reader
	finish := func() error { return nil }
	if l.File != "" {
		f, err := os.Open(l.File)
		if err != nil {
			return nil, err
		}
		in, finish = f, f.Close
	} else {
		cmd := exec.CommandContext(ctx, l.Command[0], l.Command[1:]...)
		var stderr strings.Builder
		cmd.Stderr = &limited{w: &stderr, left: 500}
		p, err := cmd.StdoutPipe()
		if err != nil {
			return nil, err
		}
		if err := cmd.Start(); err != nil {
			return nil, err
		}
		in = p
		finish = func() error {
			if err := cmd.Wait(); err != nil {
				return fmt.Errorf("%s: %w: %s", l.Command[0], err, strings.TrimSpace(stderr.String()))
			}
			return nil
		}
	}
	inHex := map[string]string{}
	for _, t := range tokens {
		// Linux audit writes a command line in hexadecimal: 7066 is "pf".
		inHex[t] = strings.ToUpper(hex.EncodeToString([]byte(t)))
	}
	out := map[string][]map[string]any{}
	unreadable := map[string]bool{}
	sc := bufio.NewScanner(in)
	sc.Buffer(make([]byte, 64<<10), maxLine)
	for sc.Scan() {
		line := sc.Text()
		if !strings.Contains(line, "pf") && !strings.Contains(line, "7066") {
			continue
		}
		for _, t := range tokens {
			if (!strings.Contains(line, t) && !strings.Contains(line, inHex[t])) || len(out[t]) >= perToken {
				continue
			}
			var d map[string]any
			if json.Unmarshal([]byte(line), &d) == nil {
				out[t] = append(out[t], d)
			} else {
				unreadable[t] = true
			}
		}
	}
	if err := sc.Err(); err != nil {
		_, _ = io.Copy(io.Discard, in)
		return nil, errors.Join(err, finish())
	}
	if err := finish(); err != nil {
		return nil, err
	}
	// The last line can be half written. The next look will find it. If there is
	// no next look, it must not count as silence.
	for t := range unreadable {
		if len(out[t]) == 0 {
			return nil, errors.New("a line that belongs to this run is not complete JSON")
		}
	}
	return out, nil
}

type limited struct {
	w    io.Writer
	left int
}

func (l *limited) Write(p []byte) (int, error) {
	n := min(len(p), l.left)
	l.left -= n
	_, err := l.w.Write(p[:n])
	return len(p), err
}

// Wazuh is a Wazuh 4 manager.
type Wazuh struct {
	api              *client
	login            *client
	alerts, archives Lines
	token            string
}

// NewWazuh checks the settings.
func NewWazuh(c WazuhConfig, getenv func(string) string) (*Wazuh, error) {
	if !c.Alerts.set() {
		return nil, errors.New("alerts needs a file or a command")
	}
	auth, err := credentials("", c.User, c.PasswordEnv, getenv)
	if err != nil {
		return nil, err
	}
	w := &Wazuh{alerts: c.Alerts, archives: c.Archives}
	if w.login, err = newClient(c.API, c.TLS, auth); err != nil {
		return nil, err
	}
	w.api, err = newClient(c.API, c.TLS, func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+w.token) })
	return w, err
}

func (w *Wazuh) call(ctx context.Context, method, path string, in, out any) error {
	for try := range 2 {
		if w.token == "" {
			var a struct {
				Data struct {
					Token string `json:"token"`
				} `json:"data"`
			}
			if err := w.login.call(ctx, http.MethodPost, "/security/user/authenticate", nil, &a); err != nil {
				return err
			}
			w.token = a.Data.Token
		}
		err := w.api.call(ctx, method, path, in, out)
		if !isStatus(err, http.StatusUnauthorized) || try == 1 {
			return err
		}
		w.token = "" // it lasts 15 minutes
	}
	return nil
}

// Events reads archives.json. Without it nobody can tell from outside whether
// an event reached the manager.
func (w *Wazuh) Events(ctx context.Context, tokens []string) (map[string][]Event, error) {
	if !w.archives.set() {
		return nil, fmt.Errorf("%w: Wazuh keeps no copy of events unless logall_json is on and archives is set", ErrCannot)
	}
	docs, err := w.archives.Find(ctx, tokens)
	out := map[string][]Event{}
	for t, ds := range docs {
		for _, d := range ds {
			// The manager writes the time of arrival. The event's own time is
			// inside the text of the log.
			out[t] = append(out[t], Event{Ingested: stamp(d["timestamp"]), Fields: d})
		}
	}
	return out, err
}

// Alerts reads alerts.json.
func (w *Wazuh) Alerts(ctx context.Context, tokens []string) (map[string][]Alert, error) {
	docs, err := w.alerts.Find(ctx, tokens)
	out := map[string][]Alert{}
	for t, ds := range docs {
		for _, d := range ds {
			out[t] = append(out[t], Alert{RuleID: text(d, "rule.id"), RuleName: text(d, "rule.description"), Time: stamp(d["timestamp"])})
		}
	}
	return out, err
}

// Rule finds a rule by its number.
func (w *Wazuh) Rule(ctx context.Context, ref string) (*Rule, error) {
	if ref == "" || strings.Trim(ref, "0123456789") != "" {
		return nil, fmt.Errorf("a Wazuh rule is a number, not %q", ref)
	}
	var a struct {
		Data struct {
			Items []struct {
				Level       int    `json:"level"`
				Status      string `json:"status"`
				Description string `json:"description"`
			} `json:"affected_items"`
		} `json:"data"`
	}
	if err := w.call(ctx, http.MethodGet, "/rules?rule_ids="+url.QueryEscape(ref), nil, &a); err != nil {
		return nil, err
	}
	if len(a.Data.Items) == 0 {
		return nil, ErrNoRule
	}
	it := a.Data.Items[len(a.Data.Items)-1] // an overwritten rule is listed last
	r := &Rule{ID: ref, Name: it.Description, Enabled: it.Status == "enabled"}
	if it.Level == 0 {
		r.Problem = "the rule has level 0, which never raises an alert"
		return r, nil
	}
	lowest, err := w.lowestLevel(ctx)
	switch {
	case err != nil:
		r.Warning = "it could not be checked whether the manager keeps alerts of this level: " + err.Error()
	case it.Level < lowest:
		r.Problem = fmt.Sprintf("the rule has level %d, and the manager only keeps alerts from level %d (log_alert_level)", it.Level, lowest)
	}
	return r, nil
}

// lowestLevel reads the level from which the manager writes alerts at all.
func (w *Wazuh) lowestLevel(ctx context.Context) (int, error) {
	var a struct {
		Data struct {
			Items []struct {
				Alerts struct {
					Level string `json:"log_alert_level"`
				} `json:"alerts"`
			} `json:"affected_items"`
		} `json:"data"`
	}
	if err := w.call(ctx, http.MethodGet, "/manager/configuration?section=alerts", nil, &a); err != nil {
		return 0, err
	}
	if len(a.Data.Items) == 0 {
		return 0, errors.New("the manager did not say")
	}
	return strconv.Atoi(a.Data.Items[0].Alerts.Level)
}

// Match gives the machine's own log lines to Wazuh's rule test.
func (w *Wazuh) Match(ctx context.Context, r *Rule, a Attempt) (Match, error) {
	if len(a.HostLog) == 0 {
		return Match{}, fmt.Errorf("%w: the machine's own log is needed for Wazuh's rule test", ErrCannot)
	}
	var other []string
	for _, event := range joinAudit(a.HostLog) {
		var res struct {
			Data struct {
				Output map[string]any `json:"output"`
			} `json:"data"`
		}
		in := map[string]any{"event": event, "log_format": "audit", "location": "provefire"}
		if err := w.call(ctx, http.MethodPut, "/logtest", in, &res); err != nil {
			return Match{}, err
		}
		id := text(res.Data.Output, "rule.id")
		if id == r.ID {
			return Match{OK: true}, nil
		}
		if id != "" {
			other = append(other, id)
		}
	}
	if len(other) > 0 {
		return Match{Detail: "rule " + strings.Join(other, ", ") + " takes the event instead"}, nil
	}
	return Match{Detail: "no rule matches the event"}, nil
}

// joinAudit makes one line of each audit event, as Wazuh's reader does.
func joinAudit(lines []string) []string {
	var out []string
	last := ""
	for _, l := range lines {
		_, rest, _ := strings.Cut(l, "msg=audit(")
		id, _, ok := strings.Cut(rest, ")")
		if ok && id == last {
			out[len(out)-1] += " " + l
			continue
		}
		out, last = append(out, l), id
	}
	return out
}

// Heard asks the manager about its agent on a machine. That the agent is
// connected does not say that it sends events.
func (w *Wazuh) Heard(ctx context.Context, hostname string) (Contact, error) {
	var a struct {
		Data struct {
			Items []struct {
				ID     string `json:"id"`
				Status string `json:"status"`
				Seen   string `json:"lastKeepAlive"`
			} `json:"affected_items"`
		} `json:"data"`
	}
	q := url.Values{"name": {hostname}, "select": {"id,status,lastKeepAlive"}}
	if err := w.call(ctx, http.MethodGet, "/agents?"+q.Encode(), nil, &a); err != nil {
		return Contact{}, err
	}
	if len(a.Data.Items) != 1 {
		return Contact{}, fmt.Errorf("%w: Wazuh knows %d agents with the name %s", ErrCannot, len(a.Data.Items), hostname)
	}
	it := a.Data.Items[0]
	c := Contact{Cut: it.Status != "active", Detail: "Wazuh lists its agent on this machine as " + strings.ReplaceAll(it.Status, "_", " ")}
	if t := stamp(it.Seen); c.Cut && !t.IsZero() {
		c.Detail += ", last heard of at " + t.UTC().Format(time.DateTime) + " UTC"
	}
	return c, nil
}

var _ Hearer = (*Wazuh)(nil)
var _ Hearer = (*Elastic)(nil)
var _ SIEM = (*Wazuh)(nil)
var _ SIEM = (*Elastic)(nil)

// Files is any system that writes alerts as JSON lines, such as Falco.
type Files struct {
	Alert, Event        Lines
	RuleField, TimeName string
}

// NewFiles checks the settings.
func NewFiles(alerts, events Lines, ruleField, timeName string) (*Files, error) {
	if !alerts.set() {
		return nil, errors.New("alerts needs a file or a command")
	}
	return &Files{alerts, events, ruleField, timeName}, nil
}

// Events reads the event file, if there is one.
func (f *Files) Events(ctx context.Context, tokens []string) (map[string][]Event, error) {
	if !f.Event.set() {
		return nil, fmt.Errorf("%w: no events source is set", ErrCannot)
	}
	docs, err := f.Event.Find(ctx, tokens)
	out := map[string][]Event{}
	for t, ds := range docs {
		for _, d := range ds {
			out[t] = append(out[t], Event{Time: stamp(lookup(d, f.TimeName)), Fields: d})
		}
	}
	return out, err
}

// Alerts reads the alert file.
func (f *Files) Alerts(ctx context.Context, tokens []string) (map[string][]Alert, error) {
	docs, err := f.Alert.Find(ctx, tokens)
	out := map[string][]Alert{}
	for t, ds := range docs {
		for _, d := range ds {
			name := text(d, f.RuleField)
			out[t] = append(out[t], Alert{RuleID: name, RuleName: name, Time: stamp(lookup(d, f.TimeName))})
		}
	}
	return out, err
}

// Rule cannot look inside another system. It only gives the name to compare.
func (f *Files) Rule(_ context.Context, ref string) (*Rule, error) {
	return &Rule{ID: ref, Name: ref}, ErrCannot
}

// Match is not possible with files.
func (f *Files) Match(context.Context, *Rule, Attempt) (Match, error) {
	return Match{}, ErrCannot
}

var _ SIEM = (*Files)(nil)

// Late reports how long an event took to arrive, if the SIEM says.
func (e Event) Late() (time.Duration, bool) {
	if e.Time.IsZero() || e.Ingested.IsZero() {
		return 0, false
	}
	return e.Ingested.Sub(e.Time), true
}
