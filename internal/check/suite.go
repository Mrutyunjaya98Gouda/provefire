package check

import (
	"bytes"
	"cmp"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/Mrutyunjaya98Gouda/provefire/internal/drill"
	"github.com/Mrutyunjaya98Gouda/provefire/internal/notify"
	"github.com/Mrutyunjaya98Gouda/provefire/internal/scope"
	"github.com/Mrutyunjaya98Gouda/provefire/internal/siem"
)

// Suite says what to test, where, and which alerts to expect.
type Suite struct {
	Schema  int      `yaml:"schema"`
	Scope   string   `yaml:"scope"`
	Drills  []string `yaml:"drills"`
	Targets []Target `yaml:"targets"`
	SIEM    struct {
		Elastic *siem.ElasticConfig `yaml:"elastic"`
		Wazuh   *siem.WazuhConfig   `yaml:"wazuh"`
		Splunk  *siem.SplunkConfig  `yaml:"splunk"`
		// Sentinel was never tried with the real service.
		Sentinel *siem.SentinelConfig `yaml:"sentinel"`
		Files    *FilesConfig         `yaml:"files"`
	} `yaml:"siem"`
	// Delivery is where alerts end up for people, as JSON lines.
	Delivery  *siem.Lines    `yaml:"delivery"`
	Wait      drill.Duration `yaml:"wait"`
	Checks    []Check        `yaml:"checks"`
	KnownGaps []Gap          `yaml:"known_gaps"`
	// Notify says who hears of a problem that the daily check finds.
	Notify *notify.Config `yaml:"notify"`
}

// FilesConfig reads alerts of any program that writes JSON lines.
type FilesConfig struct {
	Alerts    siem.Lines `yaml:"alerts"`
	Events    siem.Lines `yaml:"events"`
	RuleField string     `yaml:"rule_field"`
	TimeField string     `yaml:"time_field"`
}

// Target is one machine.
type Target struct {
	Name string `yaml:"name"`
	// System is linux, which is also meant if it is missing, or windows.
	System string `yaml:"system"`
	// Agent is the command that starts the agent, for example through ssh.
	// Without it the agent runs on this machine.
	Agent []string `yaml:"agent"`
	// HostLog is only for an agent on this machine. Elsewhere it belongs to
	// the agent command.
	HostLog string `yaml:"host_log"`
	// Sensors should run on this machine, by the id of a known one or by the
	// name of the program.
	Sensors []string `yaml:"sensors"`
}

// OS is the system that this machine should have.
func (t Target) OS() string { return cmp.Or(t.System, drill.Linux) }

// Applies tells whether a check runs on a target. A check without targets runs
// on all that have the system of its drill.
func (c Check) Applies(t Target, d *drill.Drill) bool {
	if len(c.Targets) > 0 {
		return slices.Contains(c.Targets, t.Name)
	}
	return t.OS() == d.System()
}

// Check expects one rule to notice one drill.
type Check struct {
	Drill   string   `yaml:"drill"`
	Rule    string   `yaml:"rule"`
	Targets []string `yaml:"targets"`
}

// Gap is a miss that somebody has accepted for a while.
type Gap struct {
	Drill   string     `yaml:"drill"`
	Variant string     `yaml:"variant"`
	Reason  string     `yaml:"reason"`
	Until   scope.Date `yaml:"until"`
}

const (
	defaultWait = 2 * time.Minute
	maxWait     = 2 * time.Hour
)

var targetName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$`)

// LoadSuite reads a suite. Relative paths start at the folder of the file.
func LoadSuite(path string) (*Suite, error) {
	s, _, err := ReadSuite(path, false)
	return s, err
}

// ReadSuite also returns the bytes that it read. A draft may lack checks, which
// is the state between the setup and the first choice of a rule.
func ReadSuite(path string, draft bool) (*Suite, []byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, 1<<20))
	if err != nil {
		return nil, nil, err
	}
	s, err := parseSuite(b, draft)
	if err != nil {
		return nil, nil, fmt.Errorf("%s: %w", path, err)
	}
	Resolve(s, filepath.Dir(path))
	return s, b, nil
}

// channel is a name in the event log of Windows, which is not a path.
var channel = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 _-]*(/[A-Za-z0-9 _-]+)?$`)

// Resolve lets relative paths start at a folder.
func Resolve(s *Suite, dir string) {
	near := func(p *string) {
		if *p != "" && !filepath.IsAbs(*p) {
			*p = filepath.Join(dir, *p)
		}
	}
	near(&s.Scope)
	for i := range s.Drills {
		near(&s.Drills[i])
	}
	for i := range s.Targets {
		if s.Targets[i].OS() != drill.Windows || !channel.MatchString(s.Targets[i].HostLog) {
			near(&s.Targets[i].HostLog)
		}
	}
	if s.Delivery != nil {
		near(&s.Delivery.File)
	}
	if c := s.SIEM.Elastic; c != nil {
		near(&c.TLS.CAFile)
	}
	if c := s.SIEM.Splunk; c != nil {
		near(&c.TLS.CAFile)
	}
	if c := s.SIEM.Wazuh; c != nil {
		near(&c.TLS.CAFile)
		near(&c.Alerts.File)
		near(&c.Archives.File)
	}
	if s.Notify != nil && s.Notify.Email != nil {
		near(&s.Notify.Email.CAFile)
	}
	if c := s.SIEM.Files; c != nil {
		near(&c.Alerts.File)
		near(&c.Events.File)
	}
}

// ParseSuite reads and checks a suite.
func ParseSuite(b []byte) (*Suite, error) { return parseSuite(b, false) }

// ParseDraft reads a suite that may lack checks.
func ParseDraft(b []byte) (*Suite, error) { return parseSuite(b, true) }

func parseSuite(b []byte, draft bool) (*Suite, error) {
	var s Suite
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	if err := dec.Decode(&s); err != nil {
		return nil, err
	}
	if err := dec.Decode(new(yaml.Node)); !errors.Is(err, io.EOF) {
		return nil, errors.New("one file holds one suite")
	}
	var errs []error
	bad := func(format string, a ...any) { errs = append(errs, fmt.Errorf(format, a...)) }
	if s.Schema != 1 {
		bad("schema must be 1")
	}
	if s.Scope == "" {
		bad("scope is missing: the file with the permission to test")
	}
	if s.Wait == 0 {
		s.Wait = drill.Duration(defaultWait)
	}
	if time.Duration(s.Wait) > maxWait {
		bad("wait is longer than %s", maxWait)
	}
	n := 0
	for _, set := range []bool{s.SIEM.Elastic != nil, s.SIEM.Wazuh != nil, s.SIEM.Splunk != nil, s.SIEM.Sentinel != nil, s.SIEM.Files != nil} {
		if set {
			n++
		}
	}
	if n != 1 {
		bad("siem needs exactly one of elastic, wazuh, splunk, sentinel and files")
	}
	var names []string
	for _, t := range s.Targets {
		if !targetName.MatchString(t.Name) || slices.Contains(names, t.Name) {
			bad("target name %q is not valid or is used twice", t.Name)
		}
		if len(t.Agent) > 0 && t.HostLog != "" {
			bad("target %q: give --host-log to the agent command instead of host_log", t.Name)
		}
		if t.OS() != drill.Linux && t.OS() != drill.Windows {
			bad("target %q: the system must be linux or windows", t.Name)
		}
		for _, x := range t.Sensors {
			if !targetName.MatchString(x) {
				bad("target %q: %q is not the name of a sensor", t.Name, x)
			}
		}
		names = append(names, t.Name)
	}
	if len(s.Targets) == 0 {
		bad("targets is empty")
	}
	if len(s.Checks) == 0 && !draft {
		bad("checks is empty")
	}
	for i, c := range s.Checks {
		if c.Drill == "" || c.Rule == "" {
			bad("check %d needs a drill and a rule", i+1)
		}
		for _, t := range c.Targets {
			if !slices.Contains(names, t) {
				bad("check %d names the unknown target %q", i+1, t)
			}
		}
	}
	for _, t := range names {
		if len(s.Checks) > 0 && !slices.ContainsFunc(s.Checks, func(c Check) bool { return len(c.Targets) == 0 || slices.Contains(c.Targets, t) }) {
			bad("no check is for the target %q, so it would not be tested", t)
		}
	}
	for _, g := range s.KnownGaps {
		if g.Drill == "" || g.Reason == "" || g.Until.IsZero() {
			bad("a known gap needs drill, reason and until")
		}
	}
	if s.Notify != nil {
		if err := s.Notify.Check(); err != nil {
			errs = append(errs, err)
		}
	}
	if len(errs) > 0 {
		return nil, errors.Join(errs...)
	}
	return &s, nil
}

// Secret is one password or key that a suite needs. Address is where it goes: a
// secret that was given for one address must not reach another.
type Secret struct{ Name, Address, Kind string }

// Secret says what the alarm system needs. The name is empty if it needs none.
func (s *Suite) Secret() Secret {
	switch {
	case s.SIEM.Elastic != nil:
		c := s.SIEM.Elastic
		name, kind := c.APIKeyEnv, "API key"
		if name == "" {
			name, kind = c.PasswordEnv, "password"
		}
		return Secret{name, strings.Join([]string{"elastic", c.Elasticsearch, c.Kibana, c.User, c.TLS.CAFile, c.TLS.PinSHA256}, "\n"), kind}
	case s.SIEM.Wazuh != nil:
		c := s.SIEM.Wazuh
		return Secret{c.PasswordEnv, strings.Join([]string{"wazuh", c.API, c.User, c.TLS.CAFile, c.TLS.PinSHA256}, "\n"), "password"}
	case s.SIEM.Splunk != nil:
		c := s.SIEM.Splunk
		name, kind := c.TokenEnv, "token"
		if name == "" {
			name, kind = c.PasswordEnv, "password"
		}
		return Secret{name, strings.Join([]string{"splunk", c.URL, c.User, c.TLS.CAFile, c.TLS.PinSHA256}, "\n"), kind}
	case s.SIEM.Sentinel != nil:
		// It always goes to Microsoft's own address.
		c := s.SIEM.Sentinel
		return Secret{c.SecretEnv, strings.Join([]string{"sentinel", c.Tenant, c.Client}, "\n"), "client secret"}
	}
	return Secret{}
}

// Secrets lists everything that a run without a person needs.
func (s *Suite) Secrets() []Secret {
	var out []Secret
	if x := s.Secret(); x.Name != "" {
		out = append(out, x)
	}
	if s.Notify != nil {
		if e := s.Notify.Email; e != nil && e.PasswordEnv != "" {
			out = append(out, Secret{e.PasswordEnv, strings.Join([]string{"email", e.Server, e.User, e.CAFile}, "\n"), "password of the mail account"})
		}
		if c := s.Notify.Slack; c != nil {
			out = append(out, Secret{c.WebhookEnv, "slack", "address of the Slack webhook"})
		}
	}
	return out
}

// Connect opens the SIEM of the suite.
func (s *Suite) Connect(getenv func(string) string) (siem.SIEM, error) {
	switch {
	case s.SIEM.Elastic != nil:
		return siem.NewElastic(*s.SIEM.Elastic, getenv)
	case s.SIEM.Wazuh != nil:
		return siem.NewWazuh(*s.SIEM.Wazuh, getenv)
	case s.SIEM.Splunk != nil:
		return siem.NewSplunk(*s.SIEM.Splunk, getenv)
	case s.SIEM.Sentinel != nil:
		return siem.NewSentinel(*s.SIEM.Sentinel, getenv)
	}
	f := s.SIEM.Files
	if f.RuleField == "" {
		f.RuleField = "rule"
	}
	if f.TimeField == "" {
		f.TimeField = "time"
	}
	return siem.NewFiles(f.Alerts, f.Events, f.RuleField, f.TimeField)
}
