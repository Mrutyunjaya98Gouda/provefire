package ui

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/Mrutyunjaya98Gouda/provefire/internal/check"
	"github.com/Mrutyunjaya98Gouda/provefire/internal/drill"
	"github.com/Mrutyunjaya98Gouda/provefire/internal/scope"
	"github.com/Mrutyunjaya98Gouda/provefire/internal/siem"
)

// Setup is what the setup pages ask for.
type Setup struct {
	Kind          string    `json:"kind"`
	Elasticsearch string    `json:"elasticsearch"`
	Kibana        string    `json:"kibana"`
	Index         string    `json:"index"`
	Space         string    `json:"space"`
	Login         string    `json:"login"`
	User          string    `json:"user"`
	API           string    `json:"api"`
	AlertsSSH     string    `json:"alerts_ssh"`
	Splunk        string    `json:"splunk"`
	SplunkIndex   string    `json:"splunk_index"`
	AlertsIndex   string    `json:"alerts_index"`
	Tenant        string    `json:"tenant"`
	Client        string    `json:"client"`
	Subscription  string    `json:"subscription"`
	ResourceGroup string    `json:"resource_group"`
	Workspace     string    `json:"workspace"`
	WorkspaceID   string    `json:"workspace_id"`
	Tables        string    `json:"tables"`
	CAFile        string    `json:"ca_file"`
	Pin           string    `json:"pin"`
	Secret        string    `json:"secret,omitempty"`
	Machines      []Machine `json:"machines"`
	Owner         string    `json:"owner"`
	ApprovedBy    string    `json:"approved_by"`
	Until         string    `json:"until"`
	// OtherHosts are named in the permission, but by no machine here.
	OtherHosts []string `json:"other_hosts,omitempty"`
	// Seen stands for the present setup that the page showed. A new one replaces
	// only that. It is empty before the first setup.
	Seen string `json:"seen"`
}

// Machine is one computer to test. Kept is set for one that is in the suite
// already, which then stays as it is there.
type Machine struct {
	Name     string `json:"name"`
	Hostname string `json:"hostname"`
	ID       string `json:"id"`
	System   string `json:"system"`
	SSH      string `json:"ssh"`
	Log      string `json:"log"`
	Kept     bool   `json:"kept"`
	// Sensors ran when the computer was added, so they should run later too.
	Sensors []string `json:"sensors,omitempty"`
}

const (
	keyName      = "ELASTIC_API_KEY"
	elasticName  = "ELASTIC_PASSWORD"
	wazuhName    = "WAZUH_PASSWORD"
	tokenName    = "SPLUNK_TOKEN"
	splunkName   = "SPLUNK_PASSWORD"
	sentinelName = "SENTINEL_SECRET"
	wazuhAlerts  = "/var/ossec/logs/alerts/alerts.json"
	firstWait    = "5m" // the interval of most rules of Elastic
	probeTimeout = 40 * time.Second
)

var (
	// An address never begins with a dash, which ssh would take as an option.
	sshAddress = regexp.MustCompile(`^(?:([A-Za-z0-9_][A-Za-z0-9_.-]{0,63})@)?([A-Za-z0-9][A-Za-z0-9.-]{0,252})(?::([0-9]{1,5}))?$`)
	// ssh gives the command to a shell on the other side, so a path must be plain.
	plainPath = regexp.MustCompile(`^(/[A-Za-z0-9_][A-Za-z0-9._-]*)+$`)
	// channelName is a part of the event log of Windows.
	channelName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]*(/[A-Za-z0-9-]+)?$`)
	machineName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$`)
)

func ssh(address string) ([]string, error) {
	m := sshAddress.FindStringSubmatch(address)
	if m == nil {
		return nil, fmt.Errorf("%q is not an SSH address such as provefire@files.example.com", address)
	}
	out := []string{"ssh", "-oBatchMode=yes", "-oConnectTimeout=15"}
	if m[3] != "" {
		out = append(out, "-p", m[3])
	}
	to := m[2]
	if m[1] != "" {
		to = m[1] + "@" + to
	}
	return append(out, "--", to), nil
}

func agentCommand(address, log string) ([]string, error) {
	c, err := ssh(address)
	if err != nil {
		return nil, err
	}
	c = append(c, "provefire", "agent", "--allow-custom")
	if log != "" {
		if !plainPath.MatchString(log) && !channelName.MatchString(log) {
			return nil, fmt.Errorf("%q is neither a plain path such as /var/log/audit/audit.log nor an event log such as Microsoft-Windows-Sysmon/Operational", log)
		}
		c = append(c, "--host-log", log)
	}
	return c, nil
}

// system writes the part of the suite about the alarm system into an existing
// or a new node, and leaves settings alone that the page does not know.
func (s Setup) system(root *yaml.Node) error {
	parts := child(root, "siem", yaml.MappingNode)
	for _, other := range []string{"elastic", "wazuh", "splunk", "sentinel", "files"} {
		if other != s.Kind {
			drop(parts, other)
		}
	}
	n := child(parts, s.Kind, yaml.MappingNode)
	values := map[string]string{}
	order := []string{}
	put := func(k, v string) { values[k], order = v, append(order, k) }
	switch s.Kind {
	case "elastic":
		put("elasticsearch", s.Elasticsearch)
		put("kibana", s.Kibana)
		put("space", s.Space)
		put("events_index", s.Index)
		switch s.Login {
		case "key":
			put("api_key_env", keep2(n, "api_key_env", keyName))
			put("user", "")
			put("password_env", "")
		case "password":
			put("api_key_env", "")
			put("user", s.User)
			put("password_env", keep2(n, "password_env", elasticName))
		default:
			return errors.New("choose how ProveFire signs in")
		}
	case "wazuh":
		put("api", s.API)
		put("user", s.User)
		put("password_env", keep2(n, "password_env", wazuhName))
	case "splunk":
		put("url", s.Splunk)
		put("events_index", s.SplunkIndex)
		put("alerts_index", s.AlertsIndex)
		switch s.Login {
		case "key":
			put("token_env", keep2(n, "token_env", tokenName))
			put("user", "")
			put("password_env", "")
		case "password":
			put("token_env", "")
			put("user", s.User)
			put("password_env", keep2(n, "password_env", splunkName))
		default:
			return errors.New("choose how ProveFire signs in")
		}
	case "sentinel":
		put("tenant", s.Tenant)
		put("client", s.Client)
		put("secret_env", keep2(n, "secret_env", sentinelName))
		put("subscription", s.Subscription)
		put("resource_group", s.ResourceGroup)
		put("workspace", s.Workspace)
		put("workspace_id", s.WorkspaceID)
		tables := strings.FieldsFunc(s.Tables, func(r rune) bool { return r == ',' })
		for i := range tables {
			tables[i] = strings.TrimSpace(tables[i])
		}
		if err := set(n, "tables", tables); err != nil {
			return err
		}
	default:
		return errors.New("choose the alarm system")
	}
	for _, k := range order {
		if values[k] == "" {
			drop(n, k)
		} else if err := set(n, k, strings.TrimSpace(values[k])); err != nil {
			return err
		}
	}
	if s.Kind == "sentinel" {
		return nil // Microsoft's own addresses, with certificates that everybody knows
	}
	drop(n, "tls")
	if s.CAFile != "" {
		if err := set(n, "tls", siemTLS{CAFile: s.CAFile}); err != nil {
			return err
		}
	} else if s.Pin != "" {
		if err := set(n, "tls", siemTLS{Pin: s.Pin}); err != nil {
			return err
		}
	}
	if s.Kind == "wazuh" {
		alerts := get(n, "alerts")
		if s.AlertsSSH != "" {
			c, err := ssh(s.AlertsSSH)
			if err != nil {
				return err
			}
			return set(n, "alerts", map[string][]string{"command": append(c, "cat", wazuhAlerts)})
		}
		if alerts == nil || sshOf(strs(get(alerts, "command"))) != "" {
			return set(n, "alerts", map[string]string{"file": wazuhAlerts})
		}
	}
	return nil
}

type siemTLS struct {
	CAFile string `yaml:"ca_file,omitempty"`
	Pin    string `yaml:"pin_sha256,omitempty"`
}

// keep2 keeps the name of a variable that a person chose.
func keep2(n *yaml.Node, key, otherwise string) string {
	if v := get(n, key); v != nil && v.Value != "" {
		return v.Value
	}
	return otherwise
}

func strs(n *yaml.Node) []string {
	var out []string
	if n != nil {
		for _, c := range n.Content {
			out = append(out, c.Value)
		}
	}
	return out
}

// sshOf reads the address back from a command that the page wrote. A command
// that a person wrote gives "".
func sshOf(c []string) string {
	i := slices.Index(c, "--")
	if i < 0 || i+1 >= len(c) || c[0] != "ssh" {
		return ""
	}
	address := c[i+1]
	if p := slices.Index(c[:i], "-p"); p > 0 && p+1 < i {
		address += ":" + c[p+1]
	}
	if again, err := ssh(address); err != nil || !slices.Equal(again, c[:i+2]) {
		return ""
	}
	return address
}

func readSetup(f *files) Setup {
	s := Setup{Machines: []Machine{}, Owner: f.scope.Owner, ApprovedBy: f.scope.ApprovedBy, Until: f.scope.Expires.Format(time.DateOnly), Login: "key"}
	if c := f.suite.SIEM.Elastic; c != nil {
		s.Kind, s.Elasticsearch, s.Kibana, s.Index, s.Space = "elastic", c.Elasticsearch, c.Kibana, c.EventsIndex, c.Space
		s.User, s.CAFile, s.Pin = c.User, c.TLS.CAFile, c.TLS.PinSHA256
		if c.APIKeyEnv == "" {
			s.Login = "password"
		}
	}
	if c := f.suite.SIEM.Wazuh; c != nil {
		s.Kind, s.API, s.User, s.CAFile, s.Pin = "wazuh", c.API, c.User, c.TLS.CAFile, c.TLS.PinSHA256
		s.AlertsSSH = sshOf(c.Alerts.Command)
	}
	if c := f.suite.SIEM.Splunk; c != nil {
		s.Kind, s.Splunk, s.SplunkIndex, s.AlertsIndex = "splunk", c.URL, c.Events, c.AlertsIndex
		s.User, s.CAFile, s.Pin = c.User, c.TLS.CAFile, c.TLS.PinSHA256
		if c.TokenEnv == "" {
			s.Login = "password"
		}
	}
	if c := f.suite.SIEM.Sentinel; c != nil {
		s.Kind, s.Tenant, s.Client, s.Subscription = "sentinel", c.Tenant, c.Client, c.Subscription
		s.ResourceGroup, s.Workspace, s.WorkspaceID, s.Tables = c.ResourceGroup, c.Workspace, c.WorkspaceID, strings.Join(c.Tables, ",")
	}
	for _, t := range f.suite.Targets {
		m := Machine{Name: t.Name, System: t.OS(), Kept: true, SSH: sshOf(t.Agent), Log: t.HostLog, Sensors: t.Sensors}
		if len(t.Agent) > 0 && m.SSH == "" {
			m.SSH = strings.Join(t.Agent, " ")
		}
		for _, h := range f.scope.Hosts {
			if h.Hostname == t.Name {
				m.Hostname, m.ID = h.Hostname, h.MachineID
			}
		}
		s.Machines = append(s.Machines, m)
	}
	for _, h := range f.scope.Hosts {
		if !slices.ContainsFunc(f.suite.Targets, func(t check.Target) bool { return t.Name == h.Hostname }) {
			s.OtherHosts = append(s.OtherHosts, h.Hostname)
		}
	}
	b, _ := json.Marshal([]any{s, f.scope.Hosts}) // plain text, so this cannot fail
	sum := sha256.Sum256(b)
	s.Seen = hex.EncodeToString(sum[:])
	return s
}

// servers are the addresses that the setup names.
func (s Setup) servers() []string {
	switch s.Kind {
	case "wazuh":
		return []string{strings.TrimSpace(s.API)}
	case "splunk":
		return []string{strings.TrimSpace(s.Splunk)}
	case "sentinel":
		return nil
	}
	return []string{strings.TrimSpace(s.Elasticsearch), strings.TrimSpace(s.Kibana)}
}

// present returns the bytes of the suite, or none before the first setup.
func (a *app) present() ([]byte, *files, error) {
	f, err := a.store.load()
	if errors.Is(err, errNoSetup) {
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, err
	}
	return f.suiteRaw, f, nil
}

// connect tries the alarm system. It writes no file. The secret is kept in
// memory if it works.
func (a *app) connect(ctx context.Context, in Setup) (any, error) {
	a.mu.Lock()
	raw, _, err := a.present()
	h := a.secret
	a.mu.Unlock()
	if err != nil {
		return nil, err
	}
	su, err := a.trial(raw, in)
	if err != nil {
		return nil, err
	}
	if in.Pin == "" && in.CAFile == "" {
		// All servers show their certificate before one gets the secret.
		meet, cancel := context.WithTimeout(ctx, probeTimeout)
		defer cancel()
		for _, server := range in.servers() {
			if stranger, err := siem.Meet(meet, server); err != nil {
				return nil, plain(err)
			} else if stranger != nil {
				return stranger, nil
			}
		}
	}
	address := su.Secret().Address
	if in.Secret != "" {
		h = held{in.Secret, address}
	}
	if err := a.tryOut(ctx, su, h); err != nil {
		return nil, plain(err)
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if in.Secret != "" {
		a.secret = h
	}
	return nothing{}, nil
}

// trial builds a suite in memory with the new alarm system.
func (a *app) trial(raw []byte, in Setup) (*check.Suite, error) {
	b, err := editYAML(raw, func(root *yaml.Node) error {
		if raw == nil {
			if err := errors.Join(set(root, "schema", 1), set(root, "scope", "scope.yaml"),
				set(root, "targets", []map[string]string{{"name": "none-yet"}})); err != nil {
				return err
			}
		}
		return in.system(root)
	})
	if err != nil {
		return nil, err
	}
	su, err := check.ParseDraft(b)
	if err != nil {
		return nil, err
	}
	check.Resolve(su, a.store.dir())
	return su, nil
}

// tryOut asks the alarm system for alarms, events and a rule, which needs the
// same rights as a run.
func (a *app) tryOut(ctx context.Context, su *check.Suite, h held) error {
	ctx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()
	system, err := su.Connect(a.getenv(su, h))
	if err != nil {
		return err
	}
	none := []string{"pf0000000000000000"}
	if _, err := system.Alerts(ctx, none); err != nil {
		return err
	}
	if _, err := system.Events(ctx, none); err != nil && !errors.Is(err, siem.ErrCannot) {
		return err
	}
	if _, err := system.Rule(ctx, "1"); err != nil && !errors.Is(err, siem.ErrNoRule) && !errors.Is(err, siem.ErrCannot) {
		return err
	}
	return nil
}

type secretIn struct {
	Secret string `json:"secret"`
	// Plan is what the person has seen, with the address that gets the secret.
	Plan string `json:"plan"`
}

func (a *app) setSecret(ctx context.Context, in secretIn) (any, error) {
	if in.Secret == "" {
		return nil, errors.New("the field is empty")
	}
	a.mu.Lock()
	f, err := a.store.load()
	a.mu.Unlock()
	if err != nil {
		return nil, err
	}
	if in.Plan != f.plan {
		return nil, errChanged
	}
	h := held{in.Secret, f.suite.Secret().Address}
	if err := a.tryOut(ctx, f.suite, h); err != nil {
		return nil, plain(err)
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.secret = h
	return nothing{}, nil
}

type machineIn struct {
	SSH string `json:"ssh"`
	Log string `json:"log"`
}

// machine asks a computer for its name. The person has just named it, and no
// test runs.
func (a *app) machine(ctx context.Context, in machineIn) (any, error) {
	in.SSH, in.Log = strings.TrimSpace(in.SSH), strings.TrimSpace(in.Log)
	var c []string
	var err error
	if in.SSH == "" {
		if !a.o.Local {
			return nil, errors.New("only computers with Linux or Windows can be tested. Give the SSH address of one")
		}
		c = slices.Clone(a.o.Self)
		if in.Log != "" {
			c = append(c, "--host-log", in.Log)
		}
	} else if c, err = agentCommand(in.SSH, in.Log); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()
	hello, sensors, err := check.Probe(ctx, c)
	if err != nil {
		return nil, plain(err)
	}
	for _, l := range hello.Leftover {
		if !l.OK {
			return nil, fmt.Errorf("an earlier run left something behind on %s: %s", clean(hello.Hostname), clean(strings.Join(l.Left, ", ")))
		}
	}
	if !machineName.MatchString(hello.Hostname) {
		return nil, fmt.Errorf("the computer calls itself %q, which cannot be used as a name", hello.Hostname)
	}
	return Machine{Name: hello.Hostname, Hostname: hello.Hostname, ID: hello.MachineID, System: hello.OS, SSH: in.SSH, Log: in.Log, Sensors: sensors}, nil
}

// setup writes the scope and the suite. Old versions of both are kept.
func (a *app) setup(_ context.Context, in Setup) (any, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.run != nil {
		return nil, userError{http.StatusConflict, "A check is running. Wait for its end or stop it first."}
	}
	raw, f, err := a.present()
	if err != nil {
		return nil, err
	}
	seen := ""
	if f != nil {
		seen = readSetup(f).Seen
	}
	if in.Seen != seen {
		return nil, errChanged
	}
	if len(in.Machines) == 0 {
		return nil, errors.New("add at least one computer")
	}
	newScope, err := a.newScope(f, in)
	if err != nil {
		return nil, err
	}
	newSuite, err := editYAML(raw, func(root *yaml.Node) error { return a.newSuite(root, raw == nil, in) })
	if err != nil {
		return nil, err
	}
	// Both must be valid before either is written.
	if _, err := scope.Parse(newScope); err != nil {
		return nil, err
	}
	su, err := check.ParseDraft(newSuite)
	if err != nil {
		return nil, err
	}
	check.Resolve(su, a.store.dir())
	// This sends nothing. It only looks whether the settings can be right.
	if _, err := su.Connect(func(string) string { return "x" }); err != nil {
		return nil, plain(err)
	}
	scopePath := su.Scope
	now := a.now()
	if err := errors.Join(keep(scopePath, now), keep(a.store.suite, now)); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(a.store.drills(), 0o700); err != nil {
		return nil, err
	}
	// The permission first: if the second file fails, the old suite meets the new
	// permission, and each run checks both.
	if err := replace(scopePath, newScope); err != nil {
		return nil, err
	}
	return nothing{}, replace(a.store.suite, newSuite)
}

func (a *app) newSuite(root *yaml.Node, first bool, in Setup) error {
	if first {
		if err := errors.Join(set(root, "schema", 1), set(root, "scope", "scope.yaml"), set(root, "drills", []string{"drills"})); err != nil {
			return err
		}
	}
	if err := in.system(root); err != nil {
		return err
	}
	old := get(root, "targets")
	list := &yaml.Node{Kind: yaml.SequenceNode}
	for _, m := range in.Machines {
		if m.Kept {
			i := -1
			if old != nil {
				i = slices.IndexFunc(old.Content, func(n *yaml.Node) bool { v := get(n, "name"); return v != nil && v.Value == m.Name })
			}
			if i < 0 {
				return errChanged
			}
			list.Content = append(list.Content, old.Content[i])
			continue
		}
		n := &yaml.Node{Kind: yaml.MappingNode, Style: yaml.FlowStyle}
		if err := set(n, "name", m.Name); err != nil {
			return err
		}
		if m.System == drill.Windows {
			if err := set(n, "system", m.System); err != nil {
				return err
			}
		}
		if len(m.Sensors) > 0 {
			if err := set(n, "sensors", m.Sensors); err != nil {
				return err
			}
		}
		if m.SSH == "" {
			if m.Log != "" {
				if err := set(n, "host_log", m.Log); err != nil {
					return err
				}
			}
		} else {
			c, err := agentCommand(m.SSH, m.Log)
			if err != nil {
				return err
			}
			if err := set(n, "agent", c); err != nil {
				return err
			}
		}
		list.Content = append(list.Content, n)
	}
	if err := set(root, "targets", list); err != nil {
		return err
	}
	if first {
		return set(root, "wait", firstWait)
	}
	return nil
}

func (a *app) newScope(f *files, in Setup) ([]byte, error) {
	until, err := time.Parse(time.DateOnly, in.Until)
	if err != nil {
		return nil, errors.New("choose the last day of the permission")
	}
	today := a.now().UTC().Format(time.DateOnly)
	if until.Format(time.DateOnly) <= today {
		return nil, errors.New("the last day of the permission must be in the future")
	}
	var raw []byte
	var hosts []map[string]string
	add := func(name, id string) {
		h := map[string]string{"hostname": name}
		if id != "" {
			h["machine_id"] = id
		}
		if !slices.ContainsFunc(hosts, func(x map[string]string) bool { return x["hostname"] == name && x["machine_id"] == id }) {
			hosts = append(hosts, h)
		}
	}
	if f != nil {
		raw = f.scopeRaw
		// A computer that was taken off the list also loses the permission.
		for _, h := range f.scope.Hosts {
			gone := slices.ContainsFunc(f.suite.Targets, func(t check.Target) bool { return t.Name == h.Hostname }) &&
				!slices.ContainsFunc(in.Machines, func(m Machine) bool { return m.Kept && m.Name == h.Hostname })
			if !gone {
				add(h.Hostname, h.MachineID)
			}
		}
	}
	for _, m := range in.Machines {
		if !m.Kept {
			if !machineName.MatchString(m.Name) || m.Name != m.Hostname {
				return nil, fmt.Errorf("%q is not a valid name", m.Name)
			}
			add(m.Hostname, m.ID)
		}
	}
	return editYAML(raw, func(root *yaml.Node) error {
		if f == nil {
			if err := errors.Join(set(root, "schema", 1), set(root, "risk", []string{"read-only", "workspace"}), set(root, "allow_root", false)); err != nil {
				return err
			}
		}
		date := func(s string) *yaml.Node { return &yaml.Node{Kind: yaml.ScalarNode, Value: s} }
		return errors.Join(set(root, "owner", strings.TrimSpace(in.Owner)), set(root, "approved_by", strings.TrimSpace(in.ApprovedBy)),
			set(root, "approved", date(today)), set(root, "expires", date(in.Until)), set(root, "hosts", hosts))
	})
}

// addFolder lets the suite read drills from one more folder.
func (s store) addFolder(f *files, name string) error {
	return s.writeSuite(f.suiteRaw, func(root *yaml.Node) error {
		l := child(root, "drills", yaml.SequenceNode)
		l.Content = append(l.Content, &yaml.Node{Kind: yaml.ScalarNode, Value: name})
		return nil
	})
}

// plain puts frequent faults into words that help. Everything else stays as the
// engine says it.
func plain(err error) error {
	text := clean(err.Error())
	for _, x := range [][2]string{
		{"environment variable", "The password or key is missing. Enter it first."},
		{"Host key verification failed", "This computer does not know the other one yet. Open a terminal here, sign in once with ssh and confirm its fingerprint."},
		{"Permission denied (", "The other computer refused the sign-in. ProveFire needs an SSH key that works without a password."},
		{"provefire: command not found", "ProveFire is not installed on that computer, or not in a folder where it is found."},
		{"provefire: not found", "ProveFire is not installed on that computer, or not in a folder where it is found."},
		{"not the pinned one", "The server showed another certificate than the confirmed one. If Elasticsearch and Kibana have different certificates, give the file of your company's certificate authority under More settings."},
		{"401 Unauthorized", "The alarm system refused the password or key."},
		{"no such host", "There is no server with this name. Check the address."},
		{"could not resolve hostname", "There is no computer with this name. Check the address."},
		{"connection refused", "Nothing answers at this address. Check the address and the port."},
		{"context deadline exceeded", "There was no answer in time. Check the address, and whether a firewall is in between."},
	} {
		if strings.Contains(strings.ToLower(text), strings.ToLower(x[0])) {
			return fmt.Errorf("%s (%s)", x[1], text)
		}
	}
	return errors.New(text)
}
