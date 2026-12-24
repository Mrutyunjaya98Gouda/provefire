// Package scope decides whether a drill may run on a machine. The scope file
// is the written permission: which machines, approved by whom, until when.
package scope

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/Mrutyunjaya98Gouda/provefire/internal/drill"
)

// MaxLifetime is the longest time that one approval can last.
const MaxLifetime = 366 * 24 * time.Hour

// Scope is a written permission to test.
type Scope struct {
	Schema     int      `yaml:"schema"`
	Owner      string   `yaml:"owner"`
	ApprovedBy string   `yaml:"approved_by"`
	Approved   Date     `yaml:"approved"`
	Expires    Date     `yaml:"expires"`
	Hosts      []Host   `yaml:"hosts"`
	Risk       []string `yaml:"risk"`
	AllowRoot  bool     `yaml:"allow_root"`
	// Drills lists drills from outside the program that were reviewed, as
	// SHA-256 of the file.
	Drills []Pin `yaml:"drills"`
}

// Host is a machine that may be tested.
type Host struct {
	Hostname  string `yaml:"hostname"`
	MachineID string `yaml:"machine_id"`
}

// Pin is a reviewed drill file.
type Pin struct {
	ID     string `yaml:"id"`
	SHA256 string `yaml:"sha256"`
}

// Date is a day, written 2026-12-31.
type Date struct{ time.Time }

// UnmarshalYAML reads a day.
func (d *Date) UnmarshalYAML(n *yaml.Node) error {
	t, err := time.Parse(time.DateOnly, n.Value)
	if err != nil {
		return fmt.Errorf("line %d: %q is not a date such as 2026-12-31", n.Line, n.Value)
	}
	d.Time = t
	return nil
}

// Load reads a scope file.
func Load(path string) (*Scope, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, 1<<20))
	if err != nil {
		return nil, err
	}
	s, err := Parse(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return s, nil
}

// Parse reads and checks a scope.
func Parse(data []byte) (*Scope, error) {
	var s Scope
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&s); err != nil {
		return nil, err
	}
	if err := dec.Decode(new(yaml.Node)); !errors.Is(err, io.EOF) {
		return nil, errors.New("one file holds one scope")
	}
	var errs []error
	bad := func(format string, a ...any) { errs = append(errs, fmt.Errorf(format, a...)) }
	if s.Schema != 1 {
		bad("schema must be 1")
	}
	if strings.TrimSpace(s.Owner) == "" {
		bad("owner is missing: who owns these machines")
	}
	if strings.TrimSpace(s.ApprovedBy) == "" {
		bad("approved_by is missing: who gave permission")
	}
	if s.Approved.IsZero() || s.Expires.IsZero() {
		bad("approved and expires are both needed")
	} else if !s.Expires.After(s.Approved.Time) {
		bad("expires must be after approved")
	} else if s.Expires.Sub(s.Approved.Time) > MaxLifetime {
		bad("one approval lasts at most a year")
	}
	if len(s.Hosts) == 0 {
		bad("hosts is empty")
	}
	for _, h := range s.Hosts {
		if h.Hostname == "" || strings.ContainsAny(h.Hostname, "*?[") {
			bad("host %q: write the full name, patterns are not allowed", h.Hostname)
		}
	}
	if len(s.Risk) == 0 {
		bad("risk is empty: list read-only, workspace, system-file")
	}
	for _, r := range s.Risk {
		if !slices.Contains([]string{"read-only", "workspace", "system-file"}, r) {
			bad("unknown risk %q", r)
		}
	}
	for _, p := range s.Drills {
		if len(p.SHA256) != 64 || strings.Trim(p.SHA256, "0123456789abcdef") != "" {
			bad("drill %q: sha256 must be 64 lower-case hex digits", p.ID)
		}
	}
	if len(errs) > 0 {
		return nil, errors.Join(errs...)
	}
	return &s, nil
}

// AllowHost checks a machine by the name and id that it reports itself.
func (s *Scope) AllowHost(hostname, machineID string, now time.Time) error {
	if now.Before(s.Approved.Time) {
		return fmt.Errorf("the approval starts on %s", s.Approved.Format(time.DateOnly))
	}
	// The last day is included.
	if !now.Before(s.Expires.AddDate(0, 0, 1)) {
		return fmt.Errorf("the approval ended on %s", s.Expires.Format(time.DateOnly))
	}
	for _, h := range s.Hosts {
		if h.Hostname != hostname {
			continue
		}
		if h.MachineID != "" && h.MachineID != machineID {
			return fmt.Errorf("machine %q has the id %q, and the scope names another one. It may be a different machine with the same name", hostname, machineID)
		}
		return nil
	}
	return fmt.Errorf("machine %q is not in the scope", hostname)
}

// AllowDrill checks one drill.
func (s *Scope) AllowDrill(d *drill.Drill) error {
	if !slices.Contains(s.Risk, d.Risk) {
		return fmt.Errorf("drill %s has the risk %q, which the scope does not allow", d.ID, d.Risk)
	}
	if d.NeedsRoot && !s.AllowRoot {
		return fmt.Errorf("drill %s needs root, and the scope does not have allow_root: true", d.ID)
	}
	if d.Builtin {
		return nil
	}
	for _, p := range s.Drills {
		if p.SHA256 == d.Digest {
			return nil
		}
	}
	return fmt.Errorf("drill %s is not part of ProveFire and its exact content is not approved. Review it, then add its sha256 %s to drills in the scope", d.ID, d.Digest)
}
