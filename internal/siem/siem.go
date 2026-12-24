// Package siem reads events, alerts and rules from the systems under test. It
// changes nothing there, with one exception: Elastic's rule preview stores its
// result in a separate preview index that Elastic cleans up itself.
package siem

import (
	"context"
	"errors"
	"time"
)

var (
	// ErrNoRule means that the system answered and has no such rule.
	ErrNoRule = errors.New("there is no such rule")
	// ErrCannot means that this system cannot answer the question. It is not a
	// failure of the system and never counts as a pass.
	ErrCannot = errors.New("cannot be checked")
)

// Event is one record that carries a token.
type Event struct {
	// Time is what the record says. Ingested is when the SIEM received it, or
	// zero if the SIEM does not say.
	Time, Ingested time.Time
	Fields         map[string]any
}

// Alert is one alert that carries a token.
type Alert struct {
	RuleID, RuleName string
	Time             time.Time
}

// Rule is what the SIEM says about a rule.
type Rule struct {
	ID, Name string
	Enabled  bool
	// Problem is why the rule cannot work, Warning is what it complains about.
	Problem, Warning string
	// Untraceable is set if alerts of this rule do not name their event, for
	// example because the rule counts events.
	Untraceable string
	// Lookback is how far back the rule reads each time it runs. Zero means
	// that it reads events as they arrive.
	Lookback time.Duration
	// LookbackUnknown is set if the rule says how far it looks back in a way that
	// is not understood here.
	LookbackUnknown bool
	raw             map[string]any
}

// Is reports whether an alert came from this rule.
func (r *Rule) Is(a Alert) bool { return r.ID != "" && a.RuleID == r.ID }

// Attempt is one run of a drill, as far as a rule check needs it.
type Attempt struct {
	Token   string
	Started time.Time
	Events  []Event
	// HostLog holds the lines from the machine's own log.
	HostLog []string
}

// Match is the answer to: would this rule fire for these events?
type Match struct {
	OK bool
	// MissingFields are named by the rule and absent from every event.
	MissingFields []string
	Detail        string
}

// Contact is what a SIEM knows about a machine beyond single events.
type Contact struct {
	// Last is the time of the newest event from it, by the clock of the machine,
	// or zero if there is none or the SIEM does not say.
	Last time.Time `json:"last,omitzero"`
	// Cut is set if the SIEM itself says that it has lost the machine.
	Cut bool `json:"cut,omitempty"`
	// Old is set if Last is from before the activity of a check.
	Old    bool   `json:"old,omitempty"`
	Detail string `json:"detail,omitempty"`
}

// Hearer is a SIEM that can say when it last heard of a machine.
type Hearer interface {
	Heard(ctx context.Context, hostname string) (Contact, error)
}

// Full reports whether there may be more events than were returned.
func Full(events []Event) bool { return len(events) >= perToken }

// SIEM is a system under test.
type SIEM interface {
	Events(ctx context.Context, tokens []string) (map[string][]Event, error)
	Alerts(ctx context.Context, tokens []string) (map[string][]Alert, error)
	Rule(ctx context.Context, ref string) (*Rule, error)
	Match(ctx context.Context, r *Rule, a Attempt) (Match, error)
}
