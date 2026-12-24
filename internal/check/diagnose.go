// Package check decides why an expected alert did or did not arrive.
package check

// State is what is known about one step of the alert chain.
type State string

const (
	// Unknown means that nobody looked, or that looking failed. It is never
	// treated as a pass or as the cause.
	Unknown State = "unknown"
	OK      State = "ok"
	Broken  State = "broken"
)

// Step is one link of the chain, in the order in which an alert travels.
type Step string

const (
	Ran       Step = "ran"
	Recorded  Step = "recorded"
	Shipped   Step = "shipped"
	OnTime    Step = "on-time"
	Parsed    Step = "parsed"
	RuleReady Step = "rule-ready"
	Matched   Step = "matched"
	Alerted   Step = "alerted"
	Delivered Step = "delivered"
)

// Chain lists every step in order.
var Chain = []Step{Ran, Recorded, Shipped, OnTime, Parsed, RuleReady, Matched, Alerted, Delivered}

// Finding is the state of one step, with the evidence in words.
type Finding struct {
	State  State  `json:"state"`
	Detail string `json:"detail,omitempty"`
}

// Verdict is the answer for one attempt.
type Verdict string

const (
	Detected     Verdict = "detected"
	Missed       Verdict = "missed"
	Inconclusive Verdict = "inconclusive"
)

// Diagnosis names the first broken step and everything else that is broken.
type Diagnosis struct {
	Verdict Verdict `json:"verdict"`
	Cause   Step    `json:"cause,omitempty"`
	// Suspects are the unknown steps directly before the cause. The fault can
	// be in one of them instead.
	Suspects []Step `json:"suspects,omitempty"`
	Also     []Step `json:"also,omitempty"`
}

// Diagnose reads the chain. An alert counts only if it was seen: a missing
// answer from the SIEM is inconclusive, not a pass and not a miss.
func Diagnose(chain map[Step]Finding) Diagnosis {
	state := func(s Step) State {
		if f, ok := chain[s]; ok && f.State != "" {
			return f.State
		}
		return Unknown
	}
	// Without an attempt nothing was tested, whatever alerts exist.
	if state(Ran) != OK {
		d := Diagnosis{Verdict: Inconclusive}
		if state(Ran) == Broken {
			d.Cause = Ran
		}
		return d
	}
	if state(Alerted) == OK && state(Delivered) != Broken {
		return Diagnosis{Verdict: Detected}
	}
	if state(Alerted) == Unknown {
		return Diagnosis{Verdict: Inconclusive}
	}
	d := Diagnosis{Verdict: Missed}
	var unknown []Step
	for _, s := range Chain {
		switch state(s) {
		case Unknown:
			if d.Cause == "" {
				unknown = append(unknown, s)
			}
		case OK:
			// An event that arrived was also recorded. Nothing else proves an
			// earlier step: a rule test can use the machine's own log.
			if d.Cause == "" && s == Shipped {
				unknown = nil
			}
		case Broken:
			if d.Cause == "" {
				d.Cause, d.Suspects = s, unknown
			} else if s == Matched && state(Parsed) == Broken {
				// It follows from the missing field.
			} else if s != Alerted && s != Delivered {
				d.Also = append(d.Also, s)
			}
		}
	}
	return d
}
