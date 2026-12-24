package history

import (
	"cmp"
	"slices"
	"strings"
	"time"

	"github.com/Mrutyunjaya98Gouda/provefire/internal/attack"
	"github.com/Mrutyunjaya98Gouda/provefire/internal/check"
	"github.com/Mrutyunjaya98Gouda/provefire/internal/drill"
)

// Run is one earlier result.
type Run struct {
	Name   string
	Report *check.Report // nil if the file cannot be read
}

// Row is one alarm on one computer over time.
type Row struct {
	Target    string `json:"target"`
	Drill     string `json:"drill"`
	Name      string `json:"name"`
	Variant   string `json:"variant"`
	Rule      string `json:"rule"`
	Lookalike bool   `json:"lookalike,omitempty"`
	// Cells holds one status for each run, in the order of the runs. It is empty
	// where this alarm was not tested.
	Cells []check.Status `json:"cells"`
	// Since is the oldest run of the present state, without a run in between
	// that says something else.
	Since string `json:"since"`
	// Current is false for an alarm that is not in the suite any more. Its last
	// answer says nothing about today.
	Current bool `json:"current"`
}

// planned tells whether a suite would still produce this result.
func planned(r check.Result, s *check.Suite, drills []*drill.Drill) bool {
	for _, d := range drills {
		if d.ID != r.Drill {
			continue
		}
		for _, t := range s.Targets {
			for _, c := range s.Checks {
				if t.Name == r.Target && c.Drill == r.Drill && c.Rule == r.Rule && c.Applies(t, d) {
					return true
				}
			}
		}
	}
	return false
}

// Good tells whether a status is what one wants.
func Good(s check.Status) bool { return s == check.StatusDetected || s == check.StatusQuiet }

// Rows puts runs side by side, newest first. Alarms that do not work come first.
func Rows(runs []Run, s *check.Suite, drills []*drill.Drill) []Row {
	index := map[string]int{}
	rows := []Row{}
	for i, run := range runs {
		if run.Report == nil {
			continue
		}
		for _, r := range run.Report.Results {
			key := strings.Join([]string{r.Target, r.Drill, r.Variant, r.Rule}, "\n")
			at, ok := index[key]
			if !ok {
				at = len(rows)
				index[key] = at
				rows = append(rows, Row{Target: r.Target, Drill: r.Drill, Name: r.Name, Variant: r.Variant, Rule: r.Rule,
					Lookalike: r.Lookalike, Cells: make([]check.Status, len(runs)), Current: planned(r, s, drills)})
			}
			rows[at].Cells[i] = r.Status
		}
	}
	for i := range rows {
		now := rows[i].Now()
		for k, s := range rows[i].Cells {
			if s != "" && s != now {
				break
			}
			if s != "" {
				rows[i].Since = runs[k].Name
			}
		}
	}
	rank := func(r Row) int {
		switch s := r.Now(); {
		case !r.Current:
			return 3
		case s == check.StatusMissed || s == check.StatusFalseAlarm:
			return 0
		case !Good(s):
			return 1
		default:
			return 2
		}
	}
	slices.SortStableFunc(rows, func(a, b Row) int {
		return cmp.Or(cmp.Compare(rank(a), rank(b)), cmp.Compare(a.Target, b.Target), cmp.Compare(a.Name, b.Name))
	})
	return rows
}

// Now is the newest known status.
func (r Row) Now() check.Status {
	for _, s := range r.Cells {
		if s != "" {
			return s
		}
	}
	return ""
}

// State is what is known about one technique.
type State string

const (
	// Working means that each test of it raised its alarm, not that every way to
	// use the technique would be noticed.
	Working State = "working"
	Missing State = "missing"
	Unclear State = "unclear"
	// Ready means that there is a test which has not run yet.
	Ready State = "ready"
	None  State = "none"
)

// worse orders the states for a technique with several tests.
var worse = []State{None, Working, Ready, Unclear, Missing}

func join(a, b State) State {
	// A test that has not run does not hide that another one works.
	if a == Ready && b == Working || a == Working && b == Ready {
		return Working
	}
	if slices.Index(worse, b) > slices.Index(worse, a) {
		return b
	}
	return a
}

// Covered is one technique with its variants.
type Covered struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	State State  `json:"state"`
	// Tests are the drills for it, Newest is when one of them last ran.
	Tests  []string  `json:"tests,omitempty"`
	Newest time.Time `json:"newest,omitzero"`
}

// Column is one tactic.
type Column struct {
	attack.Tactic
	Techniques []Covered `json:"techniques"`
}

// Map is the coverage of the whole list.
type Map struct {
	Version string   `json:"version"` // of ATT&CK
	Tactics []Column `json:"tactics"`
	// Total counts each technique once, although it can belong to several
	// tactics. The others say how many of them are in that state.
	Total   int `json:"total"`
	Working int `json:"working"`
	Missing int `json:"missing"`
	Unclear int `json:"unclear"`
	Ready   int `json:"ready"`
	// Outside names techniques of drills that are not in the list, for example
	// of an older version of ATT&CK.
	Outside []string `json:"outside"`
}

// Systems lists which systems the targets of a suite have.
func Systems(s *check.Suite) []string {
	var out []string
	for _, x := range []string{drill.Linux, drill.Windows} {
		if slices.ContainsFunc(s.Targets, func(t check.Target) bool { return t.OS() == x }) {
			out = append(out, x)
		}
	}
	return out
}

// Coverage puts the newest answers onto the list of techniques, for the systems
// of the targets. Look-alikes do not count: they are not attacks.
func Coverage(runs []Run, s *check.Suite, drills []*drill.Drill) Map {
	systems := Systems(s)
	m := Map{Version: attack.Matrix.Version, Tactics: []Column{}, Outside: []string{}}
	at := map[string]*Covered{}
	for _, t := range attack.Matrix.Techniques {
		if t.ID == attack.Main(t.ID) && slices.ContainsFunc(systems, func(s string) bool { return slices.Contains(t.Systems, s) }) {
			at[t.ID] = &Covered{ID: t.ID, Name: t.Name, State: None}
		}
	}
	add := func(techniques []string, s State, name string, when time.Time) {
		var seen []string
		for _, id := range techniques {
			id = attack.Main(id)
			c := at[id]
			if c == nil && !slices.Contains(m.Outside, id) {
				m.Outside = append(m.Outside, id)
			}
			if c == nil || slices.Contains(seen, id) {
				continue
			}
			seen = append(seen, id)
			c.State = join(c.State, s)
			if !slices.Contains(c.Tests, name) {
				c.Tests = append(c.Tests, name)
			}
			if when.After(c.Newest) {
				c.Newest = when
			}
		}
	}
	for _, d := range drills {
		if slices.Contains(systems, d.System()) {
			add(d.Techniques, Ready, d.ID, time.Time{})
		}
	}
	done := map[string]bool{}
	for _, run := range runs {
		if run.Report == nil {
			continue
		}
		for _, r := range run.Report.Results {
			key := strings.Join([]string{r.Target, r.Drill, r.Variant, r.Rule}, "\n")
			if r.Lookalike || done[key] || !planned(r, s, drills) {
				continue
			}
			done[key] = true
			now := Unclear
			switch r.Status {
			case check.StatusDetected:
				now = Working
			case check.StatusMissed:
				now = Missing
			}
			add(r.Techniques, now, r.Drill, run.Report.Started)
		}
	}
	for _, t := range attack.Matrix.Tactics {
		c := Column{Tactic: t, Techniques: []Covered{}}
		for _, x := range attack.Matrix.Techniques {
			if y := at[x.ID]; y != nil && slices.Contains(x.Tactics, t.Short) {
				c.Techniques = append(c.Techniques, *y)
			}
		}
		if len(c.Techniques) > 0 {
			m.Tactics = append(m.Tactics, c)
		}
	}
	m.Total = len(at)
	for _, c := range at {
		switch c.State {
		case Working:
			m.Working++
		case Missing:
			m.Missing++
		case Unclear:
			m.Unclear++
		case Ready:
			m.Ready++
		}
	}
	slices.Sort(m.Outside)
	return m
}
