// Package daily runs a check without a person, and tells somebody only when
// there is news: something broke, or everything works again.
package daily

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/Mrutyunjaya98Gouda/provefire/internal/check"
	"github.com/Mrutyunjaya98Gouda/provefire/internal/history"
	"github.com/Mrutyunjaya98Gouda/provefire/internal/notify"
	"github.com/Mrutyunjaya98Gouda/provefire/internal/report"
)

// Kind is what is wrong. The words for it are fixed: a message can be read by
// others, so it never holds the text of an error or a command.
type Kind string

const (
	Silent     Kind = "silent"
	Mistake    Kind = "mistake"
	Unclear    Kind = "unclear"
	Untested   Kind = "untested"
	Left       Kind = "left"
	NotRun     Kind = "not-run"
	Permission Kind = "permission"
)

var words = map[Kind]string{
	Silent:     "the alarm did not go off",
	Mistake:    "the alarm went off for normal work",
	Unclear:    "no clear answer, so nobody knows whether the alarm works",
	Untested:   "this computer could not be tested",
	Left:       "a test left something behind on this computer",
	NotRun:     "the daily check could not run at all",
	Permission: "the permission has ended, so nothing is tested any more",
}

// Problem is one thing that is wrong.
type Problem struct {
	Kind    Kind      `json:"kind"`
	Test    string    `json:"test,omitempty"`
	Machine string    `json:"machine,omitempty"`
	Since   time.Time `json:"since"`
}

// where names the test and the computer, as far as the problem has them.
func (p Problem) where() string {
	var out []string
	for _, s := range []string{p.Test, p.Machine} {
		if s != "" {
			out = append(out, report.Clean(s))
		}
	}
	return strings.Join(out, " on ")
}

func (p Problem) line() string { return strings.TrimPrefix(p.where()+": ", ": ") + words[p.Kind] }

func (p Problem) solved() string {
	if w := p.where(); w != "" {
		return w
	}
	return "the daily check runs again"
}

// State is what people have been told.
type State struct {
	Schema   int                `json:"schema"`
	Problems map[string]Problem `json:"problems"`
	Told     time.Time          `json:"told,omitzero"` // the last message
	// Ends is the last day of the permission for which the warning was sent.
	Ends string `json:"ends,omitempty"`
	// Last is the last time that the daily check was started, and Undelivered
	// is set if its message reached nobody.
	Last time.Time `json:"last,omitzero"`
	// Planned is when somebody last planned the daily start.
	Planned     time.Time `json:"planned,omitzero"`
	Undelivered string    `json:"undelivered,omitempty"`
}

func statePath(folder string) string { return filepath.Join(folder, "daily.json") }

// LoadState reads the file next to the suite. No file is the state before the
// first check.
func LoadState(folder string) (*State, error) {
	s := &State{Schema: 1, Problems: map[string]Problem{}}
	b, err := os.ReadFile(statePath(folder))
	if errors.Is(err, fs.ErrNotExist) {
		return s, nil
	}
	if err == nil {
		err = json.Unmarshal(b, s)
	}
	if err == nil && s.Schema != 1 {
		err = errors.New("it is from another version")
	}
	if err != nil {
		return nil, fmt.Errorf("%s cannot be read: %w", statePath(folder), err)
	}
	if s.Problems == nil {
		s.Problems = map[string]Problem{}
	}
	return s, nil
}

// Planned notes that the daily start was planned now.
func Planned(folder string, now time.Time) error {
	s, err := LoadState(folder)
	if err != nil {
		return err
	}
	s.Planned = now
	return s.save(folder)
}

// Late tells whether a planned check should have run by now, also if none has
// ever run.
func (s *State) Late(now time.Time) bool {
	last := s.Last
	if s.Planned.After(last) {
		last = s.Planned
	}
	return !last.IsZero() && now.Sub(last) > 26*time.Hour
}

func (s *State) save(folder string) error {
	return report.WriteFile(statePath(folder), func(w io.Writer) error {
		e := json.NewEncoder(w)
		e.SetIndent("", "  ")
		return e.Encode(s)
	})
}

const (
	remindAfter = 7 * 24 * time.Hour
	warnBefore  = 7 * 24 * time.Hour
	maxNamed    = 10
)

// found lists what is wrong in a report, and what is known to be fine. The
// variants of a test are one entry, because the words for them are the same.
func found(rep *check.Report, title func(id, name string) string, now time.Time) (bad map[string]Problem, fine map[string]bool) {
	bad, fine = map[string]Problem{}, map[string]bool{}
	away := map[string]bool{}
	for _, h := range rep.Hosts {
		key := "machine\n" + h.Target
		if away[h.Target] = h.Error != ""; h.Error != "" {
			bad[key] = Problem{Kind: Untested, Machine: h.Target, Since: now}
		} else {
			fine[key] = true
		}
	}
	key := func(r *check.Result, what string) string {
		return strings.Join([]string{what, r.Target, r.Drill, r.Rule}, "\n")
	}
	broken := map[string]bool{} // alarms with a test that did not set them off
	for i := range rep.Results {
		r := &rep.Results[i]
		if r.Attempt != nil && !r.Attempt.Cleanup.OK {
			bad["left\n"+r.Target] = Problem{Kind: Left, Machine: r.Target, Since: now}
		} else if !away[r.Target] {
			fine["left\n"+r.Target] = true
		}
		k := key(r, "test")
		if r.Lookalike {
			k = key(r, "look-alike")
		}
		p := Problem{Test: title(r.Drill, r.Name), Machine: r.Target, Since: now, Kind: Unclear}
		switch r.Status {
		case check.StatusDetected, check.StatusQuiet:
			fine[k] = true
			continue
		case check.StatusMissed:
			p.Kind = Silent
		case check.StatusFalseAlarm:
			p.Kind = Mistake
		}
		broken[k] = true
		// Somebody has accepted a known gap, and a machine that could not be
		// tested is already named.
		if old, known := bad[k]; r.KnownGap == "" && !away[r.Target] && (!known || rank[p.Kind] < rank[old.Kind]) {
			bad[k] = p
		}
	}
	for i := range rep.Results {
		// Whether a broken alarm would stay quiet for normal work cannot be known.
		// That it is broken is said already, or somebody has accepted it.
		k := key(&rep.Results[i], "look-alike")
		if broken[key(&rep.Results[i], "test")] && bad[k].Kind == Unclear {
			delete(bad, k)
			delete(fine, k)
		}
	}
	for k := range bad {
		delete(fine, k)
	}
	return bad, fine
}

// compare says what is new. next is the state after people were told.
func (s *State) compare(rep *check.Report, bad map[string]Problem, fine map[string]bool) (next map[string]Problem, news, solved []Problem) {
	next = map[string]Problem{}
	present := map[string]bool{} // machines and tests that the suite still has
	if rep != nil {
		for _, h := range rep.Hosts {
			present[h.Target] = true
		}
	}
	for k, old := range s.Problems {
		switch _, still := bad[k]; {
		case still:
		case fine[k], (old.Kind == NotRun || old.Kind == Permission) && rep != nil:
			solved = append(solved, old)
		case rep == nil, present[old.Machine] && !fine["machine\n"+old.Machine]:
			next[k] = old // nothing is known about it today
		}
		// Anything else is not tested any more.
	}
	for k, p := range bad {
		old, known := s.Problems[k]
		if known {
			p.Since = old.Since
		}
		next[k] = p
		if !known || old.Kind == Unclear && p.Kind != Unclear {
			news = append(news, p)
		}
	}
	for _, l := range [][]Problem{news, solved} {
		slices.SortFunc(l, func(a, b Problem) int {
			return cmp.Or(cmp.Compare(rank[a.Kind], rank[b.Kind]), cmp.Compare(a.Machine, b.Machine), cmp.Compare(a.Test, b.Test))
		})
	}
	return next, news, solved
}

var rank = map[Kind]int{Permission: 0, NotRun: 1, Left: 2, Silent: 3, Untested: 4, Mistake: 5, Unclear: 6}

func plural(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}

func list(title string, ps []Problem, say func(Problem) string) []string {
	out := []string{title}
	for i, p := range ps {
		if i == maxNamed {
			out = append(out, fmt.Sprintf("- and %d more", len(ps)-i))
			break
		}
		out = append(out, "- "+say(p))
	}
	return append(out, "")
}

// message writes the news. It returns false if there is none.
func (s *State) message(next map[string]Problem, news, solved []Problem, ends time.Time, now time.Time) (notify.Message, bool) {
	var m notify.Message
	left := ends.AddDate(0, 0, 1).Sub(now)
	soon := !ends.IsZero() && left > 0 && left <= warnBefore && s.Ends != ends.Format(time.DateOnly)
	again := len(next) > 0 && now.Sub(s.Told) >= remindAfter
	switch {
	case len(news) > 0:
		m.Subject = "ProveFire found " + plural(len(news), "new problem", "new problems")
		m.Lines = list("New since the last message:", news, Problem.line)
		if len(solved) > 0 {
			m.Lines = append(m.Lines, list("Solved:", solved, Problem.solved)...)
		}
		if old := len(next) - len(news); old > 0 {
			m.Lines = append(m.Lines, "Still open from before: "+plural(old, "problem", "problems"), "")
		}
	case len(solved) > 0 && len(next) == 0:
		// Not "everything works": somebody may have accepted a gap.
		m.Subject = "ProveFire: no known problem is open any more"
		m.Lines = list("Solved:", solved, Problem.solved)
	case again:
		var open []Problem
		for _, p := range next {
			open = append(open, p)
		}
		slices.SortFunc(open, func(a, b Problem) int { return cmp.Or(a.Since.Compare(b.Since), cmp.Compare(a.line(), b.line())) })
		m.Subject = "ProveFire reminder: " + plural(len(open), "problem is", "problems are") + " still open"
		m.Lines = list("Still open:", open, Problem.line)
	case soon:
		m.Subject = "ProveFire: the permission for the tests ends soon"
	default:
		return m, false
	}
	if soon {
		m.Lines = append(m.Lines, "The permission ends on "+ends.Format("2 January 2006")+". After that day, ProveFire tests nothing until somebody agrees again.", "")
	}
	m.Lines = append(m.Lines, "Open ProveFire to see where it got lost and what to do. This message leaves out all technical details, because others could read it.")
	return m, true
}

// Options for one daily check.
type Options struct {
	Folder string // of the suite
	// Open connects everything that a run needs.
	Open func() (*check.Runner, error)
	// Ends is the last day of the permission, or zero if it could not be read.
	Ends  time.Time
	Title func(id, name string) string
	Send  func(context.Context, notify.Message) error
	Now   func() time.Time
	// Limit is how long a check may take, or zero for the usual time.
	Limit time.Duration
}

// limit is shorter than what the timers of the system allow. They would end the
// program, and then nobody would hear that the check never comes to its end.
const limit = 5 * time.Hour

// Once runs the check, keeps its result, and sends a message if there is news.
// The report is nil if nothing could be tested.
func Once(ctx context.Context, o Options) (*check.Report, error) {
	now := o.Now()
	s, err := LoadState(o.Folder)
	if err != nil {
		// It stays as it is for a person to look at. Silence would look as if
		// everything works, so this is told every day.
		p := Problem{Kind: NotRun, Since: now}
		m, _ := (&State{Told: now}).message(map[string]Problem{"run": p}, []Problem{p}, nil, time.Time{}, now)
		return nil, errors.Join(err, o.Send(ctx, m))
	}
	bad, fine := map[string]Problem{}, map[string]bool{}
	var rep *check.Report
	var runErr error
	if !o.Ends.IsZero() && !now.Before(o.Ends.AddDate(0, 0, 1)) {
		runErr = errors.New("the permission has ended")
		bad["permission"] = Problem{Kind: Permission, Since: now}
	} else {
		var r *check.Runner
		if r, runErr = o.Open(); runErr == nil {
			limited, cancel := context.WithTimeout(ctx, cmp.Or(o.Limit, limit))
			rep, runErr = r.Run(limited)
			cancel()
		}
		if ctx.Err() != nil {
			// The computer is shutting down, or a person stopped it. That is no news.
			return rep, ctx.Err()
		}
		if rep == nil {
			bad["run"] = Problem{Kind: NotRun, Since: now}
		} else {
			bad, fine = found(rep, o.Title, now)
			if _, err := history.Folder(o.Folder).Save(rep); err != nil {
				runErr = errors.Join(runErr, fmt.Errorf("the result could not be saved: %w", err))
			}
		}
	}
	next, news, solved := s.compare(rep, bad, fine)
	s.Last, s.Undelivered = now, ""
	m, send := s.message(next, news, solved, o.Ends, now)
	if send {
		if err := o.Send(ctx, m); err != nil {
			// People were not told, so all of it is news again tomorrow.
			s.Undelivered = err.Error()
			return rep, errors.Join(runErr, err, s.save(o.Folder))
		}
		s.Told = now
		if left := o.Ends.AddDate(0, 0, 1).Sub(now); !o.Ends.IsZero() && left <= warnBefore {
			s.Ends = o.Ends.Format(time.DateOnly)
		}
	}
	s.Problems = next
	return rep, errors.Join(runErr, s.save(o.Folder))
}

// TryMessage shows whether messages arrive.
var TryMessage = notify.Message{Subject: "ProveFire: this is only a trial", Lines: []string{"You get this message because somebody wanted to see whether messages from ProveFire arrive.", "You will hear from it when an alarm stops working. If everything works, it stays quiet."}}
