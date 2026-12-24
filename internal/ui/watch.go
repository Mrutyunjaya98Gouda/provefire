package ui

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"time"

	"github.com/Mrutyunjaya98Gouda/provefire/internal/activity"
	"github.com/Mrutyunjaya98Gouda/provefire/internal/check"
	"github.com/Mrutyunjaya98Gouda/provefire/internal/drill"
	"github.com/Mrutyunjaya98Gouda/provefire/internal/history"
	"github.com/Mrutyunjaya98Gouda/provefire/internal/report"
	"github.com/Mrutyunjaya98Gouda/provefire/internal/scope"
)

// activityJSON is one kind of harmless activity, for a person who decides
// whether it may run.
type activityJSON struct {
	ID        string `json:"id"`
	System    string `json:"system"`
	Title     string `json:"title"`
	Safe      string `json:"safe"`
	Why       string `json:"why"`
	Permitted bool   `json:"permitted"`
	Reason    string `json:"reason"`
}

// activities lists the kinds for each system that the suite has.
func activities(su *check.Suite, s *scope.Scope) []activityJSON {
	out := []activityJSON{}
	for _, system := range []string{drill.Linux, drill.Windows} {
		if !slices.ContainsFunc(su.Targets, func(t check.Target) bool { return t.OS() == system }) {
			continue
		}
		for _, d := range activity.All(system) {
			x := activityJSON{ID: d.ID, System: system, Title: d.Name, Safe: d.Safe, Why: d.Why, Permitted: true}
			if err := s.AllowDrill(d); err != nil {
				x.Permitted, x.Reason = false, err.Error()
			}
			out = append(out, x)
		}
	}
	return out
}

// watches lists the earlier looks for blind spots, newest first.
func (a *app) watches() ([]runJSON, error) {
	out := []runJSON{}
	found, err := a.store.history().Looks()
	for _, n := range found[:min(len(found), maxRuns)] {
		key := "blind-spots/" + n
		if _, ok := a.summaries[key]; !ok {
			if rep, err := a.store.history().ReadLook(n); err != nil {
				a.summaries[key] = "This result cannot be read"
			} else {
				good := 0
				for _, m := range rep.Machines {
					if m.State == check.Watching {
						good++
					}
				}
				a.summaries[key] = fmt.Sprintf("%d of %d computers are watched", good, len(rep.Machines))
			}
		}
		out = append(out, runJSON{n, history.Time(n).Format(time.RFC3339), a.summaries[key]})
	}
	return out, err
}

type watchIn struct {
	// Plan is what the person has seen, as for a check of the alarms.
	Plan string `json:"plan"`
}

func (a *app) startWatch(_ context.Context, in watchIn) (any, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.run != nil {
		return nil, userError{http.StatusConflict, "A check is already running."}
	}
	if a.ctx.Err() != nil {
		return nil, errors.New("ProveFire is closing")
	}
	f, err := a.store.load()
	if err != nil {
		return nil, err
	}
	if in.Plan != f.plan {
		return nil, errChanged
	}
	if p := a.permission(f.scope); p.State != "active" {
		return nil, errors.New("the permission is not valid today")
	}
	system, err := f.suite.Connect(a.getenv(f.suite, a.secret))
	if err != nil {
		return nil, plain(err)
	}
	ctx, cancel := context.WithCancel(a.ctx)
	now := &run{watch: true, cancel: cancel}
	for _, t := range f.suite.Targets {
		now.targets = append(now.targets, t.Name)
		now.total += 3 + len(activity.Kinds(t.OS()))
	}
	r := &check.Runner{Suite: f.suite, Scope: f.scope, SIEM: system, Self: a.o.Self, Version: a.o.Version, Poll: a.poll,
		Log: func(string, ...any) { /* the page shows Notify instead */ }, Notify: a.follow(now)}
	a.run, a.lastError = now, ""
	a.work.Go(func() {
		defer cancel()
		rep, err := r.Watch(ctx)
		a.finish(err, func() error { _, err := a.store.history().SaveLook(rep); return err })
	})
	return nothing{}, nil
}

func (a *app) watched(w http.ResponseWriter, r *http.Request) {
	rep, err := a.store.history().ReadLook(r.PathValue("name"))
	if err != nil {
		refuse(w, http.StatusNotFound, err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = report.WatchJSON(w, rep)
}
