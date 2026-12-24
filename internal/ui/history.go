package ui

import (
	"context"
	"time"

	"github.com/Mrutyunjaya98Gouda/provefire/internal/check"
	"github.com/Mrutyunjaya98Gouda/provefire/internal/history"
)

// report reads a finished run once.
func (a *app) report(name string) (*check.Report, error) {
	if rep := a.reports[name]; rep != nil {
		return rep, nil
	}
	rep, err := a.store.history().Read(name)
	if err == nil {
		a.reports[name] = rep
	}
	return rep, err
}

// earlier returns the newest runs. One that cannot be read stays in the list
// without a report, so that nobody takes an older one for the newest.
func (a *app) earlier() ([]history.Run, error) {
	found, err := a.store.history().Names()
	var out []history.Run
	for _, n := range found[:min(len(found), maxRuns)] {
		rep, _ := a.report(n)
		out = append(out, history.Run{Name: n, Report: rep})
	}
	return out, err
}

type pastJSON struct {
	Runs []pastRun     `json:"runs"`
	Rows []history.Row `json:"rows"`
}

type pastRun struct {
	Name     string `json:"name"`
	Started  string `json:"started"`
	Readable bool   `json:"readable"`
}

func (a *app) past(context.Context, nothing) (any, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	f, err := a.store.load()
	if err != nil {
		return nil, err
	}
	runs, err := a.earlier()
	if err != nil {
		return nil, err
	}
	out := pastJSON{Runs: []pastRun{}, Rows: history.Rows(runs, f.suite, f.drills)}
	for _, r := range runs {
		out.Runs = append(out.Runs, pastRun{r.Name, history.Time(r.Name).Format(time.RFC3339), r.Report != nil})
	}
	return out, nil
}

func (a *app) coverage(context.Context, nothing) (any, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	f, err := a.store.load()
	if err != nil {
		return nil, err
	}
	runs, err := a.earlier()
	if err != nil {
		return nil, err
	}
	return history.Coverage(runs, f.suite, f.drills), nil
}
