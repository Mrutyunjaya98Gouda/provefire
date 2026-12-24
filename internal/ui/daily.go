package ui

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/Mrutyunjaya98Gouda/provefire/internal/daily"
	"github.com/Mrutyunjaya98Gouda/provefire/internal/notify"
)

const (
	mailEnv  = "PROVEFIRE_MAIL_PASSWORD"
	slackEnv = "PROVEFIRE_SLACK_WEBHOOK"
)

type dailyJSON struct {
	Plan daily.Plan `json:"plan"`
	// Other is set if the computer checks another suite each day.
	Other bool `json:"other"`
	// Cron is the line for a person who has to plan the start by hand.
	Cron  string    `json:"cron,omitempty"`
	Email emailJSON `json:"email"`
	Slack bool      `json:"slack"`
	// Keeps names what ProveFire has to keep to run without a person, Missing
	// what of it is not kept yet.
	Keeps       []string `json:"keeps"`
	Missing     []string `json:"missing"`
	Last        string   `json:"last,omitempty"`
	Late        bool     `json:"late"`
	Open        int      `json:"open"` // problems that people were told about
	Undelivered string   `json:"undelivered,omitempty"`
}

type emailJSON struct {
	Server   string `json:"server"`
	From     string `json:"from"`
	To       string `json:"to"`
	User     string `json:"user"`
	Password string `json:"password,omitempty"` // only from the page to the program
}

func (a *app) planner() daily.Planner {
	if a.o.Planner.Look == nil {
		return daily.System
	}
	return a.o.Planner
}

func (a *app) daily(context.Context, nothing) (any, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	f, err := a.store.load()
	if err != nil {
		return nil, err
	}
	out := dailyJSON{Keeps: []string{}, Missing: []string{}}
	switch plan, err := a.planner().Look(); {
	case errors.Is(err, daily.ErrNoPlan):
		out.Cron = daily.CronLine(a.o.Self[0], a.store.suite, "07:00")
	case err != nil:
		out.Plan.Note = err.Error()
	default:
		out.Plan = plan
		if out.Other = plan.Suite != "" && !plan.IsFor(a.store.suite); out.Other {
			out.Plan.On = false
		}
	}
	if n := f.suite.Notify; n != nil {
		out.Slack = n.Slack != nil
		if e := n.Email; e != nil {
			out.Email = emailJSON{Server: e.Server, From: e.From, To: strings.Join(e.To, ", "), User: e.User}
		}
	}
	kept, err := daily.LoadSecrets(a.store.dir())
	if err != nil {
		return nil, err
	}
	for _, s := range f.suite.Secrets() {
		out.Keeps = append(out.Keeps, s.Kind)
		if kept.Get(s.Name, s.Address) == "" {
			out.Missing = append(out.Missing, s.Kind)
		}
	}
	state, err := daily.LoadState(a.store.dir())
	if err != nil {
		return nil, err
	}
	out.Open, out.Undelivered = len(state.Problems), clean(state.Undelivered)
	if !state.Last.IsZero() {
		out.Last = state.Last.Format(time.RFC3339)
	}
	out.Late = out.Plan.On && state.Late(a.now())
	return out, nil
}

type dailyIn struct {
	At    string     `json:"at"`
	Email *emailJSON `json:"email"`
	// Slack is set to use it. The webhook can stay empty to keep the old one.
	Slack   bool   `json:"slack"`
	Webhook string `json:"webhook"`
	// Keep is the yes of the person to keeping passwords and keys in a file.
	Keep bool   `json:"keep"`
	Plan string `json:"plan"`
}

// config makes the notify section, or nil if nobody shall get a message.
func (in dailyIn) config() (*notify.Config, error) {
	c := &notify.Config{}
	if e := in.Email; e != nil {
		c.Email = &notify.Email{Server: strings.TrimSpace(e.Server), From: strings.TrimSpace(e.From), User: strings.TrimSpace(e.User)}
		for _, x := range strings.FieldsFunc(e.To, func(r rune) bool { return r == ',' || r == ';' || r == ' ' || r == '\n' }) {
			c.Email.To = append(c.Email.To, x)
		}
		if c.Email.User != "" {
			c.Email.PasswordEnv = mailEnv
		}
	}
	if in.Slack {
		c.Slack = &notify.Slack{WebhookEnv: slackEnv}
		if in.Webhook != "" {
			if err := notify.CheckWebhook(strings.TrimSpace(in.Webhook)); err != nil {
				return nil, err
			}
		}
	}
	if c.Email == nil && c.Slack == nil {
		return nil, nil
	}
	return c, c.Check()
}

func (a *app) setDaily(_ context.Context, in dailyIn) (any, error) {
	c, err := in.config()
	if err != nil {
		return nil, err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.run != nil {
		return nil, userError{http.StatusConflict, "A check is running. Wait for its end or stop it first."}
	}
	f, err := a.store.load()
	if err != nil {
		return nil, err
	}
	if in.Plan != f.plan {
		return nil, errChanged
	}
	if len(f.suite.Checks) == 0 {
		return nil, errors.New("no test has an alarm yet, so there is nothing to check. Choose the alarms first")
	}
	old := f.suite.Notify
	if c != nil && c.Email != nil && old != nil && old.Email != nil {
		// The page does not show these two. They stay as somebody wrote them.
		c.Email.CAFile = old.Email.CAFile
		if c.Email.User != "" {
			c.Email.PasswordEnv = cmp.Or(old.Email.PasswordEnv, mailEnv)
		}
	}
	if c != nil && c.Slack != nil && old != nil && old.Slack != nil {
		c.Slack.WebhookEnv = old.Slack.WebhookEnv
	}
	kept, err := daily.LoadSecrets(a.store.dir())
	if err != nil {
		return nil, err
	}
	next := *f.suite
	next.Notify = c
	typed := map[string]string{}
	if c != nil && c.Email != nil && c.Email.PasswordEnv != "" {
		typed[c.Email.PasswordEnv] = in.Email.Password
	}
	if c != nil && c.Slack != nil {
		typed[c.Slack.WebhookEnv] = strings.TrimSpace(in.Webhook)
	}
	own := f.suite.Secret()
	if a.secret.address == own.Address {
		typed[own.Name] = a.secret.value
	}
	fresh := daily.Secrets{}
	for _, s := range next.Secrets() {
		v := cmp.Or(typed[s.Name], kept.Get(s.Name, s.Address), a.o.Getenv(s.Name))
		if v == "" {
			return nil, fmt.Errorf("the %s is missing. Enter it first", s.Kind)
		}
		fresh[s.Name] = daily.Secret{Value: v, For: s.Address}
	}
	if len(fresh) > 0 && !in.Keep {
		return nil, errors.New("without your yes to keeping the passwords and keys, ProveFire cannot check by itself")
	}
	err = a.store.writeSuite(f.suiteRaw, func(root *yaml.Node) error {
		if c == nil {
			drop(root, "notify")
			return nil
		}
		return set(root, "notify", c)
	})
	if err != nil {
		return nil, err
	}
	if err := fresh.Save(a.store.dir()); err != nil {
		return nil, err
	}
	if in.At == "" {
		return nothing{}, nil
	}
	if err := a.planner().Set(a.o.Self[0], a.store.suite, in.At); err != nil && !errors.Is(err, daily.ErrNoPlan) {
		return nil, err
	}
	return nothing{}, daily.Planned(a.store.dir(), a.now())
}

// dailyOff takes the plan back and forgets what was only kept for it.
func (a *app) dailyOff(context.Context, nothing) (any, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if p, err := a.planner().Look(); err == nil && p.Suite != "" && !p.IsFor(a.store.suite) {
		return nil, errors.New("this computer checks other settings each day: " + clean(p.Suite))
	}
	return nothing{}, errors.Join(a.planner().Off(), daily.Secrets{}.Save(a.store.dir()))
}

func (a *app) tryMessage(ctx context.Context, _ nothing) (any, error) {
	a.mu.Lock()
	f, err := a.store.load()
	a.mu.Unlock()
	if err != nil {
		return nil, err
	}
	if f.suite.Notify == nil {
		return nil, errors.New("save where the messages go first")
	}
	if err := f.suite.Notify.Send(ctx, daily.TryMessage, daily.Getenv(a.store.dir(), f.suite, a.o.Getenv)); err != nil {
		return nil, plain(err)
	}
	return nothing{}, nil
}
