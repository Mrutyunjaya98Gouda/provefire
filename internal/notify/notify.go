// Package notify sends short messages by email and Slack.
package notify

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/mail"
	"net/smtp"
	"net/url"
	"os"
	"strings"
	"time"
)

// Config says where messages go. Passwords and the address of a Slack webhook,
// which is a secret too, come from environment variables.
type Config struct {
	Email *Email `yaml:"email,omitempty"`
	Slack *Slack `yaml:"slack,omitempty"`
}

// Email is a mail server and the people who get the message.
type Email struct {
	Server      string   `yaml:"server"` // name:port
	From        string   `yaml:"from"`
	To          []string `yaml:"to"`
	User        string   `yaml:"user,omitempty"`
	PasswordEnv string   `yaml:"password_env,omitempty"`
	CAFile      string   `yaml:"ca_file,omitempty"`
}

// Slack is an incoming webhook.
type Slack struct {
	WebhookEnv string `yaml:"webhook_env"`
}

// Message is plain text. The subject holds only fixed words and numbers.
type Message struct {
	Subject string
	Lines   []string
}

// Check reports settings that cannot work or would be unsafe.
func (c *Config) Check() error {
	if c.Email == nil && c.Slack == nil {
		return errors.New("notify needs email or slack")
	}
	if e := c.Email; e != nil {
		host, port, err := net.SplitHostPort(e.Server)
		if err != nil || host == "" || port == "" {
			return fmt.Errorf("notify: the mail server %q needs a name and a port, for example smtp.example.com:587", e.Server)
		}
		if len(e.To) == 0 || len(e.To) > 20 {
			return errors.New("notify: name 1 to 20 people who get the message")
		}
		for _, a := range append([]string{e.From}, e.To...) {
			if p, err := mail.ParseAddress(a); err != nil || p.Address != a || strings.ContainsAny(a, "\r\n<>") {
				return fmt.Errorf("notify: %q is not an email address", a)
			}
		}
		if (e.User == "") != (e.PasswordEnv == "") {
			return errors.New("notify: email needs both user and password_env, or none of them")
		}
	}
	if c.Slack != nil && c.Slack.WebhookEnv == "" {
		return errors.New("notify: slack needs webhook_env")
	}
	return nil
}

// Send tries each way and reports those that failed.
func (c *Config) Send(ctx context.Context, m Message, getenv func(string) string) error {
	var errs []error
	if c.Email != nil {
		if err := c.Email.send(ctx, m, getenv); err != nil {
			errs = append(errs, fmt.Errorf("the email could not be sent: %w", err))
		}
	}
	if c.Slack != nil {
		if err := c.Slack.send(ctx, http.DefaultTransport, m, getenv); err != nil {
			errs = append(errs, fmt.Errorf("the Slack message could not be sent: %w", err))
		}
	}
	return errors.Join(errs...)
}

const limit = 30 * time.Second

// slackEscape removes the meaning from the only three characters that have one,
// so a name cannot call everybody in a channel or hide a link.
var slackEscape = strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;")

func (s *Slack) send(ctx context.Context, rt http.RoundTripper, m Message, getenv func(string) string) error {
	hook := strings.TrimSpace(getenv(s.WebhookEnv))
	if hook == "" {
		return fmt.Errorf("the environment variable %s is empty", s.WebhookEnv)
	}
	if err := CheckWebhook(hook); err != nil {
		return err
	}
	b, err := json.Marshal(map[string]any{"text": slackEscape.Replace(m.Subject + "\n" + strings.Join(m.Lines, "\n")), "mrkdwn": false, "unfurl_links": false})
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, hook, bytes.NewReader(b))
	if err != nil {
		return errors.New("the address of the webhook is not valid")
	}
	req.Header.Set("Content-Type", "application/json")
	c := &http.Client{Transport: rt, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, err := c.Do(req)
	if err != nil {
		// The usual error text names the address, which is the secret.
		var u *url.Error
		if errors.As(err, &u) {
			err = u.Err
		}
		return err
	}
	defer res.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, 1<<20))
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("Slack answered %s", res.Status) //nolint:staticcheck // a name
	}
	return nil
}

// CheckWebhook accepts only addresses of Slack.
func CheckWebhook(s string) error {
	u, err := url.Parse(s)
	if err != nil || u.Scheme != "https" || u.User != nil || (u.Host != "hooks.slack.com" && u.Host != "hooks.slack-gov.com") || !strings.HasPrefix(u.Path, "/") || len(u.Path) < 10 {
		return errors.New("this is not the address of a Slack webhook. It starts with https://hooks.slack.com/")
	}
	return nil
}

func loopback(host string) bool {
	ip := net.ParseIP(host)
	return host == "localhost" || ip != nil && ip.IsLoopback()
}

func (e *Email) send(ctx context.Context, m Message, getenv func(string) string) error {
	password := ""
	if e.PasswordEnv != "" {
		if password = getenv(e.PasswordEnv); password == "" {
			return fmt.Errorf("the environment variable %s is empty", e.PasswordEnv)
		}
	}
	host, port, err := net.SplitHostPort(e.Server)
	if err != nil {
		return err
	}
	cfg := &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12}
	if e.CAFile != "" {
		pem, err := os.ReadFile(e.CAFile)
		if err != nil {
			return err
		}
		cfg.RootCAs = x509.NewCertPool()
		if !cfg.RootCAs.AppendCertsFromPEM(pem) {
			return fmt.Errorf("%s holds no certificate", e.CAFile)
		}
	}
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", e.Server)
	if err != nil {
		return err
	}
	defer conn.Close()
	end, _ := ctx.Deadline()
	if err := conn.SetDeadline(end); err != nil {
		return err
	}
	if port == "465" {
		conn = tls.Client(conn, cfg)
	}
	c, err := smtp.NewClient(conn, host)
	if err != nil {
		return err
	}
	defer c.Close()
	if port != "465" {
		if ok, _ := c.Extension("STARTTLS"); ok {
			if err := c.StartTLS(cfg); err != nil {
				return err
			}
		} else if !loopback(host) {
			return errors.New("the mail server offers no encryption, so nothing was sent")
		}
	}
	if password != "" {
		_, offers := c.Extension("AUTH")
		var auth smtp.Auth = &login{user: e.User, password: password}
		if strings.Contains(" "+offers+" ", " PLAIN ") {
			auth = smtp.PlainAuth("", e.User, password, host)
		}
		if err := c.Auth(auth); err != nil {
			return errors.New("the mail server refused the sign-in")
		}
	}
	if err := c.Mail(e.From); err != nil {
		return err
	}
	// One wrong address must not keep the message from everybody else.
	var refused []error
	for _, to := range e.To {
		if err := c.Rcpt(to); err != nil {
			refused = append(refused, fmt.Errorf("the mail server refused %s: %w", to, err))
		}
	}
	if len(refused) == len(e.To) {
		return errors.Join(refused...)
	}
	w, err := c.Data()
	if err != nil {
		return err
	}
	if _, err := w.Write(e.compose(m, time.Now())); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	// The message is accepted. A mistake while saying goodbye changes nothing.
	_ = c.Quit()
	return errors.Join(refused...)
}

// compose writes the mail. The body is in base64, so no line of it can be taken
// for a header or for the end of the mail.
func (e *Email) compose(m Message, now time.Time) []byte {
	var id [16]byte
	_, _ = rand.Read(id[:]) // never fails since Go 1.24
	_, domain, _ := strings.Cut(e.From, "@")
	var b bytes.Buffer
	for _, h := range [][2]string{
		{"From", "ProveFire <" + e.From + ">"}, {"To", strings.Join(e.To, ", ")}, {"Subject", mime.QEncoding.Encode("utf-8", oneLine(m.Subject))},
		{"Date", now.Format(time.RFC1123Z)}, {"Message-ID", "<" + hex.EncodeToString(id[:]) + "@" + domain + ">"},
		{"Auto-Submitted", "auto-generated"}, {"MIME-Version", "1.0"}, {"Content-Type", "text/plain; charset=utf-8"}, {"Content-Transfer-Encoding", "base64"},
	} {
		b.WriteString(h[0] + ": " + h[1] + "\r\n")
	}
	b.WriteString("\r\n")
	text := base64.StdEncoding.EncodeToString([]byte(strings.Join(m.Lines, "\r\n") + "\r\n"))
	for len(text) > 76 {
		b.WriteString(text[:76] + "\r\n")
		text = text[76:]
	}
	b.WriteString(text + "\r\n")
	return b.Bytes()
}

func oneLine(s string) string { return strings.Join(strings.Fields(s), " ") }

// login is an older way to sign in that some large mail services still need. It
// is only used over an encrypted connection or on this computer.
type login struct{ user, password string }

func (l *login) Start(s *smtp.ServerInfo) (string, []byte, error) {
	if !s.TLS && !loopback(s.Name) {
		return "", nil, errors.New("the connection is not encrypted")
	}
	return "LOGIN", nil, nil
}

func (l *login) Next(ask []byte, more bool) ([]byte, error) {
	if !more {
		return nil, nil
	}
	switch strings.ToLower(strings.TrimSpace(string(ask))) {
	case "username:", "user name\x00":
		return []byte(l.user), nil
	case "password:", "password\x00":
		return []byte(l.password), nil
	}
	return nil, errors.New("the mail server asked something unknown")
}
