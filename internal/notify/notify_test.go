package notify

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/mail"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestCheck(t *testing.T) {
	ok := Email{Server: "smtp.example.com:587", From: "a@example.com", To: []string{"b@example.com"}}
	if err := (&Config{Email: &ok}).Check(); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*Email){
		"no port":           func(e *Email) { e.Server = "smtp.example.com" },
		"nobody":            func(e *Email) { e.To = nil },
		"a second header":   func(e *Email) { e.From = "a@example.com\r\nBcc: x@example.com" },
		"a name":            func(e *Email) { e.To = []string{"B <b@example.com>"} },
		"user, no password": func(e *Email) { e.User = "u" },
	} {
		e := ok
		change(&e)
		if (&Config{Email: &e}).Check() == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	if (&Config{}).Check() == nil || (&Config{Slack: &Slack{}}).Check() == nil {
		t.Error("an empty section was accepted")
	}
	for _, u := range []string{"", "http://hooks.slack.com/services/a/b", "https://hooks.slack.com.evil.example/services/a", "https://u:p@hooks.slack.com/services/a", "https://hooks.slack.com/"} {
		if CheckWebhook(u) == nil {
			t.Errorf("%q was accepted", u)
		}
	}
}

type trip func(*http.Request) (*http.Response, error)

func (f trip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestSlack(t *testing.T) {
	const hook = "https://hooks.slack.com/services/T0/B0/secretpart"
	env := func(string) string { return hook }
	var body string
	answer := func(code int) trip {
		return func(r *http.Request) (*http.Response, error) {
			b, _ := io.ReadAll(r.Body)
			body = string(b)
			return &http.Response{StatusCode: code, Status: http.StatusText(code), Body: io.NopCloser(strings.NewReader("")), Header: http.Header{"Location": {"https://evil.example/"}}}, nil
		}
	}
	m := Message{"S", []string{"<!channel> & <https://evil.example|click>"}}
	s := &Slack{"X"}
	if err := s.send(t.Context(), answer(200), m, env); err != nil || strings.Contains(body, "<") || strings.Contains(body, `\u003c!`) || !strings.Contains(body, `lt;!channel`) {
		t.Errorf("%v %s", err, body)
	}
	for _, code := range []int{302, 404, 500} {
		if err := s.send(t.Context(), answer(code), m, env); err == nil {
			t.Errorf("%d counts as sent", code)
		}
	}
	err := s.send(t.Context(), trip(func(*http.Request) (*http.Response, error) { return nil, errors.New("no way there") }), m, env)
	if err == nil || strings.Contains(err.Error(), "secretpart") {
		t.Errorf("the webhook is in the error: %v", err)
	}
}

// mailServer accepts one mail for each connection.
type mailServer struct {
	cert     tls.Certificate
	ca       string
	starttls bool
	auth     string
	refuse   string // an address that does not exist
	got      chan string
}

func (s *mailServer) run(t *testing.T) string {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	c := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, IsCA: true, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, c, c, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	s.cert = tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	s.ca = filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(s.ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	s.got = make(chan string, 4)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			go s.talk(conn)
		}
	}()
	return l.Addr().String()
}

func (s *mailServer) talk(conn net.Conn) {
	defer conn.Close()
	r := bufio.NewReader(conn)
	say := func(x string) { _, _ = io.WriteString(conn, x+"\r\n") }
	secure, log := false, ""
	say("220 test")
	for {
		l, err := r.ReadString('\n')
		if err != nil {
			return
		}
		log += l
		switch cmd := strings.ToUpper(strings.TrimSpace(l)); {
		case strings.HasPrefix(cmd, "EHLO"):
			say("250-test")
			if s.starttls && !secure {
				say("250-STARTTLS")
			}
			say("250 AUTH " + s.auth)
		case cmd == "STARTTLS":
			say("220 go")
			c := tls.Server(conn, &tls.Config{Certificates: []tls.Certificate{s.cert}})
			conn, r, secure = c, bufio.NewReader(c), true
		case strings.HasPrefix(cmd, "AUTH PLAIN"):
			b, _ := base64.StdEncoding.DecodeString(strings.TrimSpace(l)[11:])
			if string(b) != "\x00me\x00right" {
				say("535 no")
				continue
			}
			say("235 ok")
		case cmd == "AUTH LOGIN":
			say("334 " + base64.StdEncoding.EncodeToString([]byte("Username:")))
			u, _ := r.ReadString('\n')
			say("334 " + base64.StdEncoding.EncodeToString([]byte("Password:")))
			p, _ := r.ReadString('\n')
			b, _ := base64.StdEncoding.DecodeString(strings.TrimSpace(p))
			if strings.TrimSpace(u) != "bWU=" || string(b) != "right" {
				say("535 no")
				continue
			}
			say("235 ok")
		case cmd == "DATA":
			say("354 go")
			for {
				l, err := r.ReadString('\n')
				if err != nil {
					return
				}
				if l == ".\r\n" {
					break
				}
				log += l
			}
			say("250 ok")
			if secure {
				log = "SECURE\n" + log
			}
			s.got <- log
		case s.refuse != "" && strings.HasPrefix(cmd, "RCPT TO:<"+strings.ToUpper(s.refuse)):
			say("550 nobody here")
		case cmd == "QUIT":
			say("221 bye")
			return
		default:
			say("250 ok")
		}
	}
}

func TestEmail(t *testing.T) {
	for _, auth := range []string{"PLAIN LOGIN", "LOGIN"} {
		s := &mailServer{starttls: true, auth: auth}
		e := &Email{Server: s.run(t), From: "a@example.com", To: []string{"b@example.com", "c@example.com"}, User: "me", PasswordEnv: "P"}
		m := Message{"ProveFire found 1 new problem", []string{"- Ünal's test\r\n.\r\nBcc: x@example.com", strings.Repeat("long ", 100)}}
		env := func(p string) func(string) string { return func(string) string { return p } }
		if err := e.send(t.Context(), m, env("right")); err == nil {
			t.Error("a certificate that nobody knows was accepted")
		}
		e.CAFile = s.ca
		if err := e.send(t.Context(), m, env("wrong")); err == nil || strings.Contains(err.Error(), "wrong") {
			t.Errorf("%v", err)
		}
		if err := e.send(t.Context(), m, env("right")); err != nil {
			t.Fatal(auth, err)
		}
		got := <-s.got
		_, data, _ := strings.Cut(got, "DATA\r\n")
		msg, err := mail.ReadMessage(strings.NewReader(data))
		if err != nil || !strings.HasPrefix(got, "SECURE") {
			t.Fatal(err, got)
		}
		b, _ := io.ReadAll(base64.NewDecoder(base64.StdEncoding, msg.Body))
		if msg.Header.Get("Bcc") != "" || msg.Header.Get("Subject") != m.Subject || !strings.Contains(string(b), "Ünal's test") || !strings.Contains(string(b), "Bcc: x") || strings.Count(got, "RCPT TO") != 2 {
			t.Errorf("%q\n%s", got, b)
		}
	}
}

// An address that is gone must not keep the message from the others, and it must
// not go unnoticed.
func TestEmailWithOneWrongAddress(t *testing.T) {
	s := &mailServer{starttls: true, auth: "PLAIN", refuse: "gone@example.com"}
	e := &Email{Server: s.run(t), From: "a@example.com", To: []string{"gone@example.com", "b@example.com"}}
	e.CAFile = s.ca
	none := func(string) string { return "" }
	if err := e.send(t.Context(), Message{"S", []string{"x"}}, none); err == nil || !strings.Contains(err.Error(), "gone@example.com") {
		t.Errorf("%v", err)
	}
	select {
	case <-s.got:
	default:
		t.Error("nobody got the message")
	}
	e.To = e.To[:1]
	if err := e.send(t.Context(), Message{"S", []string{"x"}}, none); err == nil || len(s.got) != 0 {
		t.Errorf("%v, %d messages for nobody", err, len(s.got))
	}
}

func TestEmailNeedsEncryption(t *testing.T) {
	addrs, _ := net.InterfaceAddrs()
	ip := ""
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok && n.IP.To4() != nil && !n.IP.IsLoopback() {
			ip = n.IP.String()
		}
	}
	for host, want := range map[string]bool{"127.0.0.1": true, ip: false} {
		if host == "" {
			t.Log("this computer has no other address")
			continue
		}
		l, err := net.Listen("tcp", host+":0")
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()
		s := &mailServer{auth: "PLAIN", got: make(chan string, 1)}
		go func() {
			if c, err := l.Accept(); err == nil {
				s.talk(c)
			}
		}()
		e := &Email{Server: l.Addr().String(), From: "a@example.com", To: []string{"b@example.com"}}
		if err := e.send(t.Context(), Message{"S", []string{"x"}}, func(string) string { return "" }); (err == nil) != want {
			t.Errorf("%s without encryption: %v", host, err)
		}
	}
	if loopback("mail.example.com") || loopback("localhost.example.com") {
		t.Error("the wrong names count as this computer")
	}
}
