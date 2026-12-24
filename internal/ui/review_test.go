//go:build linux

package ui

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// Faults that the separate review of the interface found. Each test failed
// before its fix.

func edit(t *testing.T, path, old, text string) {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil || !strings.Contains(string(b), old) {
		t.Fatalf("%v: %q is not in\n%s", err, old, b)
	}
	if err := os.WriteFile(path, []byte(strings.Replace(string(b), old, text, 1)), 0o600); err != nil {
		t.Fatal(err)
	}
}

// A person can have a file of this name next to the suite.
func TestStartKeepsForeignFiles(t *testing.T) {
	dir := t.TempDir()
	mine := filepath.Join(dir, "open.html")
	if err := os.WriteFile(mine, []byte("my page"), 0o644); err != nil {
		t.Fatal(err)
	}
	s := serve(t, Options{Suite: filepath.Join(dir, "suite.yaml"), Open: func(string) error { return nil }})
	s.quit()
	err := <-s.done
	s.done <- err
	if b, _ := os.ReadFile(mine); string(b) != "my page" {
		t.Errorf("the file of the person is gone, it holds %q", b)
	}
	if e, _ := os.ReadDir(dir); len(e) != 1 {
		t.Errorf("something stays behind: %v", e)
	}
}

// The suite changes after the page showed where the key goes.
func TestTypedKeyGoesOnlyWhereThePageSaid(t *testing.T) {
	s, srv := ready(t)
	plan := s.state().Plan
	other, shown := elastic(t, "right-7c1e")
	suite := filepath.Join(s.dir, "suite.yaml")
	b, _ := os.ReadFile(suite)
	if err := os.WriteFile(suite, []byte(strings.ReplaceAll(string(b), srv.URL, other.URL)), 0o600); err != nil {
		t.Fatal(err)
	}
	code, _ := s.post("secret", map[string]string{"secret": "right-7c1e", "plan": plan}, nil)
	if code != 409 || shown.Load() != 0 {
		t.Errorf("answer %d, and another server saw the key %d times", code, shown.Load())
	}
	if got := s.state().System.Goes; len(got) == 0 || got[0] != other.URL {
		t.Errorf("the page cannot say where the key goes: %q", got)
	}
}

// Somebody adds a machine to the permission while the setup is open. Renewing
// the permission must not cover a machine that the page never named.
func TestSetupRenewsOnlyWhatItShowed(t *testing.T) {
	s, _ := ready(t)
	in := s.state().Setup
	edit(t, filepath.Join(s.dir, "scope.yaml"), "hosts:", "hosts:\n  - hostname: never-shown")
	in.Until = time.Now().AddDate(0, 0, 60).Format(time.DateOnly)
	if code, text := s.post("setup", in, nil); code != 409 {
		t.Errorf("%d %s", code, text)
	}
	b, _ := os.ReadFile(filepath.Join(s.dir, "scope.yaml"))
	if strings.Contains(string(b), in.Until) {
		t.Error("the permission for a machine that nobody saw was renewed")
	}
}

func withCertificate(t *testing.T, name string, until time.Time) *httptest.Server {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	c := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name}, NotBefore: until.AddDate(-1, 0, 0), NotAfter: until, DNSNames: []string{name}}
	if ip := net.ParseIP(name); ip != nil {
		c.IPAddresses = []net.IP{ip}
	}
	der, err := x509.CreateCertificate(rand.Reader, c, c, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(http.NotFoundHandler())
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv
}

// "Normal for a company's own server" is wrong for some certificates. And the
// page says that nothing secret was sent, so that must hold for both servers.
func TestUnknownCertificateIsExplainedBeforeTheKeyIsSent(t *testing.T) {
	var shown []string
	var mu sync.Mutex
	first := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if a := r.Header.Get("Authorization"); a != "" {
			shown = append(shown, a)
		}
		fmt.Fprint(w, `{"has_all_requested":true}`)
	}))
	defer first.Close()
	s := serve(t, Options{})
	good := time.Now().AddDate(0, 6, 0)
	for why, srv := range map[string]*httptest.Server{
		"unknown": withCertificate(t, "127.0.0.1", good),
		"name":    withCertificate(t, "somewhere.example", good),
		"expired": withCertificate(t, "127.0.0.1", time.Now().AddDate(0, 0, -3)),
	} {
		in := fill(srv.URL)
		in.Elasticsearch, in.Secret = first.URL, "typed-key"
		var got struct{ Pin, Server, Why string }
		if code, text := s.post("connect", in, &got); code != 200 || got.Why != why || len(got.Pin) != 64 || "https://"+got.Server != srv.URL {
			t.Errorf("%s: %d %s", why, code, text)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if len(shown) != 0 {
		t.Errorf("the key was sent %d times before the question", len(shown))
	}
}

// What a person approves must not be readable in two ways.
func TestCommandsCannotBeMisread(t *testing.T) {
	for want, run := range map[string][]string{
		`echo "a;id"`:          {"echo", "a;id"},
		`echo "$(id)"`:         {"echo", "$(id)"},
		`echo "a|b"`:           {"echo", "a|b"},
		`ls --color=auto /etc`: {"ls", "--color=auto", "/etc"},
	} {
		if got := show(run); got != want {
			t.Errorf("%q is shown as %s", run, got)
		}
	}
	// These count as letters or marks, and nobody sees them.
	for _, r := range "\u3164\u115f\u1160\uffa0\u2800\ufe0f\u034f\U000e0100" {
		if got := clean("a" + string(r) + "b"); got != "a\ufffdb" {
			t.Errorf("%U stays invisible", r)
		}
	}
	s, _ := ready(t)
	s.drill("a", strings.Replace(fmt.Sprintf(placeholder, "a", "workspace", false), "echo near", "echo ne\u0430r", 1)) // a Cyrillic letter
	if got := strings.Join(s.test("a").Extra, "\n"); !strings.Contains(got, "U+0430") {
		t.Errorf("a foreign letter that looks like an English one is not named: %s", got)
	}
}

// A status that this version does not know is not a success.
func TestSummaryCountsEveryResult(t *testing.T) {
	s, _ := ready(t)
	_ = os.Mkdir(filepath.Join(s.dir, "results"), 0o700)
	_ = os.WriteFile(filepath.Join(s.dir, "results", "20260101T000000Z.json"), []byte(`{"schema":1,"results":[{"status":"detected"},{"status":"new-word"}]}`), 0o600)
	if got := s.state().Runs[0].Summary; got != "1 went off, 0 did not, 1 without a clear answer" {
		t.Error(got)
	}
}

func (s *started) result(name, text string) {
	s.t.Helper()
	_ = os.Mkdir(filepath.Join(s.dir, "results"), 0o700)
	if err := os.WriteFile(filepath.Join(s.dir, "results", name+".json"), []byte(text), 0o600); err != nil {
		s.t.Fatal(err)
	}
}

const oneGood = `{"target":"here","drill":"placeholder","name":"N","variant":"loud","rule":"R","status":"detected","techniques":[]}`

func TestResultPageStaysHonest(t *testing.T) {
	c := browser(t)
	page := func(s *started) string {
		p := c.open(s.base + "/#t=" + s.secret)
		p.wait("document.querySelector('h1')")
		return p.eval("document.querySelector('main').innerText")
	}
	report := func(hosts, results string) string {
		return `{"schema":1,"started":"2026-01-01T00:00:00Z","approval":"T","hosts":[` + hosts + `],"results":[` + results + `]}`
	}
	t.Run("a word from the future", func(t *testing.T) {
		s := bench(t, loudAndSilent)
		s.result("20260101T000000Z", report("", oneGood+","+strings.Replace(oneGood, "detected", "new-word", 1)))
		if got := page(s); strings.Contains(got, "All 2") || !strings.Contains(got, "no clear answer") {
			t.Error(got)
		}
	})
	t.Run("a computer without any result", func(t *testing.T) {
		s := bench(t, loudAndSilent)
		s.result("20260101T000000Z", report(`{"target":"away","error":"not reached"}`, oneGood))
		if got := page(s); strings.HasPrefix(got, "The alarm went off") || strings.Contains(got, "Nothing to fix") {
			t.Error(got)
		}
	})
	t.Run("text that turns around", func(t *testing.T) {
		s := bench(t, loudAndSilent)
		s.result("20260101T000000Z", report("", strings.Replace(oneGood, `"here"`, `"he\u202ere"`, 1)))
		if got := page(s); strings.Contains(got, "\u202e") || !strings.Contains(got, "he\ufffdre") {
			t.Errorf("%q", got)
		}
	})
	t.Run("the run before cannot be read", func(t *testing.T) {
		s := bench(t, loudAndSilent)
		s.result("20260102T000000Z", report("", oneGood))
		s.result("20260101T000000Z", `{"sch`)
		if got := page(s); !strings.HasPrefix(got, "The alarm went off") {
			t.Error(got)
		}
	})
	t.Run("the newest cannot be read", func(t *testing.T) {
		s := bench(t, loudAndSilent)
		s.result("20260101T000000Z", report("", oneGood))
		s.result("20260102T000000Z", `{"sch`)
		if got := page(s); !strings.Contains(got, "cannot be read") || !strings.Contains(got, "1 went off") {
			t.Error(got)
		}
		p := c.open(s.base + "/#t=" + s.secret)
		p.wait("document.querySelector('h1')")
		p.eval("location.hash='#/check'")
		p.heading("Run a check")
		p.eval("location.hash='#/%'") // not a valid address
		p.wait("document.querySelector('h1').textContent!=='Run a check'")
	})
}

// The button names the computers that the chosen tests really reach.
func TestButtonNamesTheRealComputers(t *testing.T) {
	c := browser(t)
	s := bench(t, loudAndSilent)
	suite := filepath.Join(s.dir, "suite.yaml")
	b, _ := os.ReadFile(filepath.Join(s.dir, "drill.yaml"))
	_ = os.WriteFile(filepath.Join(s.dir, "second.yaml"), []byte(strings.Replace(strings.Replace(string(b), "id: placeholder", "id: second", 1), "name: Placeholder", "name: Second", 1)), 0o600)
	edit(t, suite, "drills: [drill.yaml]", "drills: [drill.yaml, second.yaml]")
	edit(t, suite, "targets: [{name: here", "targets: [{name: away}, {name: here")
	edit(t, suite, "rule: R}]", "rule: R, targets: [here]}, {drill: second, rule: R}]")
	_, _ = s.post("approve", approveIn{"placeholder", s.test("placeholder").SHA256}, nil)
	p := c.open(s.base + "/#t=" + s.secret)
	p.wait("document.querySelector('h1')")
	p.eval("location.hash='#/check'")
	p.heading("Run a check")
	if got := p.eval("document.querySelector('main').innerText"); !strings.Contains(got, "Run 1 test on 1 computer") || strings.Contains(got, "away") {
		t.Error(got)
	}
}

// The person agrees to certain computers. With the buttons of the browser, a
// computer could be added after that.
func TestConsentCoversTheComputersThatWereNamed(t *testing.T) {
	c := browser(t)
	s, _ := ready(t)
	p := c.open(s.base + "/#t=" + s.secret)
	p.wait("document.querySelector('h1')")
	p.eval("location.hash='#/setup/3'")
	p.heading("Record the permission")
	p.eval("location.hash='#/setup/4'")
	time.Sleep(300 * time.Millisecond)
	if got := p.eval("document.querySelector('h1').textContent"); got != "Record the permission" {
		t.Errorf("the permission can be skipped: %s", got)
	}
	p.eval("document.getElementById('f-yes').click()")
	p.click("Continue")
	p.heading("Check and save")
	p.eval("history.back()")
	p.heading("Record the permission")
	p.eval("(()=>{const i=document.getElementById('f-approved_by');i.value='Somebody else';i.dispatchEvent(new Event('input'))})()")
	p.eval("location.hash='#/setup/4'")
	time.Sleep(300 * time.Millisecond)
	if got := p.eval("document.querySelector('h1').textContent"); got != "Record the permission" {
		t.Errorf("the agreement was for another person's permission: %s", got)
	}
}

// ProveFire ends, and another user of this computer takes over its port. The
// open tab must give that program nothing.
func TestTabTellsNothingToAnImpostor(t *testing.T) {
	c := browser(t)
	s, _ := ready(t)
	edit(t, filepath.Join(s.dir, "suite.yaml"), "events_index: logs-*", "events_index: other-*")
	p := c.open(s.base + "/#t=" + s.secret)
	p.wait("document.querySelector('h1')")
	s.quit()
	err := <-s.done
	s.done <- err
	l, err := net.Listen("tcp4", strings.TrimPrefix(s.base, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var got []string
	impostor := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		got = append(got, r.URL.Path+" "+r.Header.Get("Authorization")+" "+string(b))
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"ready":true,"proof":"0000"}`)
	})}
	go func() { _ = impostor.Serve(l) }()
	defer impostor.Close()
	p.eval("location.hash='#/tests'")
	p.heading("This tab is not connected to ProveFire")
	mu.Lock()
	defer mu.Unlock()
	if all := strings.Join(got, "\n"); strings.Contains(all, s.secret) {
		t.Errorf("the impostor got\n%s", all)
	}
}

// The first list of rules comes by itself. If it is slow, it must not replace
// the answer to a search, or the person chooses from the wrong list.
func TestSlowListDoesNotReplaceTheSearch(t *testing.T) {
	c := browser(t)
	s, _ := ready(t)
	_, _ = s.post("approve", approveIn{"a", s.test("a").SHA256}, nil)
	p := c.open(s.base + "/#t=" + s.secret)
	p.wait("document.querySelector('h1')")
	p.eval(`(()=>{const f=window.fetch;window.fetch=async(u,o)=>{if(o.body&&JSON.parse(o.body).search==="")await new Promise((r)=>setTimeout(r,900));return f(u,o)}})()`)
	p.eval("location.hash='#/test/a'")
	p.wait("document.getElementById('rules')")
	p.eval("document.getElementById('rules').value='oth'")
	p.click("Search")
	p.wait("document.body.innerText.includes('1 rule found')")
	time.Sleep(1200 * time.Millisecond)
	if got := p.eval("document.querySelector('main').innerText"); !strings.Contains(got, "1 rule found") || strings.Contains(got, "Accounts") {
		t.Error(got)
	}
}
