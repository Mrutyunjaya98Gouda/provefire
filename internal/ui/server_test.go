package ui

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

// started runs the real server on a real port.
type started struct {
	t                     *testing.T
	base, secret, printed string
	dir                   string
	done                  chan error
	quit                  func()
}

func serve(t *testing.T, o Options) *started {
	t.Helper()
	if o.Suite == "" {
		o.Suite = filepath.Join(t.TempDir(), "suite.yaml")
	}
	if o.Getenv == nil {
		o.Getenv = func(string) string { return "" }
	}
	in, out := io.Pipe()
	o.Out, o.Version = out, "test"
	ctx, quit := context.WithCancel(t.Context())
	s := &started{t: t, dir: filepath.Dir(o.Suite), done: make(chan error, 1), quit: quit}
	go func() { s.done <- Serve(ctx, o); out.Close() }()
	b := make([]byte, 1000)
	n, err := in.Read(b)
	if err != nil {
		t.Fatal(err)
	}
	go func() { _, _ = io.Copy(io.Discard, in) }()
	s.printed = string(b[:n])
	m := regexp.MustCompile(`(http://127\.0\.0\.1:\d+)/#t=([0-9a-f]{64})\n`).FindStringSubmatch(s.printed)
	if m == nil {
		t.Fatalf("no address in %q", s.printed)
	}
	s.base, s.secret = m[1], m[2]
	t.Cleanup(func() { quit(); <-s.done; s.done <- nil })
	return s
}

// ask sends a request as the page does. header changes it: "" removes one.
func (s *started) ask(method, path, body string, header map[string]string) (int, string, http.Header) {
	s.t.Helper()
	req, err := http.NewRequest(method, s.base+path, strings.NewReader(body))
	if err != nil {
		s.t.Fatal(err)
	}
	h := map[string]string{"Authorization": "Bearer " + s.secret}
	if method == http.MethodPost {
		h["Content-Type"] = "application/json"
	}
	for k, v := range header {
		h[k] = v
	}
	for k, v := range h {
		if k == "Host" {
			req.Host = v
		} else if v != "" {
			req.Header.Set(k, v)
		}
	}
	res, err := http.DefaultTransport.RoundTrip(req)
	if err != nil {
		s.t.Fatal(err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	return res.StatusCode, string(b), res.Header
}

func (s *started) post(path string, in any, out any) (int, string) {
	s.t.Helper()
	b, err := json.Marshal(in)
	if err != nil {
		s.t.Fatal(err)
	}
	code, text, _ := s.ask("POST", "/api/"+path, string(b), nil)
	if out != nil && code == 200 {
		if err := json.Unmarshal([]byte(text), out); err != nil {
			s.t.Fatal(err)
		}
	}
	return code, text
}

func (s *started) state() stateJSON {
	s.t.Helper()
	code, text, _ := s.ask("GET", "/api/state", "", nil)
	var st stateJSON
	if err := json.Unmarshal([]byte(text), &st); err != nil || code != 200 {
		s.t.Fatalf("%d %s %v", code, text, err)
	}
	return st
}

// The page's own request works, so each refusal below has its own reason.
func TestOnlyThePageGetsAnswers(t *testing.T) {
	s := serve(t, Options{})
	port := s.base[strings.LastIndex(s.base, ":"):]
	if code, text, _ := s.ask("GET", "/api/state", "", map[string]string{"Origin": s.base, "Sec-Fetch-Site": "same-origin"}); code != 200 {
		t.Fatalf("the page itself is refused: %d %s", code, text)
	}
	for name, c := range map[string]struct {
		header map[string]string
		want   int
	}{
		"no secret":               {map[string]string{"Authorization": ""}, 401},
		"wrong secret":            {map[string]string{"Authorization": "Bearer " + strings.Repeat("0", 64)}, 401},
		"part of the secret":      {map[string]string{"Authorization": "Bearer " + s.secret[:63]}, 401},
		"secret in a cookie":      {map[string]string{"Authorization": "", "Cookie": "t=" + s.secret + "; Authorization=Bearer " + s.secret}, 401},
		"name that leads here":    {map[string]string{"Host": "evil.example" + port}, 421},
		"localhost by name":       {map[string]string{"Host": "localhost" + port}, 421},
		"another port":            {map[string]string{"Host": "127.0.0.1:1"}, 421},
		"another website":         {map[string]string{"Origin": "https://evil.example"}, 403},
		"another port as origin":  {map[string]string{"Origin": "http://127.0.0.1:1"}, 403},
		"a file or sandbox":       {map[string]string{"Origin": "null"}, 403},
		"cross-site without name": {map[string]string{"Sec-Fetch-Site": "cross-site"}, 403},
		"same computer, not page": {map[string]string{"Sec-Fetch-Site": "same-site"}, 403},
		"typed into the browser":  {map[string]string{"Sec-Fetch-Site": "none"}, 403},
	} {
		for _, r := range [][2]string{{"GET", "/api/state"}, {"POST", "/api/quit"}} {
			if code, text, _ := s.ask(r[0], r[1], "{}", c.header); code != c.want {
				t.Errorf("%s, %s: %d %s, want %d", name, r[1], code, text, c.want)
			}
		}
	}
	// None of the refused requests closed the program.
	select {
	case <-s.done:
		t.Fatal("a refused request was carried out")
	case <-time.After(400 * time.Millisecond):
	}
}

func TestRequestsMustBeJSON(t *testing.T) {
	s := serve(t, Options{})
	// A form on another website can send these types without asking first.
	for _, kind := range []string{"", "text/plain", "application/x-www-form-urlencoded", "multipart/form-data; boundary=x"} {
		if code, _, _ := s.ask("POST", "/api/stop", "{}", map[string]string{"Content-Type": kind}); code != 415 {
			t.Errorf("%q: %d", kind, code)
		}
	}
	for _, body := range []string{"", "[]", "{", `{"typo":1}`, "{}{}", `{"test":"` + strings.Repeat("x", maxRequest) + `"}`} {
		if code, _, _ := s.ask("POST", "/api/revoke", body, nil); code != 400 {
			t.Errorf("%.20q: %d", body, code)
		}
	}
	if code, _, _ := s.ask("GET", "/api/stop", "", nil); code == 200 {
		t.Error("a GET changed something")
	}
}

func TestPagesHoldNoSecretAndAreProtected(t *testing.T) {
	s := serve(t, Options{})
	for _, p := range []string{"/", "/app.js", "/app.css", "/demo.js", "/icon.svg", "/font.woff2", "/demo/", "/demo/app.js"} {
		code, text, h := s.ask("GET", p, "", map[string]string{"Authorization": ""})
		if code != 200 || strings.Contains(text, s.secret) {
			t.Errorf("%s: %d, or it holds the secret", p, code)
		}
		for k, v := range map[string]string{"Content-Security-Policy": "frame-ancestors 'none'", "X-Frame-Options": "DENY", "X-Content-Type-Options": "nosniff",
			"Referrer-Policy": "no-referrer", "Cross-Origin-Resource-Policy": "same-origin", "Cache-Control": "no-store"} {
			if !strings.Contains(h.Get(k), v) {
				t.Errorf("%s: %s is %q", p, k, h.Get(k))
			}
		}
		if h.Get("Access-Control-Allow-Origin") != "" || h.Get("Set-Cookie") != "" {
			t.Errorf("%s opens the door to others", p)
		}
	}
	if _, text, _ := s.ask("GET", "/demo/", "", nil); !strings.Contains(text, `data-mode="demo"`) {
		t.Error("the demo is not marked as one")
	}
	if _, text, _ := s.ask("GET", "/", "", nil); !strings.Contains(text, `data-mode="live"`) {
		t.Error("the page is not live")
	}
	for _, p := range []string{"/../server.go", "/..%2fserver.go", "/web/app.js", "/demo/../../go.mod", "/api", "/nothing"} {
		if code, _, _ := s.ask("GET", p, "", nil); code == 200 {
			t.Errorf("%s was served", p)
		}
	}
	// Everything that the page may do is in its own files.
	page, _ := embedded.ReadFile("web/index.html")
	if regexp.MustCompile(`(?i)<script>|<style|\son[a-z]+=|https?://`).Match(page) {
		t.Error("index.html holds inline code or a foreign address")
	}
	js, _ := embedded.ReadFile("web/app.js")
	for _, bad := range []string{"innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function", "localStorage", "document.cookie"} {
		if bytes.Contains(js, []byte(bad)) {
			t.Errorf("app.js uses %s", bad)
		}
	}
}

func TestListensOnThisComputerOnly(t *testing.T) {
	s := serve(t, Options{})
	if !strings.HasPrefix(s.base, "http://127.0.0.1:") {
		t.Error(s.base)
	}
}

func TestTheAddressIsNotAnArgument(t *testing.T) {
	var given, page string
	var mode os.FileMode
	s := serve(t, Options{Open: func(p string) error {
		given = p
		b, _ := os.ReadFile(p)
		st, _ := os.Stat(p)
		page, mode = string(b), st.Mode().Perm()
		return nil
	}})
	s.state() // the browser was asked by now or will be at once
	for range 100 {
		if given != "" {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if strings.Contains(given, s.secret) || !strings.Contains(page, s.secret) {
		t.Errorf("the browser got %q", given)
	}
	if mode&0o077 != 0 && filepath.Separator == '/' {
		t.Errorf("others can read the address: %v", mode)
	}
	s.quit()
	err := <-s.done
	s.done <- err
	if _, err := os.Stat(given); !os.IsNotExist(err) {
		t.Error("the file with the address stays behind")
	}
}

func TestQuit(t *testing.T) {
	s := serve(t, Options{})
	if code, text := s.post("quit", nothing{}, nil); code != 200 {
		t.Fatal(text)
	}
	select {
	case err := <-s.done:
		s.done <- err
		if err != nil {
			t.Error(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("it does not close")
	}
}
