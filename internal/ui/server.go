// Package ui is the interface of ProveFire in the browser. A small web server on
// this computer serves it. The server can start tests, so it must answer nobody
// but the person who started it:
//
//   - It listens on the loopback address only, on a new port each time.
//   - Each request for data needs a secret that is made at the start. The page
//     sends it as a header. A cookie would also go to other ports of this
//     computer, where another user can have a server.
//   - It answers only under its own numeric address, so a foreign name that
//     points to 127.0.0.1 does not help an attacking website.
//   - Requests that say that they come from another website are refused.
package ui

import (
	"bytes"
	"cmp"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"mime"
	"net"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	"github.com/Mrutyunjaya98Gouda/provefire/internal/daily"
)

//go:embed web
var embedded embed.FS

// Options come from the command line.
type Options struct {
	// Suite is the suite file. It does not need to exist yet.
	Suite   string
	Version string
	Self    []string // command that starts the agent on this machine
	Getenv  func(string) string
	// Local is set if this machine itself can be tested.
	Local bool
	// Open starts the browser with a file. Nil starts none.
	Open func(path string) error
	Out  io.Writer
	Port int
	// Planner is only set in tests. Otherwise the one of the system is used.
	Planner daily.Planner
}

const securityPolicy = "default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; img-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"

// maxRequest is far above any request of the page.
const maxRequest = 256 << 10

// Serve runs until ctx ends or the person closes ProveFire in the page. A check
// that is running is stopped and cleaned up first.
func Serve(ctx context.Context, o Options) error {
	l, err := net.Listen("tcp4", fmt.Sprintf("127.0.0.1:%d", o.Port))
	if err != nil {
		return err
	}
	defer l.Close()
	ctx, quit := context.WithCancel(ctx)
	defer quit()
	secret := newSecret()
	a := newApp(ctx, quit, o)
	defer a.wait()
	defer quit() // runs before wait
	address := l.Addr().String()
	routes := http.NewServeMux()
	routes.Handle("GET /hello", hello(address, secret))
	routes.Handle("/", a.routes())
	srv := &http.Server{
		Handler: guard(address, secret, routes), ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second,
		IdleTimeout: 2 * time.Minute, MaxHeaderBytes: 32 << 10,
	}
	link := "http://" + address + "/#t=" + secret
	fmt.Fprintf(o.Out, "ProveFire is open in your browser. If it is not, copy this address into it:\n\n  %s\n\nKeep the address to yourself: whoever has it can start your approved tests.\nTo close ProveFire, press Ctrl+C here.\n", link)
	if o.Open != nil {
		// The address is not given to the browser as an argument, because every
		// user of this computer can read the arguments of a program.
		page := "<!doctype html><meta charset=utf-8><meta name=referrer content=no-referrer><title>ProveFire</title><meta http-equiv=refresh content=\"0;url=" + html.EscapeString(link) + "\">"
		door, err := writeDoor(filepath.Dir(o.Suite), page)
		if err != nil {
			return err
		}
		defer os.Remove(door)
		if err := o.Open(door); err != nil {
			fmt.Fprintf(o.Out, "\nThe browser could not be started: %v\n", err)
		}
	}
	failed := make(chan error, 1)
	go func() { failed <- srv.Serve(l) }()
	select {
	case err := <-failed:
		return err
	case <-ctx.Done():
	}
	stop, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_ = srv.Shutdown(stop)
	return nil
}

// writeDoor uses a new name, so that it never replaces a file of the person.
func writeDoor(dir, page string) (string, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	f, err := os.CreateTemp(dir, "provefire-open-*.html") // mode 0600
	if err != nil {
		return "", err
	}
	_, err = f.WriteString(page)
	if err = errors.Join(err, f.Close()); err != nil {
		_ = os.Remove(f.Name())
		return "", err
	}
	return f.Name(), nil
}

// hello proves to the page that this is still the ProveFire that it belongs to.
// After the end of ProveFire, another user of this computer can take over the
// port. The page asks before each request, and sends its secret only after the
// right answer.
func hello(address, secret string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := r.URL.Query().Get("n")
		if len(n) != 64 || strings.Trim(n, "0123456789abcdef") != "" {
			refuse(w, http.StatusBadRequest, "n is missing")
			return
		}
		m := hmac.New(sha256.New, []byte(secret))
		m.Write([]byte("provefire " + address + " " + n))
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{"proof": hex.EncodeToString(m.Sum(nil))})
	})
}

func newSecret() string {
	var b [32]byte
	_, _ = rand.Read(b[:]) // never fails since Go 1.24
	return hex.EncodeToString(b[:])
}

func guard(address, secret string, next http.Handler) http.Handler {
	want := sha256.Sum256([]byte("Bearer " + secret))
	own := "http://" + address
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", securityPolicy)
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Cache-Control", "no-store")
		if r.Host != address {
			refuse(w, http.StatusMisdirectedRequest, "wrong address")
			return
		}
		if o := r.Header.Get("Origin"); o != "" && o != own {
			refuse(w, http.StatusForbidden, "this comes from another website")
			return
		}
		if !strings.HasPrefix(r.URL.Path, "/api/") {
			next.ServeHTTP(w, r)
			return
		}
		if s := r.Header.Get("Sec-Fetch-Site"); s != "" && s != "same-origin" {
			refuse(w, http.StatusForbidden, "this comes from another website")
			return
		}
		got := sha256.Sum256([]byte(r.Header.Get("Authorization")))
		if subtle.ConstantTimeCompare(got[:], want[:]) != 1 {
			refuse(w, http.StatusUnauthorized, "not signed in")
			return
		}
		if r.Method == http.MethodPost {
			if t, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || t != "application/json" {
				refuse(w, http.StatusUnsupportedMediaType, "send JSON")
				return
			}
		}
		r.Body = http.MaxBytesReader(w, r.Body, maxRequest)
		next.ServeHTTP(w, r)
	})
}

func refuse(w http.ResponseWriter, code int, text string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": text})
}

// static serves the files of the page. The demo is the same page with made-up
// data. It gets no secret and asks this server for nothing.
func static(demo bool) http.Handler {
	// Not from the system's list, which can be wrong on Windows.
	types := map[string]string{".html": "text/html; charset=utf-8", ".css": "text/css; charset=utf-8", ".js": "text/javascript; charset=utf-8",
		".svg": "image/svg+xml", ".woff2": "font/woff2", ".json": "application/json", ".txt": "text/plain; charset=utf-8"}
	// A request only chooses from this list. It never becomes a path.
	pages := map[string][]byte{}
	entries, _ := embedded.ReadDir("web")
	for _, e := range entries {
		pages["/"+e.Name()], _ = embedded.ReadFile("web/" + e.Name())
	}
	if demo {
		pages["/index.html"] = bytes.Replace(pages["/index.html"], []byte(`data-mode="live"`), []byte(`data-mode="demo"`), 1)
	}
	pages["/"] = pages["/index.html"]
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			refuse(w, http.StatusMethodNotAllowed, "only GET")
			return
		}
		b, ok := pages[r.URL.Path]
		if !ok {
			refuse(w, http.StatusNotFound, "there is no such page")
			return
		}
		w.Header().Set("Content-Type", cmp.Or(types[path.Ext(r.URL.Path)], types[".html"]))
		_, _ = w.Write(b)
	})
}

// userError is a problem that the page shows as it is.
type userError struct {
	code int
	text string
}

func (e userError) Error() string { return e.text }

var errChanged = userError{http.StatusConflict, "Something changed since you opened this page. Look at it again, then repeat this."}

// answer turns a function into a handler for JSON.
func answer[In any](f func(context.Context, In) (any, error)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var in In
		if r.Method == http.MethodPost {
			dec := json.NewDecoder(r.Body)
			dec.DisallowUnknownFields()
			if err := dec.Decode(&in); err != nil {
				refuse(w, http.StatusBadRequest, "the request is not valid: "+err.Error())
				return
			}
			if _, err := dec.Token(); !errors.Is(err, io.EOF) {
				refuse(w, http.StatusBadRequest, "the request holds more than one value")
				return
			}
		}
		out, err := f(r.Context(), in)
		if err != nil {
			code := http.StatusBadRequest
			var u userError
			if errors.As(err, &u) {
				code = u.code
			}
			refuse(w, code, err.Error())
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(out)
	}
}
