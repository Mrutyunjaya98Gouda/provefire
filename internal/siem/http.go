package siem

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

const maxBody = 64 << 20

// TLS says how to recognise a server whose certificate is not from a public
// authority. There is no option to skip the check.
type TLS struct {
	CAFile string `yaml:"ca_file"`
	// PinSHA256 is the SHA-256 of the exact certificate, in hex.
	PinSHA256 string `yaml:"pin_sha256"`
}

type client struct {
	base string
	http *http.Client
	auth func(*http.Request)
	wait time.Duration // before a retry
}

func newClient(base string, t TLS, auth func(*http.Request)) (*client, error) {
	u, err := url.Parse(base)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return nil, fmt.Errorf("%q is not a web address", base)
	}
	if u.User != nil {
		return nil, errors.New("do not write a password into a web address")
	}
	if ip := net.ParseIP(u.Hostname()); u.Scheme == "http" && u.Hostname() != "localhost" && (ip == nil || !ip.IsLoopback()) {
		return nil, fmt.Errorf("%s would send the password unencrypted. Use https", base)
	}
	cfg := &tls.Config{MinVersion: tls.VersionTLS12}
	switch {
	case t.CAFile != "" && t.PinSHA256 != "":
		return nil, errors.New("use either ca_file or pin_sha256")
	case t.CAFile != "":
		pem, err := os.ReadFile(t.CAFile)
		if err != nil {
			return nil, err
		}
		cfg.RootCAs = x509.NewCertPool()
		if !cfg.RootCAs.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("%s holds no certificate", t.CAFile)
		}
	case t.PinSHA256 != "":
		want := strings.ToLower(strings.ReplaceAll(t.PinSHA256, ":", ""))
		if len(want) != 64 {
			return nil, errors.New("pin_sha256 must have 64 hex digits")
		}
		// The usual check is replaced by a stricter one: exactly this certificate.
		cfg.InsecureSkipVerify = true
		cfg.VerifyConnection = func(s tls.ConnectionState) error {
			sum := sha256.Sum256(s.PeerCertificates[0].Raw)
			if hex.EncodeToString(sum[:]) != want {
				return errors.New("the certificate is not the pinned one")
			}
			return nil
		}
	}
	return &client{base: strings.TrimSuffix(base, "/"), auth: auth, wait: time.Second, http: &http.Client{
		Timeout:   60 * time.Second,
		Transport: &http.Transport{TLSClientConfig: cfg, Proxy: http.ProxyFromEnvironment, MaxIdleConnsPerHost: 4},
		// A redirect could carry the password to another server.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}, nil
}

type statusError struct {
	code int
	text string
}

func (e *statusError) Error() string { return e.text }

func isStatus(err error, code int) bool {
	var s *statusError
	return errors.As(err, &s) && s.code == code
}

// call sends JSON and reads JSON. It tries again when the server is busy.
func (c *client) call(ctx context.Context, method, path string, in, out any) error {
	var body []byte
	if in != nil {
		var err error
		if body, err = json.Marshal(in); err != nil {
			return err
		}
	}
	b, err := c.retry(ctx, method, path, "application/json", body)
	if err != nil || out == nil {
		return err
	}
	if err := json.Unmarshal(b, out); err != nil {
		return fmt.Errorf("%s %s: the answer is not the expected JSON: %w", method, c.base+path, err)
	}
	return nil
}

func (c *client) retry(ctx context.Context, method, path, kind string, body []byte) (b []byte, err error) {
	for try := range 4 {
		if try > 0 {
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(c.wait << (try - 1)):
			}
		}
		var again bool
		if b, again, err = c.once(ctx, method, path, kind, body); !again {
			return b, err
		}
	}
	return b, err
}

func (c *client) once(ctx context.Context, method, path, kind string, body []byte) (b []byte, again bool, err error) {
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, bytes.NewReader(body))
	if err != nil {
		return nil, false, err
	}
	req.Header.Set("Content-Type", kind)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "provefire")
	c.auth(req)
	res, err := c.http.Do(req)
	if err != nil {
		// A wrong certificate does not get better by asking again.
		var bad *tls.CertificateVerificationError
		return nil, ctx.Err() == nil && !errors.As(err, &bad), err
	}
	defer res.Body.Close()
	b, err = io.ReadAll(io.LimitReader(res.Body, maxBody+1))
	if err != nil {
		return nil, ctx.Err() == nil, err
	}
	if len(b) > maxBody {
		return nil, false, fmt.Errorf("%s answered with more than %d MiB", c.base, maxBody>>20)
	}
	if res.StatusCode/100 != 2 {
		text := strings.Join(strings.Fields(string(b)), " ")
		if len(text) > 300 {
			text = text[:300] + "..."
		}
		return nil, res.StatusCode == http.StatusTooManyRequests || res.StatusCode >= 500,
			&statusError{res.StatusCode, fmt.Sprintf("%s %s: %s: %s", method, c.base+path, res.Status, text)}
	}
	return b, false, nil
}
