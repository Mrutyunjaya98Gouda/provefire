package siem

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"net/http"
	"strings"
)

// Stranger is a server whose certificate the usual check refuses.
type Stranger struct {
	Server string `json:"server"`
	Pin    string `json:"pin"` // SHA-256 of the certificate
	// Why is "expired", "name" (made out for another address), or "unknown"
	// (not from a public authority).
	Why string `json:"why"`
}

// Meet asks a server for its certificate, without a password or key. It returns
// nil if the certificate is fine.
func Meet(ctx context.Context, address string) (*Stranger, error) {
	if strings.HasPrefix(address, "http://") {
		return nil, nil // newClient allows this only on this machine
	}
	c, err := newClient(address, TLS{}, nil)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, c.base+"/", nil)
	if err != nil {
		return nil, err
	}
	res, err := c.http.Do(req)
	if err == nil {
		return nil, res.Body.Close()
	}
	var bad *tls.CertificateVerificationError
	if !errors.As(err, &bad) || len(bad.UnverifiedCertificates) == 0 {
		return nil, err
	}
	sum := sha256.Sum256(bad.UnverifiedCertificates[0].Raw)
	s := &Stranger{Server: req.URL.Host, Pin: hex.EncodeToString(sum[:]), Why: "unknown"}
	var invalid x509.CertificateInvalidError
	var name x509.HostnameError
	switch {
	case errors.As(err, &invalid) && invalid.Reason == x509.Expired:
		s.Why = "expired"
	case errors.As(err, &name):
		s.Why = "name"
	}
	return s, nil
}
