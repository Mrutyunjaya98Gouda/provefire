package daily

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"

	"github.com/Mrutyunjaya98Gouda/provefire/internal/check"
	"github.com/Mrutyunjaya98Gouda/provefire/internal/report"
)

// Secret is a password or key that a person let ProveFire keep, so that a check
// can run without them. It belongs to one address and goes to no other.
type Secret struct {
	Value string `json:"value"`
	For   string `json:"for"`
}

// Secrets are kept in one file that only this account can read.
type Secrets map[string]Secret

func secretsPath(folder string) string { return filepath.Join(folder, "secrets.json") }

// LoadSecrets reads the file next to the suite. No file means no secrets.
func LoadSecrets(folder string) (Secrets, error) {
	p := secretsPath(folder)
	f, err := os.Open(p)
	if errors.Is(err, fs.ErrNotExist) {
		return Secrets{}, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !private(st) {
		return nil, fmt.Errorf("%s can be read by others, so it is not used. Take these rights away first", p)
	}
	s := Secrets{}
	if err := json.NewDecoder(io.LimitReader(f, 1<<20)).Decode(&s); err != nil {
		return nil, fmt.Errorf("%s cannot be read", p)
	}
	return s, nil
}

// Save writes the file, or removes it if nothing is left.
func (s Secrets) Save(folder string) error {
	if len(s) == 0 {
		if err := os.Remove(secretsPath(folder)); !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		return nil
	}
	return report.WriteFile(secretsPath(folder), func(w io.Writer) error {
		if f, ok := w.(*os.File); ok {
			// Before anything is in it.
			if err := protect(f.Name()); err != nil {
				return fmt.Errorf("the file for the passwords cannot be kept from others, so nothing was written: %w", err)
			}
		}
		return json.NewEncoder(w).Encode(s)
	})
}

// Get returns a secret if it was given for this address.
func (s Secrets) Get(name, address string) string {
	if x := s[name]; x.For == address {
		return x.Value
	}
	return ""
}

// Getenv returns the secrets of a suite from the environment, or else from the
// file, if they were given for the address that the suite has now.
func Getenv(folder string, su *check.Suite, env func(string) string) func(string) string {
	need := su.Secrets()
	return func(name string) string {
		if v := env(name); v != "" {
			return v
		}
		i := slices.IndexFunc(need, func(x check.Secret) bool { return x.Name == name })
		if i < 0 {
			return ""
		}
		kept, err := LoadSecrets(folder)
		if err != nil {
			return ""
		}
		return kept.Get(name, need[i].Address)
	}
}
