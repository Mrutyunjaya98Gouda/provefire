// Package attack holds the names of MITRE ATT&CK, a public list of the methods
// that attackers use. See LICENSE-ATTACK.txt.
package attack

import (
	_ "embed"
	"encoding/json"
	"strings"
)

//go:embed techniques.json
var file []byte

// Tactic is what an attacker wants to reach with a technique.
type Tactic struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	Short string `json:"short"`
}

// Technique is one method. The id of a variant has a dot: T1087.001.
type Technique struct {
	ID      string   `json:"id"`
	Name    string   `json:"name"`
	Tactics []string `json:"tactics"`
	Systems []string `json:"systems"`
}

// Main is the id of the technique that a variant belongs to.
func Main(id string) string {
	id, _, _ = strings.Cut(id, ".")
	return id
}

// Matrix is the list for Linux and Windows.
var Matrix = func() (m struct {
	Version    string
	Tactics    []Tactic
	Techniques []Technique
}) {
	if err := json.Unmarshal(file, &m); err != nil {
		panic(err) // the file is part of the program, and a test reads it
	}
	return m
}()
