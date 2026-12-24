//go:build ignore

// This program makes techniques.json from MITRE's own file:
//
//	go run internal/attack/make.go enterprise-attack-20.2.json 20.2 > internal/attack/techniques.json
//
// The file comes from https://github.com/mitre-attack/attack-stix-data.
package main

import (
	"cmp"
	"encoding/json"
	"log"
	"os"
	"slices"
)

type object struct {
	Type       string   `json:"type"`
	ID         string   `json:"id"`
	Name       string   `json:"name"`
	ShortName  string   `json:"x_mitre_shortname"`
	Revoked    bool     `json:"revoked"`
	Deprecated bool     `json:"x_mitre_deprecated"`
	Platforms  []string `json:"x_mitre_platforms"`
	Tactics    []string `json:"tactic_refs"`
	Phases     []struct {
		Chain string `json:"kill_chain_name"`
		Name  string `json:"phase_name"`
	} `json:"kill_chain_phases"`
	References []struct {
		Source string `json:"source_name"`
		ID     string `json:"external_id"`
	} `json:"external_references"`
}

func (o object) number() string {
	for _, r := range o.References {
		if r.Source == "mitre-attack" {
			return r.ID
		}
	}
	return ""
}

func main() {
	b, err := os.ReadFile(os.Args[1])
	if err != nil {
		log.Fatal(err)
	}
	var in struct{ Objects []object }
	if err := json.Unmarshal(b, &in); err != nil {
		log.Fatal(err)
	}
	type tactic struct {
		ID    string `json:"id"`
		Name  string `json:"name"`
		Short string `json:"short"`
	}
	type technique struct {
		ID      string   `json:"id"`
		Name    string   `json:"name"`
		Tactics []string `json:"tactics"`
		Systems []string `json:"systems"`
	}
	out := struct {
		Version    string      `json:"version"`
		Tactics    []tactic    `json:"tactics"`
		Techniques []technique `json:"techniques"`
	}{Version: os.Args[2]}
	tactics := map[string]object{}
	var order []string
	for _, o := range in.Objects {
		switch o.Type {
		case "x-mitre-tactic":
			tactics[o.ID] = o
		case "x-mitre-matrix":
			order = o.Tactics
		}
	}
	used := map[string]bool{}
	for _, o := range in.Objects {
		if o.Type != "attack-pattern" || o.Revoked || o.Deprecated {
			continue
		}
		t := technique{ID: o.number(), Name: o.Name}
		for _, p := range [][2]string{{"Linux", "linux"}, {"Windows", "windows"}} {
			if slices.Contains(o.Platforms, p[0]) {
				t.Systems = append(t.Systems, p[1])
			}
		}
		for _, p := range o.Phases {
			if p.Chain == "mitre-attack" {
				t.Tactics = append(t.Tactics, p.Name)
			}
		}
		if t.ID == "" || len(t.Systems) == 0 {
			continue
		}
		for _, x := range t.Tactics {
			used[x] = true
		}
		out.Techniques = append(out.Techniques, t)
	}
	slices.SortFunc(out.Techniques, func(a, b technique) int { return cmp.Compare(a.ID, b.ID) })
	for _, id := range order {
		if t := tactics[id]; used[t.ShortName] {
			out.Tactics = append(out.Tactics, tactic{t.number(), t.Name, t.ShortName})
		}
	}
	e := json.NewEncoder(os.Stdout)
	e.SetEscapeHTML(false)
	if err := e.Encode(out); err != nil {
		log.Fatal(err)
	}
}
