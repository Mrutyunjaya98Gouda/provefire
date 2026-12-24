// Package atomic turns one test of Atomic Red Team into a drill. It reads the
// user's own copy of that library and runs nothing. The result is a drill file
// like any other: it runs only after its exact content is pinned in the scope.
package atomic

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/Mrutyunjaya98Gouda/provefire/internal/drill"
)

type file struct {
	Technique string `yaml:"attack_technique"`
	Tests     []Test `yaml:"atomic_tests"`
}

// Test is the part of an atomic test that is used here.
type Test struct {
	Technique   string   `yaml:"-"`
	Name        string   `yaml:"name"`
	GUID        string   `yaml:"auto_generated_guid"`
	Description string   `yaml:"description"`
	Platforms   []string `yaml:"supported_platforms"`
	Inputs      map[string]struct {
		Default any `yaml:"default"`
	} `yaml:"input_arguments"`
	Dependencies []any `yaml:"dependencies"`
	Executor     struct {
		Name     string `yaml:"name"`
		Command  string `yaml:"command"`
		Cleanup  string `yaml:"cleanup_command"`
		Elevated bool   `yaml:"elevation_required"`
	} `yaml:"executor"`
}

// maxFile is above the largest file of the library.
const maxFile = 4 << 20

var (
	guidPattern  = regexp.MustCompile(`^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$`)
	inputPattern = regexp.MustCompile(`#\{([^}]*)\}`)
	notID        = regexp.MustCompile(`[^a-z0-9]+`)
)

// Find looks for tests by their GUID in the "atomics" folder of the library.
func Find(dir string, guids []string) ([]Test, error) {
	for _, g := range guids {
		if !guidPattern.MatchString(g) {
			return nil, fmt.Errorf("%q is not the GUID of a test", g)
		}
	}
	paths, err := filepath.Glob(filepath.Join(dir, "T*", "T*.yaml"))
	if err != nil {
		return nil, err
	}
	if len(paths) == 0 {
		return nil, fmt.Errorf("%s holds no tests. Give the folder named atomics", dir)
	}
	found := map[string]Test{}
	for _, p := range paths {
		b, err := read(p)
		if err != nil {
			return nil, err
		}
		if !slices.ContainsFunc(guids, func(g string) bool { return bytes.Contains(b, []byte(g)) }) {
			continue
		}
		var f file
		if err := yaml.Unmarshal(b, &f); err != nil {
			return nil, fmt.Errorf("%s: %w", p, err)
		}
		for _, t := range f.Tests {
			if !slices.Contains(guids, t.GUID) {
				continue
			}
			if _, twice := found[t.GUID]; twice {
				return nil, fmt.Errorf("the GUID %s is used twice", t.GUID)
			}
			t.Technique = f.Technique
			found[t.GUID] = t
		}
	}
	var out []Test
	for _, g := range guids {
		t, ok := found[g]
		if !ok {
			return nil, fmt.Errorf("there is no test %s", g)
		}
		out = append(out, t)
	}
	return out, nil
}

func read(p string) ([]byte, error) {
	f, err := os.Open(p)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxFile+1))
	if len(b) > maxFile {
		return nil, fmt.Errorf("%s is too large", p)
	}
	return b, err
}

// Drill converts a test, or says why it cannot be used. Only tests that need no
// root, no preparation and no cleanup of their own are accepted, because
// ProveFire could not promise to undo the others.
func (t Test) Drill() ([]byte, error) {
	var errs []error
	refuse := func(s string) { errs = append(errs, errors.New(s)) }
	if !slices.Contains(t.Platforms, "linux") {
		refuse("it is not for Linux")
	}
	if t.Executor.Name != "sh" && t.Executor.Name != "bash" {
		refuse(fmt.Sprintf("it runs with %q, not with sh or bash", t.Executor.Name))
	}
	if t.Executor.Elevated {
		refuse("it needs root")
	}
	if len(t.Dependencies) > 0 {
		refuse("it needs something to be prepared")
	}
	if strings.TrimSpace(t.Executor.Cleanup) != "" {
		refuse("it changes something that needs its own cleanup")
	}
	command := inputPattern.ReplaceAllStringFunc(t.Executor.Command, func(m string) string {
		in, ok := t.Inputs[m[2:len(m)-1]]
		if !ok || in.Default == nil {
			refuse("it has no default for " + m)
			return m
		}
		return fmt.Sprint(in.Default)
	})
	if strings.Contains(command, "PathToAtomicsFolder") {
		refuse("it needs files of the library")
	}
	if len(errs) > 0 {
		return nil, errors.Join(errs...)
	}
	id := strings.Trim(notID.ReplaceAllString(strings.ToLower(t.Name), "-"), "-")
	if len(id) > 44 {
		id = strings.Trim(id[:44], "-")
	}
	d := map[string]any{
		"schema": 1, "id": "art-" + id + "-" + t.GUID[:8], "name": t.Name, "techniques": []string{t.Technique},
		"tactic": "see ATT&CK", "risk": "workspace",
		"why":  "Atomic Red Team, test " + t.GUID + ". " + strings.Join(strings.Fields(t.Description), " "),
		"safe": "Not checked by ProveFire. Read the command before you approve this file.",
		"attack": []any{map[string]any{
			"id": "original", "change": "none", "exit": "any", "run": []string{t.Executor.Name, "-c", command},
		}},
	}
	b, err := yaml.Marshal(d)
	if err != nil {
		return nil, err
	}
	if _, err := drill.Parse(b); err != nil {
		return nil, err
	}
	return b, nil
}
