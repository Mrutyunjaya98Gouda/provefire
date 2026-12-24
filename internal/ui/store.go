package ui

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/Mrutyunjaya98Gouda/provefire/internal/check"
	"github.com/Mrutyunjaya98Gouda/provefire/internal/drill"
	"github.com/Mrutyunjaya98Gouda/provefire/internal/report"
	"github.com/Mrutyunjaya98Gouda/provefire/internal/scope"
)

// store reads and writes the same files as the command line. There is no second
// place for a permission or an approval.
type store struct{ suite string }

func (s store) dir() string     { return filepath.Dir(s.suite) }
func (s store) results() string { return filepath.Join(s.dir(), "results") }
func (s store) watches() string { return filepath.Join(s.dir(), "blind-spots") }
func (s store) drills() string  { return filepath.Join(s.dir(), "drills") }

// files is one consistent look at the settings.
type files struct {
	suite     *check.Suite
	scope     *scope.Scope
	scopePath string
	drills    []*drill.Drill
	suiteRaw  []byte
	scopeRaw  []byte
	// plan changes whenever anything changes that decides what would run.
	plan string
}

var errNoSetup = errors.New("nothing is set up yet")

func (s store) load() (*files, error) {
	su, raw, err := check.ReadSuite(s.suite, true)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, errNoSetup
	}
	if err != nil {
		return nil, err
	}
	f := &files{suite: su, suiteRaw: raw, scopePath: su.Scope}
	if f.scopeRaw, err = readSmall(su.Scope); err != nil {
		return nil, err
	}
	if f.scope, err = scope.Parse(f.scopeRaw); err != nil {
		return nil, fmt.Errorf("%s: %w", su.Scope, err)
	}
	for _, p := range su.Drills {
		ds, err := drill.LoadPath(p)
		if err != nil {
			return nil, err
		}
		f.drills = append(f.drills, ds...)
	}
	h := sha256.New()
	for _, part := range [][]byte{f.suiteRaw, f.scopeRaw} {
		sum := sha256.Sum256(part)
		h.Write(sum[:])
	}
	seen := map[string]bool{}
	for _, d := range f.drills {
		if seen[d.ID] {
			return nil, fmt.Errorf("the test id %q is used by two files", d.ID)
		}
		seen[d.ID] = true
		h.Write([]byte(d.ID + " " + d.Digest + "\n"))
	}
	f.plan = hex.EncodeToString(h.Sum(nil))
	return f, nil
}

func (f *files) drill(id string) (*drill.Drill, error) {
	i := slices.IndexFunc(f.drills, func(d *drill.Drill) bool { return d.ID == id })
	if i < 0 {
		return nil, fmt.Errorf("there is no test %q", id)
	}
	return f.drills[i], nil
}

func readSmall(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, 1<<20+1))
	if err == nil && len(b) > 1<<20 {
		err = fmt.Errorf("%s is too large", path)
	}
	return b, err
}

// replace writes a file completely or not at all, and only its owner can read it.
func replace(path string, b []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	return report.WriteFile(path, func(w io.Writer) error { _, err := w.Write(b); return err })
}

// keep copies a file before the setup changes it.
func keep(path string, now time.Time) error {
	b, err := readSmall(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	return replace(path+"."+now.UTC().Format("20060102T150405Z")+".old", b)
}

// ---- YAML that keeps the comments and the order of a hand-written file ----

func parseYAML(b []byte) (doc, root *yaml.Node, err error) {
	doc = &yaml.Node{}
	if len(bytes.TrimSpace(b)) == 0 {
		root = &yaml.Node{Kind: yaml.MappingNode}
		return &yaml.Node{Kind: yaml.DocumentNode, Content: []*yaml.Node{root}}, root, nil
	}
	if err := yaml.Unmarshal(b, doc); err != nil {
		return nil, nil, err
	}
	if len(doc.Content) != 1 || doc.Content[0].Kind != yaml.MappingNode {
		return nil, nil, errors.New("the file does not hold settings")
	}
	return doc, doc.Content[0], nil
}

func get(m *yaml.Node, key string) *yaml.Node {
	if m == nil || m.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			return m.Content[i+1]
		}
	}
	return nil
}

func drop(m *yaml.Node, key string) {
	if m == nil || m.Kind != yaml.MappingNode {
		return
	}
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			m.Content = slices.Delete(m.Content, i, i+2)
			return
		}
	}
}

func set(m *yaml.Node, key string, value any) error {
	n, ok := value.(*yaml.Node)
	if !ok {
		n = &yaml.Node{}
		if err := n.Encode(value); err != nil {
			return err
		}
	}
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			n.LineComment = m.Content[i+1].LineComment
			m.Content[i+1] = n
			return nil
		}
	}
	m.Content = append(m.Content, &yaml.Node{Kind: yaml.ScalarNode, Value: key}, n)
	return nil
}

func child(m *yaml.Node, key string, kind yaml.Kind) *yaml.Node {
	if c := get(m, key); c != nil && c.Kind == kind {
		return c
	}
	c := &yaml.Node{Kind: kind}
	_ = set(m, key, c) // a node needs no encoding, so this cannot fail
	return c
}

func (s store) writeScope(f *files, edit func(root *yaml.Node) error) error {
	b, err := editYAML(f.scopeRaw, edit)
	if err != nil {
		return err
	}
	if _, err := scope.Parse(b); err != nil {
		return err
	}
	return replace(f.scopePath, b)
}

func (s store) writeSuite(raw []byte, edit func(root *yaml.Node) error) error {
	b, err := editYAML(raw, edit)
	if err != nil {
		return err
	}
	if _, err := check.ParseDraft(b); err != nil {
		return err
	}
	return replace(s.suite, b)
}

func editYAML(raw []byte, edit func(root *yaml.Node) error) ([]byte, error) {
	doc, root, err := parseYAML(raw)
	if err != nil {
		return nil, err
	}
	if err := edit(root); err != nil {
		return nil, err
	}
	var b bytes.Buffer
	e := yaml.NewEncoder(&b)
	e.SetIndent(2)
	err = errors.Join(e.Encode(doc), e.Close())
	return b.Bytes(), err
}

// approve pins exactly the file that the person has read. An older pin of the
// same test goes away.
func (s store) approve(f *files, id, digest string) error {
	d, err := f.drill(id)
	if err != nil {
		return err
	}
	if d.Digest != digest {
		return errChanged
	}
	return s.writeScope(f, func(root *yaml.Node) error {
		list := child(root, "drills", yaml.SequenceNode)
		list.Content = without(list.Content, id, digest)
		pin := &yaml.Node{}
		if err := pin.Encode(scope.Pin{ID: id, SHA256: digest}); err != nil {
			return err
		}
		pin.Style = yaml.FlowStyle
		list.Content = append(list.Content, pin)
		return nil
	})
}

// revoke removes every pin of a test, also one under another name.
func (s store) revoke(f *files, id string) error {
	d, err := f.drill(id)
	if err != nil {
		return err
	}
	return s.writeScope(f, func(root *yaml.Node) error {
		list := child(root, "drills", yaml.SequenceNode)
		list.Content = without(list.Content, id, d.Digest)
		return nil
	})
}

func without(pins []*yaml.Node, id, digest string) []*yaml.Node {
	return slices.DeleteFunc(pins, func(n *yaml.Node) bool {
		a, b := get(n, "id"), get(n, "sha256")
		return (a != nil && a.Value == id) || (b != nil && b.Value == digest)
	})
}

// choose sets the rule that should notice a test.
func (s store) choose(f *files, id, rule string) error {
	if _, err := f.drill(id); err != nil {
		return err
	}
	if rule = strings.TrimSpace(rule); rule == "" || len(rule) > 300 {
		return errors.New("choose a rule")
	}
	return s.writeSuite(f.suiteRaw, func(root *yaml.Node) error {
		list := child(root, "checks", yaml.SequenceNode)
		var mine []*yaml.Node
		for _, n := range list.Content {
			if d := get(n, "drill"); d != nil && d.Value == id {
				mine = append(mine, n)
			}
		}
		switch len(mine) {
		case 0:
			n := &yaml.Node{Kind: yaml.MappingNode, Style: yaml.FlowStyle}
			if err := errors.Join(set(n, "drill", id), set(n, "rule", rule)); err != nil {
				return err
			}
			list.Content = append(list.Content, n)
			return nil
		case 1:
			return set(mine[0], "rule", rule)
		}
		return fmt.Errorf("this test has several rules in %s. Change them there", s.suite)
	})
}

// ---- results ----

var resultName = regexp.MustCompile(`^[0-9]{8}T[0-9]{6}Z(-[0-9]{1,3})?$`)

func (s store) save(rep *check.Report) error {
	return save(s.results(), rep.Started, func(w io.Writer) error { return report.JSON(w, rep) })
}

func (s store) saveWatch(rep *check.WatchReport) error {
	return save(s.watches(), rep.Started, func(w io.Writer) error { return report.WatchJSON(w, rep) })
}

// save writes a new file that is named after its time.
func save(folder string, started time.Time, write func(io.Writer) error) error {
	if err := os.MkdirAll(folder, 0o700); err != nil {
		return err
	}
	base := started.UTC().Format("20060102T150405Z")
	name := base
	for i := 2; ; i++ {
		if _, err := os.Lstat(filepath.Join(folder, name+".json")); errors.Is(err, fs.ErrNotExist) {
			break
		}
		if i > 999 {
			return errors.New("there are too many results of the same second")
		}
		name = fmt.Sprintf("%s-%d", base, i)
	}
	return report.WriteFile(filepath.Join(folder, name+".json"), write)
}

func (s store) read(name string) (*check.Report, error) {
	var rep check.Report
	if err := read(s.results(), name, &rep); err != nil {
		return nil, err
	}
	if rep.Schema != 1 {
		return nil, fmt.Errorf("the result %s is not from this version", name)
	}
	return &rep, nil
}

func (s store) readWatch(name string) (*check.WatchReport, error) {
	var rep check.WatchReport
	if err := read(s.watches(), name, &rep); err != nil {
		return nil, err
	}
	if rep.Schema != check.WatchSchema {
		return nil, fmt.Errorf("the result %s is not from this version", name)
	}
	return &rep, nil
}

func read(folder, name string, into any) error {
	if !resultName.MatchString(name) {
		return errors.New("there is no such result")
	}
	f, err := os.Open(filepath.Join(folder, name+".json"))
	if err != nil {
		return errors.New("there is no such result")
	}
	defer f.Close()
	if err := json.NewDecoder(io.LimitReader(f, 64<<20)).Decode(into); err != nil {
		return fmt.Errorf("the result %s cannot be read: %w", name, err)
	}
	return nil
}

// names lists the results in a folder, newest first.
func names(folder string) ([]string, error) {
	entries, err := os.ReadDir(folder)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	var out []string
	for _, e := range entries {
		if n, ok := strings.CutSuffix(e.Name(), ".json"); ok && resultName.MatchString(n) {
			out = append(out, n)
		}
	}
	slices.SortFunc(out, func(a, b string) int {
		// "-10" comes after "-9".
		if len(a) != len(b) && a[:16] == b[:16] {
			return len(b) - len(a)
		}
		return strings.Compare(b, a)
	})
	return out, err
}
