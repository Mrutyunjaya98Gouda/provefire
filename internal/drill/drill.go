// Package drill reads and checks drills: files that describe one attack
// technique, several harmless ways to perform it, and harmless look-alikes.
package drill

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// MaxFileSize is the largest drill file that is read.
const MaxFileSize = 256 << 10

// Change says how a variant differs from the first one. The five kinds after
// "none" are the evasion types of Uetz et al., USENIX Security 2024.
var changes = []string{"none", "insertion", "substitution", "omission", "reordering", "recoding"}

var risks = []string{"read-only", "workspace", "system-file"}

// Drill is one attack technique.
type Drill struct {
	Schema     int      `yaml:"schema" json:"schema"`
	ID         string   `yaml:"id" json:"id"`
	Name       string   `yaml:"name" json:"name"`
	Techniques []string `yaml:"techniques" json:"techniques"`
	Tactic     string   `yaml:"tactic" json:"tactic"`
	Risk       string   `yaml:"risk" json:"risk"`
	NeedsRoot  bool     `yaml:"needs_root" json:"needs_root,omitempty"`
	// Platform is the system that the commands are for: "linux", which is also
	// meant if it is missing, or "windows".
	Platform  string    `yaml:"platform" json:"platform,omitempty"`
	Why       string    `yaml:"why" json:"why"`
	Safe      string    `yaml:"safe" json:"safe"`
	Attack    []Variant `yaml:"attack" json:"attack"`
	Lookalike []Variant `yaml:"lookalike" json:"lookalike,omitempty"`

	// Digest is the SHA-256 of the file. Builtin is set for drills that are
	// part of the program.
	Digest  string `yaml:"-" json:"digest"`
	Builtin bool   `yaml:"-" json:"builtin"`
	// Source is the text of the file.
	Source []byte `yaml:"-" json:"-"`
}

// The systems that can be tested.
const (
	Linux   = "linux"
	Windows = "windows"
)

// System is the system that the commands are for.
func (d *Drill) System() string { return cmp.Or(d.Platform, Linux) }

// Variant is one way to perform the technique.
type Variant struct {
	ID       string   `yaml:"id" json:"id"`
	Change   string   `yaml:"change" json:"change,omitempty"`
	Requires []string `yaml:"requires" json:"requires,omitempty"`
	// Prepare is done by the agent itself, without starting a program, so that
	// it does not look like part of the attack: [copy, from, to],
	// [write, to, text] or [mkdir, to]. "to" is always inside {work}.
	Prepare [][]string `yaml:"prepare" json:"prepare,omitempty"`
	Creates []string   `yaml:"creates" json:"creates,omitempty"`
	Run     []string   `yaml:"run" json:"run"`
	// Exit is "zero" (default) or "any" for commands that are meant to fail,
	// such as a connection to a closed port.
	Exit    string   `yaml:"exit" json:"exit,omitempty"`
	Env     []string `yaml:"env" json:"env,omitempty"`
	Timeout Duration `yaml:"timeout" json:"timeout,omitempty"`
}

// Duration is a time.Duration written as "30s" in YAML and JSON.
type Duration time.Duration

// UnmarshalYAML reads a duration such as "30s".
func (d *Duration) UnmarshalYAML(n *yaml.Node) error {
	var s string
	if err := n.Decode(&s); err != nil {
		return err
	}
	v, err := time.ParseDuration(s)
	if err != nil {
		return fmt.Errorf("line %d: %q is not a duration such as 30s", n.Line, s)
	}
	if v < 0 {
		return fmt.Errorf("line %d: a duration cannot be negative", n.Line)
	}
	*d = Duration(v)
	return nil
}

// MarshalText writes the duration as text.
func (d Duration) MarshalText() ([]byte, error) { return []byte(time.Duration(d).String()), nil }

// UnmarshalText reads the duration from text.
func (d *Duration) UnmarshalText(b []byte) error {
	v, err := time.ParseDuration(string(b))
	*d = Duration(v)
	return err
}

// IsZero lets omitempty and omitzero work.
func (d Duration) IsZero() bool { return d == 0 }

var (
	idPattern        = regexp.MustCompile(`^[a-z0-9]+(-[a-z0-9]+)*$`)
	techniquePattern = regexp.MustCompile(`^T[0-9]{4}(\.[0-9]{3})?$`)
	placeholder      = regexp.MustCompile(`\{[a-z_]*\}`)
	envPattern       = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*=`)
	addressPattern   = regexp.MustCompile(`\b[0-9]{1,3}(\.[0-9]{1,3}){3}\b`)
	sharePattern     = regexp.MustCompile(`(?:^|[\s'"=(,])(?:\\\\|//)([A-Za-z0-9][^\\/\s'"]*)[\\/]`)
	urlPattern       = regexp.MustCompile(`(?i)\b(?:https?|ftp|tcp|udp|ssh|stratum\+tcp)://([^/\s'"?#]+)`)
	devTCPPattern    = regexp.MustCompile(`/dev/(?:tcp|udp)/([^/\s'"]+)`)
)

// CreateDirs are the only folders outside the workspace in which a drill may
// create a file. The name of the file must carry the token.
var CreateDirs = []string{
	"/etc/cron.d", "/etc/systemd/system", "/etc/sudoers.d", "/etc/profile.d",
	"/dev/shm", "/var/log", "/var/tmp", "/tmp", "/usr/local/bin",
}

// Parse reads one drill and checks it. All problems are reported together.
func Parse(data []byte) (*Drill, error) {
	if len(data) > MaxFileSize {
		return nil, fmt.Errorf("file is larger than %d KiB", MaxFileSize>>10)
	}
	var d Drill
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&d); err != nil {
		return nil, err
	}
	if err := dec.Decode(new(yaml.Node)); !errors.Is(err, io.EOF) {
		return nil, errors.New("one file holds one drill")
	}
	sum := sha256.Sum256(data)
	d.Digest = hex.EncodeToString(sum[:])
	d.Source = data
	if err := d.Check(); err != nil {
		return nil, err
	}
	return &d, nil
}

// Check returns every problem in the drill.
func (d *Drill) Check() error {
	var errs []error
	bad := func(format string, a ...any) { errs = append(errs, fmt.Errorf(format, a...)) }
	if d.Schema != 1 {
		bad("schema must be 1")
	}
	if !idPattern.MatchString(d.ID) || len(d.ID) > 60 {
		bad("id %q must be lower-case words joined by dashes", d.ID)
	}
	for name, v := range map[string]string{"name": d.Name, "why": d.Why, "safe": d.Safe, "tactic": d.Tactic} {
		if strings.TrimSpace(v) == "" {
			bad("%s is missing", name)
		}
	}
	if len(d.Techniques) == 0 {
		bad("techniques is missing")
	}
	for _, t := range d.Techniques {
		if !techniquePattern.MatchString(t) {
			bad("technique %q is not an ATT&CK id such as T1053.003", t)
		}
	}
	if !slices.Contains(risks, d.Risk) {
		bad("risk must be one of %s", strings.Join(risks, ", "))
	}
	if s := d.System(); s != Linux && s != Windows {
		bad("platform must be linux or windows")
	}
	if len(d.Attack) == 0 {
		bad("attack needs at least one entry")
	}
	seen := map[string]bool{}
	for i, v := range d.Attack {
		if v.Change == "" || !slices.Contains(changes, v.Change) {
			bad("attack %q: change must be one of %s", v.ID, strings.Join(changes, ", "))
		}
		if (i == 0) != (v.Change == "none") {
			bad("attack %q: the first attack, and only that one, has change: none", v.ID)
		}
		errs = append(errs, d.checkVariant("attack", v, seen)...)
	}
	for _, v := range d.Lookalike {
		if v.Change != "" {
			bad("lookalike %q: change belongs to attacks", v.ID)
		}
		errs = append(errs, d.checkVariant("lookalike", v, seen)...)
	}
	return errors.Join(errs...)
}

func (d *Drill) checkVariant(kind string, v Variant, seen map[string]bool) []error {
	var errs []error
	bad := func(format string, a ...any) {
		errs = append(errs, fmt.Errorf(kind+" %q: "+format, append([]any{v.ID}, a...)...))
	}
	if !idPattern.MatchString(v.ID) {
		bad("id must be lower-case words joined by dashes")
	}
	if seen[v.ID] {
		bad("id is used twice")
	}
	seen[v.ID] = true
	if len(v.Run) == 0 || v.Run[0] == "" {
		bad("run is missing")
	}
	if v.Exit != "" && v.Exit != "zero" && v.Exit != "any" {
		bad("exit must be zero or any")
	}
	if time.Duration(v.Timeout) > 5*time.Minute {
		bad("timeout is longer than 5m")
	}
	for _, e := range v.Env {
		if !envPattern.MatchString(e) {
			bad("env %q is not NAME=value", e)
		}
	}
	for _, c := range v.Creates {
		if d.Risk != "system-file" {
			bad("creates needs risk: system-file")
		}
		if d.System() != Linux {
			bad("creates is only for Linux")
		}
		if err := CheckCreate(strings.ReplaceAll(c, "{token}", "pf0"), "pf0"); err != nil {
			bad("%v", err)
		}
	}
	for _, op := range v.Prepare {
		if err := checkPrepare(op); err != nil {
			bad("%v", err)
		}
	}
	for i, a := range slices.Concat(v.Run, v.Env, slices.Concat(v.Prepare...)) {
		if strings.ContainsRune(a, 0) {
			bad("NUL byte in %q", a)
		}
		for _, p := range placeholder.FindAllString(a, -1) {
			if p != "{work}" && p != "{token}" && p != "{}" {
				bad("unknown placeholder %s", p)
			}
		}
		found := hosts(a)
		if d.System() == Windows {
			// \\name\share is a folder of another computer.
			for _, m := range sharePattern.FindAllStringSubmatch(a, -1) {
				found = append(found, m[1])
			}
		}
		for _, h := range found {
			switch {
			case isLoopback(h):
			case h == metadataAddress && i < len(v.Run) && goesToLoopback(v):
			case h == metadataAddress:
				bad("%q names the address %s, where clouds serve credentials. Only this may name it: curl -q --proxy http://127.0.0.1:9, with simple options and no env", a, h)
			default:
				bad("%q names the address %s. Drills may only use the loopback address", a, h)
			}
		}
	}
	return errs
}

func checkPrepare(op []string) error {
	want := map[string]int{"copy": 3, "write": 3, "mkdir": 2}
	if len(op) == 0 || want[op[0]] != len(op) {
		return fmt.Errorf("prepare %q must be [copy, from, to], [write, to, text] or [mkdir, to]", op)
	}
	to := op[1]
	if op[0] == "copy" {
		to = op[2]
	}
	if !strings.HasPrefix(to, "{work}/") || path.Clean(to) != to {
		return fmt.Errorf("prepare %q must write inside {work}", op)
	}
	return nil
}

// metadataAddress is where clouds serve credentials. Rules look for it, so a
// drill may name it if curl can only connect to the loopback address instead.
const metadataAddress = "169.254.169.254"

// The options that curl may have next to that address, besides the first two.
// It is a list of what is allowed, because many options can undo the detour, and
// new versions bring new ones.
var (
	quietFlags  = regexp.MustCompile(`^-[sSfv]+$`)
	valueOption = map[string]*regexp.Regexp{
		"-m": number, "--max-time": number, "--connect-timeout": number,
		"-X": word, "--request": word,
		"-H": header, "--header": header,
	}
	number = regexp.MustCompile(`^[0-9]+(\.[0-9]+)?$`)
	word   = regexp.MustCompile(`^[A-Z]+$`)
	header = regexp.MustCompile(`^[A-Za-z0-9-]+:`)
)

// goesToLoopback accepts "curl -q --connect-to ::127.0.0.1:9 ..." and
// "curl -q --proxy http://127.0.0.1:9 ...". With -q in the first place, curl
// ignores its settings files. The environment can undo the detour too, so there
// must be none.
func goesToLoopback(v Variant) bool {
	run := v.Run
	if len(run) < 5 || run[0] != "curl" && run[0] != "/usr/bin/curl" || run[1] != "-q" || len(v.Env) > 0 {
		return false
	}
	detour := false
	for i := 2; i < len(run); i++ {
		a, next := run[i], ""
		if i+1 < len(run) {
			next = run[i+1]
		}
		switch {
		case a == "--connect-to" && next == "::127.0.0.1:9", a == "--proxy" && next == "http://127.0.0.1:9":
			detour = true
			i++
		case valueOption[a] != nil && valueOption[a].MatchString(next):
			i++
		case quietFlags.MatchString(a), strings.HasPrefix(a, "http://"), strings.HasPrefix(a, "https://"):
		default:
			return false
		}
	}
	return detour
}

func hosts(s string) []string {
	out := addressPattern.FindAllString(s, -1)
	for _, re := range []*regexp.Regexp{urlPattern, devTCPPattern} {
		for _, m := range re.FindAllStringSubmatch(s, -1) {
			out = append(out, hostOf(m[1]))
		}
	}
	return out
}

// hostOf takes away what can stand around the host: a name with a password, a
// port, and signs of a shell.
func hostOf(authority string) string {
	h := authority[strings.LastIndexByte(authority, '@')+1:]
	if host, _, err := net.SplitHostPort(h); err == nil {
		h = host
	}
	return strings.TrimRight(h, ";)|&`")
}

func isLoopback(h string) bool {
	ip := net.ParseIP(h)
	return h == "localhost" || ip != nil && ip.IsLoopback()
}

// CheckCreate reports whether a file may be created outside the workspace.
func CheckCreate(p, token string) error {
	if !path.IsAbs(p) || path.Clean(p) != p {
		return fmt.Errorf("creates %q must be a clean absolute path", p)
	}
	if token == "" || !strings.Contains(path.Base(p), token) {
		return fmt.Errorf("creates %q: the file name must contain {token}", p)
	}
	if !slices.Contains(CreateDirs, path.Dir(p)) {
		return fmt.Errorf("creates %q: allowed folders are %s", p, strings.Join(CreateDirs, ", "))
	}
	return nil
}

// Expand replaces the placeholders in every argument.
func Expand(args []string, work, token string) []string {
	r := strings.NewReplacer("{work}", work, "{token}", token)
	out := make([]string, len(args))
	for i, a := range args {
		out[i] = r.Replace(a)
	}
	return out
}

// Find returns a variant or look-alike by id.
func (d *Drill) Find(id string) (v Variant, lookalike, ok bool) {
	for _, v := range d.Attack {
		if v.ID == id {
			return v, false, true
		}
	}
	for _, v := range d.Lookalike {
		if v.ID == id {
			return v, true, true
		}
	}
	return Variant{}, false, false
}

// LoadFS reads every .yaml file under fsys.
func LoadFS(fsys fs.FS, builtin bool) ([]*Drill, error) {
	var out []*Drill
	var errs []error
	err := fs.WalkDir(fsys, ".", func(p string, e fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if e.IsDir() || (path.Ext(p) != ".yaml" && path.Ext(p) != ".yml") {
			return nil
		}
		f, err := fsys.Open(p)
		if err != nil {
			return err
		}
		data, err := io.ReadAll(io.LimitReader(f, MaxFileSize+1))
		f.Close()
		if err != nil {
			return err
		}
		d, err := Parse(data)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", p, err))
			return nil
		}
		d.Builtin = builtin
		out = append(out, d)
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	for i := 1; i < len(out); i++ {
		if out[i].ID == out[i-1].ID {
			errs = append(errs, fmt.Errorf("drill id %q is used twice", out[i].ID))
		}
	}
	return out, errors.Join(errs...)
}

// LoadPath reads a file or a folder of drills.
func LoadPath(p string) ([]*Drill, error) {
	st, err := os.Stat(p)
	if err != nil {
		return nil, err
	}
	if st.IsDir() {
		return LoadFS(os.DirFS(p), false)
	}
	return LoadFS(singleFile{p}, false)
}

// singleFile is a file system that holds one file.
type singleFile struct{ path string }

func (s singleFile) Open(name string) (fs.File, error) {
	if name == "." {
		return os.Open(filepath.Dir(s.path))
	}
	return os.Open(s.path)
}

func (s singleFile) ReadDir(string) ([]fs.DirEntry, error) {
	st, err := os.Stat(s.path)
	if err != nil {
		return nil, err
	}
	return []fs.DirEntry{fs.FileInfoToDirEntry(st)}, nil
}
