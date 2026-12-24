// Package history keeps the results of earlier runs as files, and says what
// they show together: since when an alarm works or does not, and which known
// methods of attack are covered.
package history

import (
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

	"github.com/Mrutyunjaya98Gouda/provefire/internal/check"
	"github.com/Mrutyunjaya98Gouda/provefire/internal/report"
)

// Folder holds the suite. The results are in folders next to it.
type Folder string

func (f Folder) runs() string  { return filepath.Join(string(f), "results") }
func (f Folder) looks() string { return filepath.Join(string(f), "blind-spots") }

// stampLayout is how a result is named: after the time of its start.
const stampLayout = "20060102T150405Z"

var namePattern = regexp.MustCompile(`^[0-9]{8}T[0-9]{6}Z(-[0-9]{1,3})?$`)

// Time reads the time from the name of a result.
func Time(name string) time.Time {
	t, _ := time.Parse(stampLayout, name[:min(len(name), len(stampLayout))])
	return t
}

// Save writes a new result and returns its name.
func (f Folder) Save(rep *check.Report) (string, error) {
	return save(f.runs(), rep.Started, func(w io.Writer) error { return report.JSON(w, rep) })
}

// SaveLook writes a new result about blind spots and returns its name.
func (f Folder) SaveLook(rep *check.WatchReport) (string, error) {
	return save(f.looks(), rep.Started, func(w io.Writer) error { return report.WatchJSON(w, rep) })
}

func save(folder string, started time.Time, write func(io.Writer) error) (string, error) {
	if err := os.MkdirAll(folder, 0o700); err != nil {
		return "", err
	}
	base := started.UTC().Format(stampLayout)
	name := base
	for i := 2; ; i++ {
		if _, err := os.Lstat(filepath.Join(folder, name+".json")); errors.Is(err, fs.ErrNotExist) {
			break
		}
		if i > 999 {
			return "", errors.New("there are too many results of the same second")
		}
		name = fmt.Sprintf("%s-%d", base, i)
	}
	return name, report.WriteFile(filepath.Join(folder, name+".json"), write)
}

// Read returns the result with this name.
func (f Folder) Read(name string) (*check.Report, error) {
	var rep check.Report
	if err := read(f.runs(), name, &rep); err != nil {
		return nil, err
	}
	if rep.Schema != 1 {
		return nil, fmt.Errorf("the result %s is not from this version", name)
	}
	return &rep, nil
}

// ReadLook returns the result about blind spots with this name.
func (f Folder) ReadLook(name string) (*check.WatchReport, error) {
	var rep check.WatchReport
	if err := read(f.looks(), name, &rep); err != nil {
		return nil, err
	}
	if rep.Schema != check.WatchSchema {
		return nil, fmt.Errorf("the result %s is not from this version", name)
	}
	return &rep, nil
}

func read(folder, name string, into any) error {
	if !namePattern.MatchString(name) {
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

// Names lists the results, newest first.
func (f Folder) Names() ([]string, error) { return names(f.runs()) }

// Looks lists the results about blind spots, newest first.
func (f Folder) Looks() ([]string, error) { return names(f.looks()) }

func names(folder string) ([]string, error) {
	entries, err := os.ReadDir(folder)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	var out []string
	for _, e := range entries {
		if n, ok := strings.CutSuffix(e.Name(), ".json"); ok && namePattern.MatchString(n) {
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
