// Package report writes the result of a run in several forms. Text from
// machines, rules and drills is not trusted and is escaped in each of them.
package report

import (
	"cmp"
	_ "embed"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"html/template"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/Mrutyunjaya98Gouda/provefire/internal/check"
	"github.com/Mrutyunjaya98Gouda/provefire/internal/siem"
)

// Formats maps a name to its writer.
var Formats = map[string]func(io.Writer, *check.Report) error{
	"text": Text, "json": JSON, "junit": JUnit, "markdown": Markdown, "html": HTML, "navigator": Navigator,
}

// Hidden reports whether a person would not see a character. Some count as
// letters or marks, although they are drawn as nothing.
func Hidden(r rune) bool {
	return !unicode.IsPrint(r) || strings.ContainsRune("\u034f\u115f\u1160\u17b4\u17b5\u2800\u3164\uffa0", r) ||
		r >= 0x180b && r <= 0x180f || r >= 0xfe00 && r <= 0xfe0f || r >= 0xe0000 && r <= 0xe0fff
}

// Clean removes control characters, which could rewrite a terminal, and others
// that nobody sees.
func Clean(s string) string {
	return strings.Map(func(r rune) rune {
		if r == '\n' || r == '\t' {
			return ' '
		}
		if Hidden(r) {
			return '\uFFFD'
		}
		return r
	}, s)
}

// Reason explains one result in a sentence.
func Reason(r check.Result) string {
	var parts []string
	if d := r.Diagnosis; d != nil && r.Status != check.StatusDetected {
		if d.Cause != "" {
			parts = append(parts, "broken at \""+string(d.Cause)+"\": "+r.Chain[d.Cause].Detail)
		} else if f := r.Chain[check.Alerted]; f.Detail != "" {
			parts = append(parts, f.Detail)
		}
		if d.Cause == check.Alerted {
			if m := r.Chain[check.Matched]; m.State == check.OK && len(d.Suspects) == 0 {
				parts = append(parts, "the rule does match when tested, so look at its schedule, suppression and lookback")
			}
		}
		if (d.Cause == check.Matched || d.Cause == check.Parsed) && len(r.Programs) > 0 {
			parts = append(parts, "programs that really started: "+strings.Join(r.Programs, ", "))
		}
		if f := r.Chain[check.Ran]; r.Status == check.StatusMissed && d.Cause != check.Ran && f.Detail != "" {
			parts = append(parts, f.Detail)
		}
		if len(d.Suspects) > 0 {
			why := "it could also be " + steps(d.Suspects) + ", which could not be checked"
			for _, s := range d.Suspects {
				if f := r.Chain[s]; f.Detail != "" {
					why += " (" + f.Detail + ")"
					break
				}
			}
			parts = append(parts, why)
		}
		if len(d.Also) > 0 {
			parts = append(parts, "also broken: "+steps(d.Also))
		}
	}
	if r.Seconds != nil && r.Status == check.StatusDetected {
		parts = append(parts, fmt.Sprintf("after %.0f s", *r.Seconds))
	}
	if r.Note != "" {
		parts = append(parts, r.Note)
	}
	for _, f := range r.Fixes {
		word := "a proposal, not tested: "
		if f.Tested {
			word = "a change that worked when it was tested: "
		}
		parts = append(parts, word+strings.TrimSuffix(f.Title, "."))
	}
	if r.KnownGap != "" {
		parts = append(parts, "known gap: "+r.KnownGap)
	}
	if r.Attempt != nil && !r.Attempt.Cleanup.OK {
		parts = append(parts, "CLEANUP FAILED: "+strings.Join(r.Attempt.Cleanup.Left, ", "))
	}
	return Clean(strings.Join(parts, "; "))
}

// Effects says what a proposed change would do besides its purpose.
func Effects(f siem.Fix) []string {
	var out []string
	if len(f.Wrong) > 0 {
		out = append(out, "Careful: it would also raise an alarm for these everyday actions: "+strings.Join(f.Wrong, ", "))
	}
	if len(f.Quiet) > 0 {
		out = append(out, "It stays quiet for these everyday actions: "+strings.Join(f.Quiet, ", "))
	}
	if f.Extra != nil {
		n := strconv.Itoa(*f.Extra)
		if f.Many {
			n += " or more"
		}
		out = append(out, "In the last 24 hours it would have raised "+n+" more alarms, with those of this test")
	}
	if f.Note != "" {
		out = append(out, "Note: "+f.Note)
	}
	return out
}

func steps(s []check.Step) string {
	var out []string
	for _, x := range s {
		out = append(out, string(x))
	}
	return strings.Join(out, ", ")
}

// Counts holds the number of results for each status.
func Counts(rep *check.Report) map[check.Status]int {
	n := map[check.Status]int{}
	for _, r := range rep.Results {
		n[r.Status]++
	}
	return n
}

func summary(rep *check.Report) string {
	n := Counts(rep)
	attacks := n[check.StatusDetected] + n[check.StatusMissed]
	quiet := n[check.StatusQuiet] + n[check.StatusFalseAlarm]
	return fmt.Sprintf("%d of %d attack variants raised the expected alert. %d of %d look-alikes stayed quiet. %d without an answer.",
		n[check.StatusDetected], attacks, n[check.StatusQuiet], quiet, n[check.StatusInconclusive])
}

// Text writes the report for a terminal.
func Text(w io.Writer, rep *check.Report) error {
	var b strings.Builder
	for _, h := range rep.Hosts {
		fmt.Fprintf(&b, "%s (%s)", Clean(h.Target), Clean(cmp.Or(h.Hostname, "not reached")))
		if h.ClockAhead != "" {
			fmt.Fprintf(&b, ", its clock is off by %s", h.ClockAhead)
		}
		if h.Error != "" {
			fmt.Fprintf(&b, ": %s", Clean(h.Error))
		}
		b.WriteByte('\n')
	}
	for _, r := range rep.Results {
		fmt.Fprintf(&b, "  %-12s  %s %s/%s, rule %s\n", r.Status, Clean(r.Target), Clean(r.Drill), Clean(r.Variant), Clean(r.Rule))
		if why := Reason(r); why != "" {
			fmt.Fprintf(&b, "                %s\n", why)
		}
		for _, f := range r.Fixes {
			for _, l := range strings.Split(f.After, "\n") {
				if l != "" {
					fmt.Fprintf(&b, "                | %s\n", Clean(l))
				}
			}
			for _, x := range Effects(f) {
				fmt.Fprintf(&b, "                  %s\n", Clean(x))
			}
		}
	}
	fmt.Fprintf(&b, "\n%s\n", summary(rep))
	_, err := io.WriteString(w, b.String())
	return err
}

// JSON writes everything.
func JSON(w io.Writer, rep *check.Report) error {
	e := json.NewEncoder(w)
	e.SetIndent("", "  ")
	return e.Encode(rep)
}

type junitCase struct {
	Class   string     `xml:"classname,attr"`
	Name    string     `xml:"name,attr"`
	Time    string     `xml:"time,attr"`
	Failure *junitText `xml:"failure,omitempty"`
	Error   *junitText `xml:"error,omitempty"`
	Skipped *junitText `xml:"skipped,omitempty"`
}

type junitText struct {
	Message string `xml:"message,attr"`
}

// JUnit writes the form that build servers read.
func JUnit(w io.Writer, rep *check.Report) error {
	type suite struct {
		XMLName  xml.Name    `xml:"testsuite"`
		Name     string      `xml:"name,attr"`
		Tests    int         `xml:"tests,attr"`
		Failures int         `xml:"failures,attr"`
		Errors   int         `xml:"errors,attr"`
		Skipped  int         `xml:"skipped,attr"`
		Time     string      `xml:"time,attr"`
		Stamp    string      `xml:"timestamp,attr"`
		Cases    []junitCase `xml:"testcase"`
	}
	s := suite{Name: "provefire", Tests: len(rep.Results), Stamp: rep.Started.Format("2006-01-02T15:04:05"),
		Time: fmt.Sprintf("%.3f", rep.Finished.Sub(rep.Started).Seconds())}
	for _, r := range rep.Results {
		c := junitCase{Class: Clean(r.Target + "." + r.Drill), Name: Clean(r.Variant + " (" + r.Rule + ")"), Time: "0"}
		if r.Seconds != nil {
			c.Time = fmt.Sprintf("%.3f", max(*r.Seconds, 0))
		}
		text := &junitText{string(r.Status) + ": " + Reason(r)}
		switch {
		case r.Attempt != nil && !r.Attempt.Cleanup.OK, r.Status == check.StatusInconclusive:
			c.Error = text
			s.Errors++
		case r.KnownGap != "":
			c.Skipped = text
			s.Skipped++
		case r.Status == check.StatusMissed, r.Status == check.StatusFalseAlarm:
			c.Failure = text
			s.Failures++
		}
		s.Cases = append(s.Cases, c)
	}
	if _, err := io.WriteString(w, xml.Header); err != nil {
		return err
	}
	e := xml.NewEncoder(w)
	e.Indent("", "  ")
	if err := e.Encode(s); err != nil {
		return err
	}
	_, err := io.WriteString(w, "\n")
	return err
}

var mdEscape = strings.NewReplacer(`\`, `\\`, "|", `\|`, "<", "&lt;", ">", "&gt;", "&", "&amp;", "[", `\[`, "]", `\]`,
	"*", `\*`, "_", `\_`, "`", "\\`", "@", "@\u200b", "#", `\#`, "!", `\!`)

// Markdown writes a table for a pull request or a wiki.
func Markdown(w io.Writer, rep *check.Report) error {
	var b strings.Builder
	fmt.Fprintf(&b, "%s\n\n| Result | Machine | Attempt | Rule | Why |\n|---|---|---|---|---|\n", summary(rep))
	for _, r := range rep.Results {
		cells := []string{string(r.Status), r.Target, r.Drill + "/" + r.Variant, r.Rule, Reason(r)}
		for i := range cells {
			cells[i] = mdEscape.Replace(Clean(cells[i]))
		}
		fmt.Fprintf(&b, "| %s |\n", strings.Join(cells, " | "))
	}
	_, err := io.WriteString(w, b.String())
	return err
}

//go:embed report.html
var page string

var pageTemplate = template.Must(template.New("report").Funcs(template.FuncMap{
	"reason": Reason, "clean": Clean, "effects": Effects,
	"lines": func(s string) string {
		l := strings.Split(s, "\n")
		for i := range l {
			l[i] = Clean(l[i])
		}
		return strings.Join(l, "\n")
	},
	"state": func(r check.Result, s check.Step) check.Finding {
		if f, ok := r.Chain[s]; ok {
			return f
		}
		return check.Finding{State: check.Unknown}
	},
	"day": func(t time.Time) string { return t.Format("2 January 2006, 15:04 UTC") },
}).Parse(page))

// HTML writes one page that needs no network and runs no script.
func HTML(w io.Writer, rep *check.Report) error {
	return pageTemplate.Execute(w, map[string]any{"Report": rep, "Summary": summary(rep), "Chain": check.Chain})
}

// Navigator writes a layer for MITRE's ATT&CK Navigator. The score is the share
// of variants that raised the expected alert.
func Navigator(w io.Writer, rep *check.Report) error {
	type tally struct{ hit, all int }
	by := map[string]*tally{}
	for _, r := range rep.Results {
		if r.Status != check.StatusDetected && r.Status != check.StatusMissed {
			continue
		}
		for _, t := range r.Techniques {
			if by[t] == nil {
				by[t] = &tally{}
			}
			by[t].all++
			if r.Status == check.StatusDetected {
				by[t].hit++
			}
		}
	}
	type technique struct {
		ID      string `json:"techniqueID"`
		Score   int    `json:"score"`
		Comment string `json:"comment"`
	}
	list := []technique{}
	for id, t := range by {
		list = append(list, technique{id, 100 * t.hit / t.all, fmt.Sprintf("%d of %d variants detected", t.hit, t.all)})
	}
	slices.SortFunc(list, func(a, b technique) int { return cmp.Compare(a.ID, b.ID) })
	e := json.NewEncoder(w)
	e.SetIndent("", "  ")
	return e.Encode(map[string]any{
		"name": "ProveFire " + rep.Started.Format(time.DateOnly), "domain": "enterprise-attack",
		"versions":    map[string]string{"layer": "4.5"},
		"description": "Tested techniques only. A technique without a colour was not tested.",
		"gradient":    map[string]any{"colors": []string{"#d55e00", "#f0e442", "#0072b2"}, "minValue": 0, "maxValue": 100},
		"techniques":  list,
	})
}

// Diff compares two runs. worse is true if something that worked no longer does.
func Diff(w io.Writer, before, after *check.Report) (worse bool, err error) {
	key := func(r check.Result) string {
		return r.Target + " " + r.Drill + "/" + r.Variant + ", rule " + r.Rule
	}
	good := func(s check.Status) bool { return s == check.StatusDetected || s == check.StatusQuiet }
	was := map[string]check.Result{}
	for _, r := range before.Results {
		was[key(r)] = r
	}
	var b strings.Builder
	for _, r := range after.Results {
		k := key(r)
		old, known := was[k]
		delete(was, k)
		switch {
		case !known:
			fmt.Fprintf(&b, "new      %s: %s\n", Clean(k), Clean(string(r.Status)))
		case old.Status != r.Status:
			word := "changed"
			if good(old.Status) {
				word, worse = "WORSE  ", true
			} else if good(r.Status) {
				word = "better "
			}
			fmt.Fprintf(&b, "%s  %s: %s, was %s. %s\n", word, Clean(k), Clean(string(r.Status)), Clean(string(old.Status)), Reason(r))
		}
	}
	for _, k := range slices.Sorted(func(yield func(string) bool) {
		for k := range was {
			if !yield(k) {
				return
			}
		}
	}) {
		// A check that disappears would otherwise look like a clean result.
		if good(was[k].Status) {
			worse = true
		}
		fmt.Fprintf(&b, "gone     %s: was %s\n", Clean(k), Clean(string(was[k].Status)))
	}
	if b.Len() == 0 {
		b.WriteString("no change\n")
	}
	_, err = io.WriteString(w, b.String())
	return worse, err
}

// WriteFile replaces a file only when the new one is complete. A report names
// weak spots, so only its owner can read it.
func WriteFile(path string, write func(io.Writer) error) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".provefire-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	err = errors.Join(write(f), f.Sync(), f.Close())
	if err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}
