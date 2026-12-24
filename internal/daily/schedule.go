package daily

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"unicode"
)

// Plan is when the computer starts the daily check by itself.
type Plan struct {
	// On is set if the start is planned. At is the time of the day, such as
	// 07:00, by the clock of this computer.
	On bool   `json:"on"`
	At string `json:"at,omitempty"`
	// Suite is the file that is checked.
	Suite string `json:"suite,omitempty"`
	// Note says what limits it, for example that somebody must be signed in.
	Note string `json:"note,omitempty"`
}

// Planner plans the start on this computer.
type Planner struct {
	Set  func(program, suite, at string) error
	Off  func() error
	Look func() (Plan, error)
}

// System is the planner of the operating system.
var System = Planner{Set, Off, Look}

// ErrNoPlan means that ProveFire cannot plan a start on this system.
var ErrNoPlan = errors.New("ProveFire cannot plan a daily start on this system by itself")

var clock = regexp.MustCompile(`^([01][0-9]|2[0-3]):[0-5][0-9]$`)

const unitName = "provefire-daily"

func checkPlan(at string, paths ...string) error {
	if !clock.MatchString(at) {
		return fmt.Errorf("%q is not a time such as 07:00", at)
	}
	for _, p := range paths {
		if strings.ContainsFunc(p, unicode.IsControl) || strings.Contains(p, `"`) {
			return fmt.Errorf("the path %q cannot be used in a plan", p)
		}
	}
	return nil
}

// IsFor tells whether the plan checks this suite, whatever way leads to the file.
func (p Plan) IsFor(suite string) bool {
	if p.Suite == suite {
		return true
	}
	a, err1 := os.Stat(p.Suite)
	b, err2 := os.Stat(suite)
	return err1 == nil && err2 == nil && os.SameFile(a, b)
}

// CronLine is for systems on which ProveFire cannot plan the start itself.
func CronLine(program, suite, at string) string {
	quote := func(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }
	// Cron reads % as the end of a line.
	return strings.ReplaceAll(fmt.Sprintf("%s %s * * * %s daily %s", at[3:], at[:2], quote(program), quote(suite)), "%", `\%`)
}

func command(name string, args ...string) (string, error) {
	out, err := exec.Command(name, args...).CombinedOutput()
	text := strings.TrimSpace(string(out))
	if err != nil {
		return text, fmt.Errorf("%s %s: %w: %.300s", name, strings.Join(args, " "), err, text)
	}
	return text, nil
}
