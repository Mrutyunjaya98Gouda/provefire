package daily

import (
	"encoding/xml"
	"errors"
	"os/exec"
	"regexp"
	"strings"
	"unicode/utf16"
)

const taskName = "ProveFire daily check"

const taskNote = "It only runs while you are signed in to Windows."

// Set plans the check for each day with the Windows task scheduler, for this
// account and without its password.
func Set(program, suite, at string) error {
	if err := checkPlan(at, program, suite); err != nil {
		return err
	}
	line := `"` + program + `" daily "` + suite + `"`
	if len(line) > 261 {
		return errors.New("the paths of ProveFire and its settings are too long for a planned task")
	}
	_, err := command("schtasks", "/Create", "/F", "/TN", taskName, "/TR", line, "/SC", "DAILY", "/ST", at)
	return err
}

// Off takes the plan back.
func Off() error {
	if p, err := Look(); err == nil && p.At == "" {
		return nil
	}
	_, err := command("schtasks", "/Delete", "/F", "/TN", taskName)
	return err
}

var suiteArgument = regexp.MustCompile(`^daily "(.*)"$`)

// Look says what is planned now.
func Look() (Plan, error) {
	b, err := exec.Command("schtasks", "/Query", "/XML", "/TN", taskName).Output()
	if err != nil {
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			return Plan{}, nil // there is no such task
		}
		return Plan{}, err
	}
	return readTask(b)
}

func readTask(b []byte) (Plan, error) {
	text := string(b)
	if len(b) > 1 && b[0] == 0xff && b[1] == 0xfe {
		var u []uint16
		for i := 2; i+1 < len(b); i += 2 {
			u = append(u, uint16(b[i])|uint16(b[i+1])<<8)
		}
		text = string(utf16.Decode(u))
	}
	if i := strings.Index(text, "?>"); i >= 0 {
		text = text[i+2:] // the header can name another encoding than the output has
	}
	var t struct {
		Start    string `xml:"Triggers>CalendarTrigger>StartBoundary"`
		Enabled  string `xml:"Settings>Enabled"`
		Argument string `xml:"Actions>Exec>Arguments"`
	}
	if err := xml.Unmarshal([]byte(text), &t); err != nil {
		return Plan{}, err
	}
	_, clockPart, _ := strings.Cut(t.Start, "T")
	m := suiteArgument.FindStringSubmatch(t.Argument)
	if len(clockPart) < 5 || m == nil {
		return Plan{}, errors.New("the planned task was changed by hand, so ProveFire does not understand it")
	}
	p := Plan{On: t.Enabled != "false", At: clockPart[:5], Suite: m[1], Note: taskNote}
	if !p.On {
		p.Note = "The planned task is switched off in Windows."
	}
	return p, nil
}
