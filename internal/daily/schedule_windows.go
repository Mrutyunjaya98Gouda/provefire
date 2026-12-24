package daily

import (
	"encoding/xml"
	"errors"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"unicode/utf16"

	"github.com/Mrutyunjaya98Gouda/provefire/internal/agent"
)

// A program of the same name in another folder must not be started.
func schtasks() string { return agent.SystemProgram("schtasks.exe") }

const taskName = "ProveFire daily check"

const taskNote = "It only runs while you are signed in to Windows."

// Set plans the check for each day with the Windows task scheduler, for this
// account and without its password.
func Set(program, suite, at string) error {
	if err := checkPlan(at, program, suite); err != nil {
		return err
	}
	f, err := os.CreateTemp("", "provefire-task-*.xml")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(taskFile(program, suite, at))
	if err = errors.Join(err, f.Close()); err != nil {
		return err
	}
	_, err = command(schtasks(), "/Create", "/F", "/TN", taskName, "/XML", f.Name())
	return err
}

// taskFile describes the task. The usual settings of Windows would leave a check
// out on a laptop without its charger, and one that was missed.
func taskFile(program, suite, at string) []byte {
	escape := func(s string) string {
		var b strings.Builder
		_ = xml.EscapeText(&b, []byte(s)) // a Builder takes everything
		return b.String()
	}
	text := `<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <Triggers><CalendarTrigger><StartBoundary>2026-01-01T` + at + `:00</StartBoundary><Enabled>true</Enabled><ScheduleByDay><DaysInterval>1</DaysInterval></ScheduleByDay></CalendarTrigger></Triggers>
  <Principals><Principal id="Author"><LogonType>InteractiveToken</LogonType><RunLevel>LeastPrivilege</RunLevel></Principal></Principals>
  <Settings><MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy><DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries><StopIfGoingOnBatteries>false</StopIfGoingOnBatteries><StartWhenAvailable>true</StartWhenAvailable><Enabled>true</Enabled><ExecutionTimeLimit>PT8H</ExecutionTimeLimit></Settings>
  <Actions Context="Author"><Exec><Command>` + escape(`"`+program+`"`) + `</Command><Arguments>` + escape(`daily "`+suite+`"`) + `</Arguments></Exec></Actions>
</Task>`
	out := []byte{0xff, 0xfe}
	for _, u := range utf16.Encode([]rune(text)) {
		out = append(out, byte(u), byte(u>>8))
	}
	return out
}

// Off takes the plan back.
func Off() error {
	if p, err := Look(); err == nil && p.At == "" {
		return nil
	}
	_, err := command(schtasks(), "/Delete", "/F", "/TN", taskName)
	return err
}

var suiteArgument = regexp.MustCompile(`^daily "(.*)"$`)

// Look says what is planned now.
func Look() (Plan, error) {
	b, err := exec.Command(schtasks(), "/Query", "/XML", "/TN", taskName).Output()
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
	// Names outside the English alphabet come in an old encoding of the console.
	text = strings.ToValidUTF8(text, "?")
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
