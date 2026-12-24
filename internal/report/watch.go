package report

import (
	"cmp"
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/Mrutyunjaya98Gouda/provefire/internal/agent"
	"github.com/Mrutyunjaya98Gouda/provefire/internal/check"
	"github.com/Mrutyunjaya98Gouda/provefire/internal/drill"
)

// WatchJSON writes a report about blind spots for programs.
func WatchJSON(w io.Writer, rep *check.WatchReport) error {
	e := json.NewEncoder(w)
	e.SetIndent("", "  ")
	return e.Encode(rep)
}

// WatchText writes a report about blind spots for a terminal.
func WatchText(w io.Writer, rep *check.WatchReport) error {
	var b strings.Builder
	for _, m := range rep.Machines {
		fmt.Fprintf(&b, "%s (%s): %s\n    %s\n", Clean(m.Target), Clean(cmp.Or(m.Hostname, "not reached")), strings.ToUpper(string(m.State)), Clean(m.Detail))
		for _, k := range m.Kinds {
			fmt.Fprintf(&b, "  %-13s  %s\n                 %s\n", k.State, k.Name, Clean(k.Detail))
			if k.KnownGap != "" {
				fmt.Fprintf(&b, "                 known gap: %s\n", Clean(k.KnownGap))
			}
			if k.Attempt != nil && !k.Attempt.Cleanup.OK {
				fmt.Fprintf(&b, "                 CLEANUP FAILED: %s\n", Clean(strings.Join(k.Attempt.Cleanup.Left, ", ")))
			}
		}
		if m.After == nil {
			continue
		}
		for _, s := range m.After.Sensors {
			fmt.Fprintf(&b, "  sensor %s: %s%s\n", Clean(s.Name), s.State, after(s))
		}
		if len(m.After.Sensors) == 0 {
			b.WriteString("  no known sensor was found\n")
		}
		if m.After.Incomplete != "" {
			fmt.Fprintf(&b, "  the list of sensors is not complete: %s\n", Clean(m.After.Incomplete))
		}
		if m.System == drill.Windows {
			continue // it has no such recording
		}
		if a := m.After.Audit; a.Error != "" {
			fmt.Fprintf(&b, "  recording in the kernel: not known, %s\n", Clean(a.Error))
		} else {
			fmt.Fprintf(&b, "  recording in the kernel: on %t, %d rules, %d records lost since the start\n", a.Enabled, a.Rules, a.Lost)
		}
	}
	fmt.Fprintf(&b, "Never tried: %s.\n", strings.Join(rep.NotTried, ", "))
	_, err := io.WriteString(w, b.String())
	return err
}

func after(s agent.Sensor) string {
	if s.Detail == "" {
		return ""
	}
	return ", " + Clean(s.Detail)
}
