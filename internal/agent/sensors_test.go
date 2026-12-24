//go:build linux

package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestFindSensors(t *testing.T) {
	p := func(group string, names ...string) (out []process) {
		for _, n := range names {
			out = append(out, process{name: short(strings.TrimSuffix(n, "!")), group: group, paused: strings.HasSuffix(n, "!")})
		}
		return
	}
	wazuh := []string{"wazuh-agentd", "wazuh-logcollector", "wazuh-syscheckd"}
	for name, c := range map[string]struct {
		procs    []process
		units    map[string]unit
		expected []string
		hidden   bool
		id       string
		want     SensorState // empty: it is not listed
		says     string
	}{
		"nothing there":               {id: "auditd"},
		"runs":                        {procs: p("a", "auditd"), id: "auditd", want: SensorRunning},
		"paused":                      {procs: p("a", "auditd!"), id: "auditd", want: SensorPaused},
		"one of two is not paused":    {procs: p("a", "falco!", "falco"), id: "falco", want: SensorRunning},
		"a part is missing":           {procs: p("a", wazuh[0], wazuh[2]), id: "wazuh-agent", want: SensorStopped, says: "wazuh-logcollector"},
		"a part is paused":            {procs: p("a", wazuh[0], wazuh[1]+"!", wazuh[2]), id: "wazuh-agent", want: SensorPaused, says: "wazuh-logcollector"},
		"the manager is not an agent": {procs: p("m", "wazuh-logcollector", "wazuh-syscheckd", "wazuh-analysisd"), id: "wazuh-agent"},
		"manager and agent":           {procs: append(p("m", "wazuh-logcollector", "wazuh-analysisd"), p("a", wazuh...)...), id: "wazuh-agent", want: SensorRunning},
		"one good, one broken copy":   {procs: append(p("x", wazuh...), p("y", wazuh[0])...), id: "wazuh-agent", want: SensorStopped},
		"expected and missing":        {expected: []string{"auditd"}, id: "auditd", want: SensorStopped, says: "settings expect it"},
		"expected, unknown to us":     {procs: p("a", "my-very-long-sensor-name"), expected: []string{"my-very-long-sensor-name"}, id: "my-very-long-sensor-name", want: SensorRunning},
		"expected, but hidden":        {expected: []string{"auditd"}, hidden: true, id: "auditd", want: SensorUnknown},
		"enabled and failed":          {units: map[string]unit{"auditd.service": {"loaded", "failed", "enabled"}}, id: "auditd", want: SensorStopped, says: "failed"},
		"enabled, but hidden":         {units: map[string]unit{"auditd.service": {"loaded", "failed", "enabled"}}, hidden: true, id: "auditd", want: SensorUnknown},
		"switched off":                {units: map[string]unit{"auditd.service": {"loaded", "inactive", "disabled"}}, id: "auditd", want: SensorOff},
		"masked":                      {units: map[string]unit{"auditd.service": {"masked", "inactive", "masked"}}, id: "auditd", want: SensorOff, says: "masked"},
		"switched off, but expected":  {units: map[string]unit{"auditd.service": {"loaded", "inactive", "disabled"}}, expected: []string{"auditd"}, id: "auditd", want: SensorStopped, says: "does not start by itself"},
		"not installed":               {units: map[string]unit{"auditd.service": {"not-found", "inactive", ""}}, id: "auditd"},
	} {
		var got Sensor
		for _, s := range findSensors(c.procs, c.units, c.expected, !c.hidden) {
			if s.ID == c.id {
				got = s
			}
		}
		if got.State != c.want || !strings.Contains(got.Detail, c.says) {
			t.Errorf("%s: %+v, want %q", name, got, c.want)
		}
	}
}

func TestAuditdWithoutRecords(t *testing.T) {
	for _, c := range []struct {
		a    Audit
		want SensorState
		says string
	}{
		{Audit{Enabled: true, Reader: 9, Rules: 3}, SensorRunning, ""},
		{Audit{Enabled: true, Reader: 9}, SensorRunning, "no rules"},
		{Audit{Reader: 9, Rules: 3}, SensorStopped, "switched off"},
		{Audit{Enabled: true, Rules: 3}, SensorStopped, "no records"},
		{Audit{Error: "x"}, SensorRunning, ""},
	} {
		s := []Sensor{{ID: "auditd", State: SensorRunning}, {ID: "falco", State: SensorRunning}}
		withAudit(s, c.a)
		if s[0].State != c.want || !strings.Contains(s[0].Detail, c.says) || (c.says == "") != (s[0].Detail == "") || s[1].State != SensorRunning {
			t.Errorf("%+v: %+v", c.a, s)
		}
	}
}

func TestParseUnits(t *testing.T) {
	u := parseUnits("Id=a.service\nLoadState=loaded\nActiveState=active\nUnitFileState=enabled\n\nLoadState=x\n\nId=b.service\nLoadState=not-found\n")
	if len(u) != 2 || u["a.service"] != (unit{"loaded", "active", "enabled"}) || u["b.service"].load != "not-found" {
		t.Errorf("%+v", u)
	}
}

// A real program is found, noticed when it is paused, and noticed when it is gone.
func TestSeesARealProgramStop(t *testing.T) {
	name := "pf-test-sensor"
	path := t.TempDir() + "/" + name
	if err := copyFile("/bin/sleep", path); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(path, "60")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	state := func() SensorState {
		for _, s := range LookAtSensors(context.Background(), []string{name}).Sensors {
			if s.ID == name {
				return s.State
			}
		}
		return ""
	}
	wait := func(want SensorState) {
		t.Helper()
		for range 100 {
			if state() == want {
				return
			}
			time.Sleep(20 * time.Millisecond)
		}
		t.Errorf("%s, want %s", state(), want)
	}
	wait(SensorRunning)
	_ = cmd.Process.Signal(syscall.SIGSTOP)
	wait(SensorPaused)
	_ = cmd.Process.Kill()
	_ = cmd.Wait()
	wait(SensorStopped)
}

// The kernel answers root and refuses others. Both must be said.
func TestKernelAudit(t *testing.T) {
	a := kernelAudit()
	if os.Getuid() != 0 && a.Error == "" {
		t.Errorf("without rights: %+v", a)
	}
	if a.Error != "" && (a.Enabled || a.Rules != 0) {
		t.Errorf("an error with an answer: %+v", a)
	}
}

func TestServeSensors(t *testing.T) {
	var out bytes.Buffer
	in := strings.NewReader(`{"sensors":{"names":["nothing-like-this"]}}` + "\n")
	pr := &slowEnd{Reader: in}
	if err := Serve(context.Background(), pr, &out, Options{Root: root(t)}); err != nil {
		t.Fatal(err)
	}
	d := json.NewDecoder(&out)
	var h Hello
	var r Reply
	if err := d.Decode(&h); err != nil {
		t.Fatal(err)
	}
	if err := d.Decode(&r); err != nil || r.Sensors == nil {
		t.Fatalf("%v %+v", err, r)
	}
	if s := r.Sensors.Sensors[len(r.Sensors.Sensors)-1]; s.ID != "nothing-like-this" || s.State == SensorRunning {
		t.Errorf("%+v", s)
	}
}

// slowEnd holds the end of the input back, because the end stops the agent.
type slowEnd struct{ *strings.Reader }

func (s *slowEnd) Read(p []byte) (int, error) {
	if s.Len() == 0 {
		time.Sleep(2 * time.Second)
	}
	return s.Reader.Read(p)
}
