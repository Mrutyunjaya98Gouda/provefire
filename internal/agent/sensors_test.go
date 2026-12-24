//go:build linux

package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"runtime"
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
		"one of two is paused":        {procs: p("a", "falco!", "falco"), id: "falco", want: SensorPaused},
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
		"systemd says it runs":        {units: map[string]unit{"falcon-sensor.service": {"loaded", "active", "enabled"}}, id: "falcon-sensor", want: SensorUnknown, says: "not found"},
		"static, and it runs":         {units: map[string]unit{"mdatp.service": {"loaded", "active", "static"}}, id: "mdatp", want: SensorUnknown},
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
		{Audit{Error: "x"}, SensorRunning, "not known whether it gets records: x"},
		{Audit{Enabled: true, Reader: 8, Rules: 3}, SensorStopped, "another program"},
	} {
		s := []Sensor{{ID: "auditd", State: SensorRunning}, {ID: "falco", State: SensorRunning}}
		withAudit(s, c.a, []process{{pid: 9, name: "auditd"}, {pid: 8, name: "auditbeat"}})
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

// A program that a debugger holds does nothing either.
func TestSeesAProgramHeldByADebugger(t *testing.T) {
	path := t.TempDir() + "/pf-held-sensor"
	if err := copyFile("/bin/sleep", path); err != nil {
		t.Fatal(err)
	}
	runtime.LockOSThread() // only the thread that started it may let it go
	defer runtime.UnlockOSThread()
	cmd := exec.Command(path, "60")
	cmd.SysProcAttr = &syscall.SysProcAttr{Ptrace: true}
	if err := cmd.Start(); err != nil {
		t.Skip("this machine does not allow it: ", err)
	}
	defer func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }()
	for range 100 {
		for _, s := range LookAtSensors(context.Background(), []string{"pf-held-sensor"}).Sensors {
			if s.ID == "pf-held-sensor" && s.State == SensorPaused {
				return
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Error("it was not noticed")
}

// If systemd does not answer, a service that should run could be missing.
func TestSystemdWithoutAnAnswer(t *testing.T) {
	for name, script := range map[string]string{"fails": "exit 1", "says nothing": "exit 0", "says something else": "echo hello"} {
		p := t.TempDir() + "/systemctl"
		if err := os.WriteFile(p, []byte("#!/bin/sh\n"+script+"\n"), 0o700); err != nil {
			t.Fatal(err)
		}
		if u, err := askSystemd(context.Background(), p, nil); err == nil {
			t.Errorf("%s: %v", name, u)
		}
	}
}

// With hidepid=1, the numbers of all programs can be seen, but nothing else.
func TestHiddenPrograms(t *testing.T) {
	if os.Getenv("PF_HIDDEN") != "" {
		s := LookAtSensors(context.Background(), []string{"no-such-sensor"})
		_ = json.NewEncoder(os.Stdout).Encode(s)
		os.Exit(0)
	}
	if os.Getuid() != 0 {
		t.Skip("needs root")
	}
	exe := t.TempDir() + "/agent.test"
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if err := copyFile(self, exe); err != nil {
		t.Fatal(err)
	}
	for _, option := range []string{"1", "2"} {
		script := `mount -t proc -o hidepid=` + option + ` proc /proc && cp "$1" /dev/shm/pf-hidden.test && chmod 755 /dev/shm/pf-hidden.test && setpriv --reuid=65534 --regid=65534 --clear-groups env PF_HIDDEN=1 /dev/shm/pf-hidden.test -test.run '^TestHiddenPrograms$'; rm -f /dev/shm/pf-hidden.test`
		out, err := exec.Command("unshare", "--mount", "--pid", "--fork", "sh", "-c", script, "sh", exe).Output()
		if err != nil {
			t.Skip("this machine does not allow it: ", err)
		}
		var s Sensors
		if err := json.Unmarshal(out, &s); err != nil {
			t.Fatalf("%v: %s", err, out)
		}
		if last := s.Sensors[len(s.Sensors)-1]; s.Incomplete == "" || last.State != SensorUnknown {
			t.Errorf("hidepid=%s: %+v", option, s)
		}
	}
}
