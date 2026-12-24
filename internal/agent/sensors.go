package agent

import (
	"slices"
	"strings"
	"time"
)

// SensorState is what can be seen of a security program from outside.
type SensorState string

const (
	SensorRunning SensorState = "running"
	// SensorStopped is one that should run and does not, or that runs and cannot
	// work.
	SensorStopped SensorState = "stopped"
	// SensorPaused exists but gets no time from the kernel.
	SensorPaused SensorState = "paused"
	// SensorOff is installed and switched off. That can be on purpose.
	SensorOff     SensorState = "off"
	SensorUnknown SensorState = "unknown"
)

// Sensor is one security program. That it runs does not prove that it works.
type Sensor struct {
	ID     string      `json:"id"`
	Name   string      `json:"name"`
	State  SensorState `json:"state"`
	Detail string      `json:"detail,omitempty"`
}

// Audit is the state of the recording in the kernel of Linux.
type Audit struct {
	Enabled bool `json:"enabled"`
	// Reader is the process that takes the records, usually auditd.
	Reader uint32 `json:"reader,omitempty"`
	Lost   uint32 `json:"lost"`
	Rules  int    `json:"rules"`
	// Error says why the kernel could not be asked. The rest is then empty.
	Error string `json:"error,omitempty"`
}

// Sensors is what the agent found. Nothing is changed to find it.
type Sensors struct {
	Time    time.Time `json:"time"`
	Sensors []Sensor  `json:"sensors"`
	Audit   Audit     `json:"audit"`
	// Incomplete says why the list of programs has gaps.
	Incomplete string `json:"incomplete,omitempty"`
}

// Why says why the list has gaps, also if there is no list.
func (s *Sensors) Why() string {
	if s == nil {
		return ""
	}
	return s.Incomplete
}

// known is a security program that is recognised by its name.
type known struct {
	id, name string
	// parts must all run. The kernel cuts names after 15 characters.
	parts []string
	// not is a program whose company means that this is another product.
	not   string
	units []string
}

var knownSensors = []known{
	{"auditd", "Linux audit", []string{"auditd"}, "", []string{"auditd.service"}},
	{"auditbeat", "Auditbeat", []string{"auditbeat"}, "", []string{"auditbeat.service"}},
	{"filebeat", "Filebeat", []string{"filebeat"}, "", []string{"filebeat.service"}},
	{"elastic-agent", "Elastic Agent", []string{"elastic-agent"}, "", []string{"elastic-agent.service"}},
	{"elastic-endpoint", "Elastic Defend", []string{"elastic-endpoint"}, "", []string{"ElasticEndpoint.service"}},
	// The manager of Wazuh has programs with the same names, but also analysisd.
	{"wazuh-agent", "Wazuh agent", []string{"wazuh-agentd", "wazuh-logcollector", "wazuh-syscheckd"}, "wazuh-analysisd", []string{"wazuh-agent.service"}},
	{"falco", "Falco", []string{"falco"}, "", []string{"falco.service", "falco-modern-bpf.service", "falco-bpf.service", "falco-kmod.service"}},
	{"osqueryd", "osquery", []string{"osqueryd"}, "", []string{"osqueryd.service"}},
	{"sysmon", "Sysmon for Linux", []string{"sysmon"}, "", []string{"sysmon.service"}},
	{"tetragon", "Tetragon", []string{"tetragon"}, "", []string{"tetragon.service"}},
	{"falcon-sensor", "CrowdStrike Falcon", []string{"falcon-sensor"}, "", []string{"falcon-sensor.service"}},
	{"mdatp", "Microsoft Defender", []string{"wdavdaemon"}, "", []string{"mdatp.service"}},
}

// process is what decides about one program.
type process struct {
	pid    int
	name   string // at most 15 characters
	group  string // the control group: one service or one container
	paused bool
}

// unit is the state of one service of systemd.
type unit struct{ load, active, file string }

func short(s string) string { return s[:min(len(s), 15)] }

// findSensors judges the known sensors, and those that somebody expects.
// complete is false if other programs may be hidden from this account.
func findSensors(procs []process, units map[string]unit, expected []string, complete bool) []Sensor {
	list := slices.Clone(knownSensors)
	for _, e := range expected {
		if !slices.ContainsFunc(list, func(k known) bool { return k.id == e }) {
			list = append(list, known{id: e, name: e, parts: []string{e}, units: []string{e + ".service"}})
		}
	}
	var out []Sensor
	for _, k := range list {
		s := Sensor{ID: k.id, Name: k.name}
		wanted := slices.Contains(expected, k.id)
		s.State, s.Detail = k.running(procs, complete)
		if s.State == "" {
			s.State, s.Detail = k.service(units)
		}
		if s.State == "" && !wanted {
			continue // nothing says that it should be here
		}
		if wanted && (s.State == "" || s.State == SensorOff) {
			if s.Detail == "" {
				s.Detail = "it does not run here, although the settings expect it"
			}
			s.State = SensorStopped
		}
		if s.State == SensorStopped && !complete {
			s.State, s.Detail = SensorUnknown, "this account may not see the programs of others"
		}
		out = append(out, s)
	}
	return out
}

// running looks at the programs. An empty state means that there is none.
func (k known) running(procs []process, complete bool) (SensorState, string) {
	groups := map[string][]process{}
	for _, p := range procs {
		groups[p.group] = append(groups[p.group], p)
	}
	var state SensorState
	var detail string
	for _, ps := range groups {
		has := func(name string) (found, paused bool) {
			for _, p := range ps {
				if p.name == short(name) {
					found, paused = true, paused || p.paused
				}
			}
			return found, paused
		}
		if k.not != "" {
			if other, _ := has(k.not); other {
				continue
			}
		}
		var missing, paused []string
		for _, part := range k.parts {
			switch found, still := has(part); {
			case !found:
				missing = append(missing, part)
			case still:
				paused = append(paused, part)
			}
		}
		// The worst of several copies counts.
		switch {
		case len(missing) == len(k.parts):
		case len(missing) > 0:
			state, detail = SensorStopped, "its part "+strings.Join(missing, ", ")+" does not run"
		case len(paused) > 0 && state != SensorStopped:
			state, detail = SensorPaused, strings.Join(paused, ", ")+" is there, but it is paused and does nothing"
		case state == "":
			state = SensorRunning
		}
	}
	return state, detail
}

// service looks at systemd, for a program that does not run.
func (k known) service(units map[string]unit) (SensorState, string) {
	var state SensorState
	var detail string
	for _, name := range k.units {
		u, ok := units[name]
		if !ok || u.load == "not-found" || u.load == "" {
			continue
		}
		switch {
		case u.load == "masked" || u.file == "masked":
			state, detail = SensorOff, name+" is installed and blocked from starting (masked)"
		case u.active == "active":
			return SensorUnknown, "systemd says that " + name + " runs, but its program was not found"
		case u.file == "enabled" || u.file == "enabled-runtime":
			return SensorStopped, name + " should run, but it is " + u.active
		default:
			state, detail = SensorOff, name+" is installed, but it is "+u.active+" and does not start by itself"
		}
	}
	return state, detail
}

// withAudit corrects the state of auditd, which can run without getting records.
func withAudit(sensors []Sensor, a Audit, procs []process) {
	reads := slices.ContainsFunc(procs, func(p process) bool { return p.name == "auditd" && uint32(p.pid) == a.Reader })
	for i := range sensors {
		s := &sensors[i]
		if s.ID != "auditd" || s.State != SensorRunning {
			continue
		}
		switch {
		case a.Error != "":
			s.Detail = "it is not known whether it gets records: " + a.Error
		case !a.Enabled:
			s.State, s.Detail = SensorStopped, "auditd runs, but the recording in the kernel is switched off"
		case a.Reader == 0:
			s.State, s.Detail = SensorStopped, "auditd runs, but the kernel gives it no records"
		case !reads:
			s.State, s.Detail = SensorStopped, "auditd runs, but the kernel gives the records to another program"
		case a.Rules == 0:
			s.Detail = "it has no rules, so it records almost nothing"
		}
	}
}
