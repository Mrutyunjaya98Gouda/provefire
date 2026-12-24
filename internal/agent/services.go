package agent

import "slices"

// service is what Windows says of one service.
type service struct {
	state, start uint32
	// blocked is set if this account may not ask.
	blocked bool
}

// Numbers of winsvc.h.
const (
	serviceStopped = 1
	serviceRunning = 4
	servicePaused  = 7
	startsAuto     = 2
	startsNever    = 4
)

type knownService struct {
	id, name string
	services []string
	// common is on every Windows, so it says nothing if it does not run.
	common bool
}

var knownServices = []knownService{
	{"sysmon", "Sysmon", []string{"Sysmon64", "Sysmon", "Sysmon64a"}, false},
	{"eventlog", "Windows event log", []string{"EventLog"}, false},
	{"defender-antivirus", "Microsoft Defender Antivirus", []string{"WinDefend"}, true},
	{"mdatp", "Microsoft Defender for Endpoint", []string{"Sense"}, true},
	{"winlogbeat", "Winlogbeat", []string{"winlogbeat"}, false},
	{"filebeat", "Filebeat", []string{"filebeat"}, false},
	{"elastic-agent", "Elastic Agent", []string{"Elastic Agent"}, false},
	{"elastic-endpoint", "Elastic Defend", []string{"ElasticEndpoint"}, false},
	{"wazuh-agent", "Wazuh agent", []string{"WazuhSvc", "OssecSvc"}, false},
	{"splunk-forwarder", "Splunk Universal Forwarder", []string{"SplunkForwarder"}, false},
	{"falcon-sensor", "CrowdStrike Falcon", []string{"CSFalconService"}, false},
	{"sentinelone", "SentinelOne", []string{"SentinelAgent"}, false},
	{"osqueryd", "osquery", []string{"osqueryd"}, false},
}

// judgeServices judges the known sensors, and those that somebody expects.
func judgeServices(ask func(string) (service, bool), expected []string) []Sensor {
	list := slices.Clone(knownServices)
	for _, e := range expected {
		if !slices.ContainsFunc(list, func(k knownService) bool { return k.id == e }) {
			list = append(list, knownService{id: e, name: e, services: []string{e}})
		}
	}
	var out []Sensor
	for _, k := range list {
		s := Sensor{ID: k.id, Name: k.name}
		wanted := slices.Contains(expected, k.id)
		for _, name := range k.services {
			v, ok := ask(name)
			if !ok || s.State == SensorRunning {
				continue
			}
			s.State, s.Detail = v.judge(name)
		}
		if !wanted && (s.State == "" || k.common && s.State != SensorRunning) {
			continue
		}
		if s.State == "" || s.State == SensorOff && wanted {
			if s.Detail == "" {
				s.Detail = "it is not installed here, although the settings expect it"
			}
			s.State = SensorStopped
		}
		out = append(out, s)
	}
	return out
}

func (v service) judge(name string) (SensorState, string) {
	switch {
	case v.blocked:
		return SensorUnknown, "this account may not ask for the state of the service " + name
	case v.state == serviceRunning:
		return SensorRunning, ""
	case v.state == servicePaused:
		return SensorPaused, "the service " + name + " is paused and does nothing"
	case v.state != serviceStopped:
		return SensorUnknown, "the service " + name + " is just starting or stopping"
	case v.start <= startsAuto:
		return SensorStopped, "the service " + name + " should run, but it is stopped"
	case v.start == startsNever:
		return SensorOff, "the service " + name + " is installed and switched off"
	}
	return SensorOff, "the service " + name + " is installed, but it does not start by itself"
}
