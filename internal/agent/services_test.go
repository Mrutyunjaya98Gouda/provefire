package agent

import "testing"

func TestJudgeServices(t *testing.T) {
	have := map[string]service{
		"Sysmon64":        {state: serviceStopped, start: startsAuto},
		"EventLog":        {state: serviceRunning, start: startsAuto},
		"Sense":           {state: serviceStopped, start: 3},
		"winlogbeat":      {state: servicePaused, start: startsAuto},
		"WazuhSvc":        {state: serviceStopped, start: startsNever},
		"CSFalconService": {blocked: true},
		"osqueryd":        {state: 2, start: startsAuto},
	}
	ask := func(n string) (service, bool) { v, ok := have[n]; return v, ok }
	got := map[string]SensorState{}
	for _, s := range judgeServices(ask, []string{"Company Sensor", "mdatp"}) {
		got[s.ID] = s.State
		if (s.State == SensorRunning) != (s.Detail == "") {
			t.Errorf("%+v", s)
		}
	}
	want := map[string]SensorState{"sysmon": SensorStopped, "eventlog": SensorRunning, "winlogbeat": SensorPaused, "wazuh-agent": SensorOff,
		"falcon-sensor": SensorUnknown, "osqueryd": SensorUnknown, "Company Sensor": SensorStopped, "mdatp": SensorStopped}
	for id, w := range want {
		if got[id] != w {
			t.Errorf("%s: %q, want %q", id, got[id], w)
		}
	}
	if len(got) != len(want) {
		t.Errorf("%v", got)
	}
	// One of two names is enough, whatever the other one says.
	have["Sysmon"] = service{state: serviceRunning, start: startsAuto}
	if s := judgeServices(ask, nil)[0]; s.State != SensorRunning || s.Detail != "" {
		t.Errorf("%+v", s)
	}
}
