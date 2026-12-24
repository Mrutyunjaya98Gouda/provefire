package agent

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// LookAtSensors reads which security programs run. It changes nothing.
func LookAtSensors(ctx context.Context, expected []string) Sensors {
	out := Sensors{Time: time.Now().UTC()}
	procs, err := listPrograms()
	// With the option hidepid, /proc hides the processes of others, or shows only
	// their numbers.
	_, hidden := os.ReadFile("/proc/1/comm")
	complete := err == nil && hidden == nil
	if !complete {
		out.Incomplete = "this account may not see the programs of others"
	}
	units, err := systemdUnits(ctx, expected)
	if err != nil && complete {
		out.Incomplete = "systemd did not say which services should run: " + err.Error()
	}
	out.Audit = kernelAudit()
	out.Sensors = findSensors(procs, units, expected, complete)
	withAudit(out.Sensors, out.Audit, procs)
	return out
}

func listPrograms() ([]process, error) {
	pids, err := listProcesses(map[int]bool{})
	if err != nil {
		return nil, err
	}
	frozen := map[string]bool{}
	var out []process
	for _, pid := range pids {
		dir := "/proc/" + strconv.Itoa(pid)
		st, ok := readStat(pid)
		name, err := os.ReadFile(dir + "/comm")
		if !ok || err != nil || st.state == "Z" || st.state == "X" {
			continue
		}
		b, _ := os.ReadFile(dir + "/cgroup")
		p := process{pid: pid, name: strings.TrimSpace(string(name)), group: strings.TrimSpace(string(b))}
		if _, seen := frozen[p.group]; !seen {
			frozen[p.group] = isFrozen(p.group)
		}
		p.paused = st.state == "T" || st.state == "t" || frozen[p.group]
		out = append(out, p)
	}
	return out, nil
}

// isFrozen asks the control group, because a frozen process looks as if it slept.
func isFrozen(group string) bool {
	for _, l := range strings.Split(group, "\n") {
		if path, ok := strings.CutPrefix(l, "0::"); ok {
			b, _ := os.ReadFile("/sys/fs/cgroup" + path + "/cgroup.events")
			return strings.Contains(string(b), "frozen 1")
		}
		if parts := strings.SplitN(l, ":", 3); len(parts) == 3 && parts[1] == "freezer" {
			b, _ := os.ReadFile("/sys/fs/cgroup/freezer" + parts[2] + "/freezer.state")
			if strings.TrimSpace(string(b)) == "FROZEN" {
				return true
			}
		}
	}
	return false
}

// systemdUnits asks systemd about the known services. It is empty without it.
func systemdUnits(ctx context.Context, expected []string) (map[string]unit, error) {
	if _, err := os.Stat("/run/systemd/system"); err != nil {
		return nil, nil
	}
	program, err := findProgram("systemctl", drillPath)
	if err != nil {
		return nil, err
	}
	return askSystemd(ctx, program, expected)
}

func askSystemd(ctx context.Context, program string, expected []string) (map[string]unit, error) {
	args := []string{"show", "--no-pager", "--property=Id,LoadState,ActiveState,UnitFileState", "--"}
	for _, k := range knownSensors {
		args = append(args, k.units...)
	}
	for _, e := range expected {
		args = append(args, e+".service")
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, program, args...).Output()
	if err != nil {
		return nil, err
	}
	units := parseUnits(string(out))
	if len(units) == 0 {
		return nil, errors.New("the answer of systemctl was not understood")
	}
	return units, nil
}

func parseUnits(text string) map[string]unit {
	units := map[string]unit{}
	for _, block := range strings.Split(text, "\n\n") {
		v := map[string]string{}
		for _, l := range strings.Split(block, "\n") {
			key, value, _ := strings.Cut(l, "=")
			v[key] = value
		}
		if v["Id"] != "" {
			units[v["Id"]] = unit{v["LoadState"], v["ActiveState"], v["UnitFileState"]}
		}
	}
	return units
}

// Numbers of linux/audit.h. Both requests only read.
const (
	auditGet       = 1000
	auditListRules = 1013
	auditAlways    = 2
)

// kernelAudit asks the kernel for the state of its recording. That needs the
// right CAP_AUDIT_CONTROL.
func kernelAudit() Audit {
	a, err := askAudit()
	if err != nil {
		a = Audit{Error: err.Error()}
		if errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.ECONNREFUSED) {
			a.Error = "only an administrator may ask the kernel"
		}
	}
	return a
}

func askAudit() (Audit, error) {
	fd, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, syscall.NETLINK_AUDIT)
	if err != nil {
		return Audit{}, err
	}
	defer syscall.Close(fd)
	if err := syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &syscall.Timeval{Sec: 3}); err != nil {
		return Audit{}, err
	}
	var a Audit
	got := false
	err = auditAsk(fd, auditGet, func(m syscall.NetlinkMessage) {
		// struct audit_status: mask, enabled, failure, pid, rate_limit,
		// backlog_limit, lost, backlog.
		if m.Header.Type != auditGet || len(m.Data) < 32 {
			return
		}
		at := func(i int) uint32 { return binary.NativeEndian.Uint32(m.Data[4*i:]) }
		a.Enabled, a.Reader, a.Lost, got = at(1) != 0, at(3), at(6), true
	}, func() bool { return got })
	if err != nil {
		return Audit{}, err
	}
	done := false
	err = auditAsk(fd, auditListRules, func(m syscall.NetlinkMessage) {
		switch m.Header.Type {
		case syscall.NLMSG_DONE:
			done = true
		case auditListRules:
			// struct audit_rule_data: flags, action. "never" records nothing.
			if len(m.Data) >= 8 && binary.NativeEndian.Uint32(m.Data[4:]) == auditAlways {
				a.Rules++
			}
		}
	}, func() bool { return done })
	return a, err
}

// auditAsk sends one request without content and reads until enough is there.
func auditAsk(fd int, kind uint16, each func(syscall.NetlinkMessage), enough func() bool) error {
	req := make([]byte, syscall.NLMSG_HDRLEN)
	binary.NativeEndian.PutUint32(req[0:], uint32(len(req)))
	binary.NativeEndian.PutUint16(req[4:], kind)
	binary.NativeEndian.PutUint16(req[6:], syscall.NLM_F_REQUEST)
	binary.NativeEndian.PutUint32(req[8:], uint32(kind)) // the number of this question
	if err := syscall.Sendto(fd, req, 0, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}); err != nil {
		return err
	}
	buf := make([]byte, 64<<10)
	for range 10000 {
		n, _, err := syscall.Recvfrom(fd, buf, 0)
		if errors.Is(err, syscall.EINTR) {
			continue
		}
		if err != nil {
			return fmt.Errorf("the kernel did not answer: %w", err)
		}
		msgs, err := syscall.ParseNetlinkMessage(buf[:n])
		if err != nil {
			return err
		}
		for _, m := range msgs {
			if m.Header.Seq != uint32(kind) {
				continue
			}
			if m.Header.Type == syscall.NLMSG_ERROR && len(m.Data) >= 4 {
				if code := int32(binary.NativeEndian.Uint32(m.Data)); code != 0 {
					return syscall.Errno(-code)
				}
			}
			each(m)
		}
		if enough() {
			return nil
		}
	}
	return errors.New("the kernel gave no complete answer")
}
