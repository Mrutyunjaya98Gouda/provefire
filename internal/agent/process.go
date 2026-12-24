package agent

import (
	"bytes"
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"
	"syscall"
)

// adoptOrphans makes this process the parent of descendants that lose theirs.
// Without it they would go to init, and one that also dropped its environment
// could not be recognised any more.
func adoptOrphans() error {
	const setChildSubreaper = 36 // PR_SET_CHILD_SUBREAPER
	if _, _, e := syscall.RawSyscall(syscall.SYS_PRCTL, setChildSubreaper, 1, 0); e != 0 {
		return fmt.Errorf("orphans cannot be adopted, so a cleanup could miss some: %w", e)
	}
	return nil
}

// procStat holds the fields of /proc/PID/stat that are used here.
type procStat struct {
	state            string
	parent           int
	start            string
	envStart, envEnd string
}

func readStat(pid int) (procStat, bool) {
	b, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		return procStat{}, false
	}
	// The name in brackets can contain spaces and brackets. What follows it
	// begins with field 3 of proc_pid_stat(5).
	f := strings.Fields(string(b[bytes.LastIndexByte(b, ')')+1:]))
	if len(f) < 49 {
		return procStat{}, false
	}
	parent, err := strconv.Atoi(f[1])
	return procStat{state: f[0], parent: parent, start: f[19], envStart: f[47], envEnd: f[48]}, err == nil
}

// startTime identifies a process beyond its number, which the kernel reuses.
func startTime(pid int) string {
	st, _ := readStat(pid)
	return st.start
}

// listProcesses returns the numbers in /proc that are not in seen, and adds them.
func listProcesses(seen map[int]bool) ([]int, error) {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil, err
	}
	var news []int
	for _, e := range entries {
		if pid, err := strconv.Atoi(e.Name()); err == nil && !seen[pid] {
			seen[pid] = true
			news = append(news, pid)
		}
	}
	return news, nil
}

// children returns the direct children of this process.
func children() map[int]bool {
	out := map[int]bool{}
	pids, _ := listProcesses(map[int]bool{})
	for _, pid := range pids {
		if st, ok := readStat(pid); ok && st.parent == os.Getpid() {
			out[pid] = true
		}
	}
	return out
}

// processesWith finds processes that inherited the token.
func processesWith(token string) (pids []int, sure bool) { return processesOf(token, "", nil) }

// processesOf finds the processes of one attempt in three ways: by the token in
// their environment, by their working folder, and, if before is not nil, as
// descendants of this process that did not exist before.
//
// It is not sure if a process was just starting another program, because such a
// process shows no environment for a moment.
func processesOf(token, work string, before map[int]bool) (pids []int, sure bool) {
	self := os.Getpid()
	want := tokenEnv + "=" + token
	seen := map[int]bool{self: true}
	parents := map[int]int{self: os.Getppid()}
	running, hit, inFolder := map[int]bool{}, map[int]bool{}, map[int]bool{}
	unclear := map[int]bool{}
	settled := false
	// A process can end after leaving a child that is not in the list. So the
	// list is read again until it has nothing new.
	for range 20 {
		news, err := listProcesses(seen)
		if err != nil {
			return nil, false
		}
		if len(news) == 0 {
			settled = true
			break
		}
		for _, pid := range news {
			st, ok := readStat(pid)
			if !ok {
				continue
			}
			parents[pid] = st.parent
			if st.state == "Z" || st.state == "X" {
				if before != nil && st.parent == self && !before[pid] {
					_, _ = syscall.Wait4(pid, nil, syscall.WNOHANG, nil)
				}
				continue
			}
			running[pid] = true
			dir := "/proc/" + strconv.Itoa(pid)
			if cwd, err := os.Readlink(dir + "/cwd"); err == nil && work != "" {
				cwd = strings.TrimSuffix(cwd, " (deleted)")
				inFolder[pid] = cwd == work || strings.HasPrefix(cwd, work+"/")
			}
			env, err := os.ReadFile(dir + "/environ")
			if err != nil { // ended, a kernel thread, or of another user
				continue
			}
			if len(env) == 0 && startsProgram(dir, pid) {
				unclear[pid] = true
			}
			if slices.Contains(strings.Split(string(env), "\x00"), want) {
				hit[pid] = true
			}
		}
	}
	// A person who looks into the folder and starts the cleanup from there must
	// not lose the shell.
	for pid, n := self, 0; pid > 1 && n < 1000; pid, n = parents[pid], n+1 {
		delete(inFolder, pid)
	}
	sure = settled
	for pid := range running {
		switch {
		case hit[pid], inFolder[pid], before != nil && descends(pid, self, parents, before):
			pids = append(pids, pid)
		case unclear[pid]:
			sure = false
		}
	}
	slices.Sort(pids)
	return pids, sure
}

// descends tells whether a process comes from a child of self that is not in
// before.
func descends(pid, self int, parents map[int]int, before map[int]bool) bool {
	for range 1000 {
		up := parents[pid]
		if up == self {
			return !before[pid]
		}
		if up <= 1 {
			return false
		}
		if _, known := parents[up]; !known {
			// Either the parent ended before it was looked at, and the kernel has
			// given the process a new one, or /proc hides it (hidepid).
			st, ok := readStat(pid)
			if !ok || st.parent == up {
				return false
			}
			parents[pid] = st.parent
			continue
		}
		pid = up
	}
	return false
}

// startsProgram tells a process in the middle of execve from a kernel thread, a
// dead process and one that really has an empty environment.
func startsProgram(dir string, pid int) bool {
	if _, err := os.Readlink(dir + "/exe"); err != nil {
		return false
	}
	// The kernel sets the end of the environment last. If start and end differ
	// now, the program started after the environment was read.
	st, ok := readStat(pid)
	return !ok || st.envEnd == "0" || st.envStart != st.envEnd
}
