package agent

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"syscall"
	"time"
	"unsafe"
)

const (
	createSuspended = 0x4
	createNoWindow  = 0x08000000

	jobAccounting   = 1 // JobObjectBasicAccountingInformation
	jobLimits       = 9 // JobObjectExtendedLimitInformation
	killOnClose     = 0x2000
	queryLimited    = 0x1000 // PROCESS_QUERY_LIMITED_INFORMATION
	stillActive     = 259
	threadMayResume = 0x2
	tokenElevation  = 20
	keyRead64       = 0x20019 | 0x100 // KEY_READ | KEY_WOW64_64KEY
)

// kernel32 is always loaded already, so its name cannot lead to another file.
var (
	kernel32           = syscall.NewLazyDLL("kernel32.dll")
	createJobObject    = kernel32.NewProc("CreateJobObjectW")
	setJobInformation  = kernel32.NewProc("SetInformationJobObject")
	askJobInformation  = kernel32.NewProc("QueryInformationJobObject")
	assignToJob        = kernel32.NewProc("AssignProcessToJobObject")
	terminateJob       = kernel32.NewProc("TerminateJobObject")
	thread32First      = kernel32.NewProc("Thread32First")
	thread32Next       = kernel32.NewProc("Thread32Next")
	openThread         = kernel32.NewProc("OpenThread")
	resumeThread       = kernel32.NewProc("ResumeThread")
	getSystemDirectory = kernel32.NewProc("GetSystemDirectoryW")
	getWindowsFolder   = kernel32.NewProc("GetSystemWindowsDirectoryW")
)

// systemDLL loads a library from the folder of Windows and from nowhere else.
func systemDLL(name string) *syscall.LazyDLL {
	return syscall.NewLazyDLL(filepath.Join(systemDir, name))
}

// failed turns the last error of a call into an error that is never nil.
func failed(name string, err error) error {
	if code := syscall.Errno(0); errors.As(err, &code) && code == 0 {
		return errors.New(name + " failed")
	}
	return fmt.Errorf("%s: %w", name, err)
}

// ownFolders asks Windows, because the environment belongs to whoever started
// the agent.
func ownFolders() (windows, system string) {
	ask := func(p *syscall.LazyProc) string {
		buf := make([]uint16, 260)
		if n, _, _ := p.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf))); n == 0 || int(n) > len(buf) {
			return ""
		}
		return syscall.UTF16ToString(buf)
	}
	return ask(getWindowsFolder), ask(getSystemDirectory)
}

func profile() (string, error) {
	t, err := syscall.OpenCurrentProcessToken()
	if err != nil {
		return "", err
	}
	defer t.Close()
	return t.GetUserProfileDirectory()
}

func privileged() bool {
	t, err := syscall.OpenCurrentProcessToken()
	if err != nil {
		return false
	}
	defer t.Close()
	var elevated, n uint32
	err = syscall.GetTokenInformation(t, tokenElevation, (*byte)(unsafe.Pointer(&elevated)), 4, &n)
	return err == nil && elevated != 0
}

// machineID is made when Windows is installed. A copied computer has the same.
func machineID() string {
	path, err1 := syscall.UTF16PtrFromString(`SOFTWARE\Microsoft\Cryptography`)
	name, err2 := syscall.UTF16PtrFromString("MachineGuid")
	var key syscall.Handle
	if err1 != nil || err2 != nil || syscall.RegOpenKeyEx(syscall.HKEY_LOCAL_MACHINE, path, 0, keyRead64, &key) != nil {
		return ""
	}
	defer syscall.RegCloseKey(key)
	buf := make([]uint16, 64)
	var kind uint32
	size := uint32(2 * (len(buf) - 1))
	if syscall.RegQueryValueEx(key, name, nil, &kind, (*byte)(unsafe.Pointer(&buf[0])), &size) != nil || kind != syscall.REG_SZ {
		return ""
	}
	return syscall.UTF16ToString(buf)
}

// startTime identifies a running process beyond its number, which Windows
// reuses.
func startTime(pid int) string {
	h, err := syscall.OpenProcess(queryLimited, false, uint32(pid))
	if err != nil {
		return ""
	}
	defer syscall.CloseHandle(h)
	var code uint32
	var created, ended, kernel, user syscall.Filetime
	if syscall.GetExitCodeProcess(h, &code) != nil || code != stillActive || syscall.GetProcessTimes(h, &created, &ended, &kernel, &user) != nil {
		return ""
	}
	return strconv.FormatInt(created.Nanoseconds(), 10)
}

// family is a job object. A program in it cannot leave, its children are in it
// too, and all of them end when the last handle closes. That also happens if
// the agent is killed.
type family struct{ job syscall.Handle }

type extendedLimits struct {
	perProcessTime, perJobTime int64
	flags                      uint32
	minSet, maxSet             uintptr
	activeLimit                uint32
	affinity                   uintptr
	priority, scheduling       uint32
	io                         [6]uint64
	memory                     [4]uintptr
}

type accounting struct {
	times                             [4]int64
	faults, total, active, terminated uint32
}

func newFamily() (*family, error) {
	h, _, err := createJobObject.Call(0, 0)
	if h == 0 {
		return nil, failed("CreateJobObject", err)
	}
	l := extendedLimits{flags: killOnClose}
	if ok, _, err := setJobInformation.Call(h, jobLimits, uintptr(unsafe.Pointer(&l)), unsafe.Sizeof(l)); ok == 0 {
		syscall.CloseHandle(syscall.Handle(h))
		return nil, failed("SetInformationJobObject", err)
	}
	return &family{syscall.Handle(h)}, nil
}

// adopt puts a program into the job that has not run yet, and lets it run.
func (f *family) adopt(p *os.Process) error {
	var inner error
	if err := p.WithHandle(func(h uintptr) {
		if ok, _, err := assignToJob.Call(uintptr(f.job), h); ok == 0 {
			inner = failed("AssignProcessToJobObject", err)
		}
	}); err != nil || inner != nil {
		return errors.Join(err, inner)
	}
	return resume(uint32(p.Pid))
}

type threadEntry struct {
	size, usage, thread, process uint32
	base, delta                  int32
	flags                        uint32
}

// resume lets the only thread of a new process run.
func resume(pid uint32) error {
	snap, err := syscall.CreateToolhelp32Snapshot(syscall.TH32CS_SNAPTHREAD, 0)
	if err != nil {
		return err
	}
	defer syscall.CloseHandle(snap)
	e := threadEntry{}
	e.size = uint32(unsafe.Sizeof(e))
	for ok, _, _ := thread32First.Call(uintptr(snap), uintptr(unsafe.Pointer(&e))); ok != 0; ok, _, _ = thread32Next.Call(uintptr(snap), uintptr(unsafe.Pointer(&e))) {
		if e.process != pid {
			continue
		}
		h, _, err := openThread.Call(threadMayResume, 0, uintptr(e.thread))
		if h == 0 {
			return failed("OpenThread", err)
		}
		defer syscall.CloseHandle(syscall.Handle(h))
		if n, _, err := resumeThread.Call(h); uint32(n) == ^uint32(0) {
			return failed("ResumeThread", err)
		}
		return nil
	}
	return errors.New("the new program has no thread")
}

func (f *family) kill() error {
	if ok, _, err := terminateJob.Call(uintptr(f.job), 1); ok == 0 {
		return failed("TerminateJobObject", err)
	}
	return nil
}

// end kills all programs of an attempt and says whether some are left. After an
// agent that was killed there is nothing to do, because its job has ended.
func (f *family) end(string, string) []string {
	if f == nil {
		return nil
	}
	defer syscall.CloseHandle(f.job)
	for range 200 {
		_ = f.kill()
		var a accounting
		if ok, _, err := askJobInformation.Call(uintptr(f.job), jobAccounting, uintptr(unsafe.Pointer(&a)), unsafe.Sizeof(a), 0); ok == 0 {
			return []string{"perhaps a process: " + failed("QueryInformationJobObject", err).Error()}
		}
		if a.active == 0 {
			return nil
		}
		time.Sleep(25 * time.Millisecond)
	}
	return []string{"a process that does not end"}
}

// SystemProgram is the path of a program in the folder of Windows. The PATH may
// name others before it.
func SystemProgram(name string) string { return filepath.Join(systemDir, name) }
