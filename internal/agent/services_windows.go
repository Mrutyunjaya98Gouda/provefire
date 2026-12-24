package agent

import (
	"context"
	"errors"
	"syscall"
	"time"
	"unsafe"
)

const (
	managerConnect = 0x1
	serviceQuery   = 0x1 | 0x4 // SERVICE_QUERY_CONFIG | SERVICE_QUERY_STATUS
	noSuchService  = syscall.Errno(1060)
	badServiceName = syscall.Errno(123)
)

var (
	advapi32           = systemDLL("advapi32.dll")
	openManager        = advapi32.NewProc("OpenSCManagerW")
	openService        = advapi32.NewProc("OpenServiceW")
	closeService       = advapi32.NewProc("CloseServiceHandle")
	queryServiceStatus = advapi32.NewProc("QueryServiceStatus")
	queryServiceConfig = advapi32.NewProc("QueryServiceConfigW")
)

// LookAtSensors asks Windows which security programs run. It changes nothing.
func LookAtSensors(_ context.Context, expected []string) Sensors {
	out := Sensors{Time: time.Now().UTC()}
	m, _, err := openManager.Call(0, 0, managerConnect)
	if m == 0 {
		out.Incomplete = "Windows did not say which services run: " + failed("OpenSCManager", err).Error()
		return out
	}
	defer closeService.Call(m)
	out.Sensors = judgeServices(func(name string) (service, bool) { return askService(m, name) }, expected)
	return out
}

func askService(manager uintptr, name string) (service, bool) {
	n, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return service{}, false
	}
	h, _, err := openService.Call(manager, uintptr(unsafe.Pointer(n)), serviceQuery)
	if h == 0 {
		return service{blocked: true}, !errors.Is(err, noSuchService) && !errors.Is(err, badServiceName)
	}
	defer closeService.Call(h)
	// SERVICE_STATUS: the type, the state and five more numbers.
	var status [7]uint32
	if ok, _, _ := queryServiceStatus.Call(h, uintptr(unsafe.Pointer(&status[0]))); ok == 0 {
		return service{blocked: true}, true
	}
	// QUERY_SERVICE_CONFIGW begins with the type and the kind of start. The texts
	// behind it take at most 8 KiB.
	var config [1024]uint64
	var size uint32
	if ok, _, _ := queryServiceConfig.Call(h, uintptr(unsafe.Pointer(&config[0])), unsafe.Sizeof(config), uintptr(unsafe.Pointer(&size))); ok == 0 {
		return service{blocked: true}, true
	}
	return service{state: status[1], start: (*[2]uint32)(unsafe.Pointer(&config[0]))[1]}, true
}
