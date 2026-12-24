package agent

import (
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

const (
	evtChannel  = 0x1
	evtReverse  = 0x200
	evtXML      = 1
	noMoreItems = syscall.Errno(259)
	tooSmall    = syscall.Errno(122)
	noChannel   = syscall.Errno(15007)

	// Only the newest events are read, because a log can hold years.
	maxEvents   = 200000
	maxLogTime  = 40 * time.Second
	eventsOfDay = "*[System[TimeCreated[timediff(@SystemTime) <= 86400000]]]"
)

var (
	wevtapi   = systemDLL("wevtapi.dll")
	evtQuery  = wevtapi.NewProc("EvtQuery")
	evtNext   = wevtapi.NewProc("EvtNext")
	evtRender = wevtapi.NewProc("EvtRender")
	evtClose  = wevtapi.NewProc("EvtClose")
)

// CheckHostLog tells whether a log is there: a file, or a channel of the event
// log such as Microsoft-Windows-Sysmon/Operational. One that this account may
// not read is reported later, with the answer about a test.
func CheckHostLog(log string) error {
	if filepath.IsAbs(log) {
		return logFile(log)
	}
	h, err := openChannel(log)
	if err == nil {
		_, _, _ = evtClose.Call(h)
	}
	if errors.Is(err, noChannel) {
		return fmt.Errorf("Windows has no event log %q", log)
	}
	return nil
}

func openChannel(name string) (uintptr, error) {
	n, err1 := syscall.UTF16PtrFromString(name)
	q, err2 := syscall.UTF16PtrFromString(eventsOfDay)
	if err := errors.Join(err1, err2); err != nil {
		return 0, err
	}
	h, _, err := evtQuery.Call(0, uintptr(unsafe.Pointer(n)), uintptr(unsafe.Pointer(q)), evtChannel|evtReverse)
	if h == 0 {
		return 0, failed("the event log "+name+" cannot be read", err)
	}
	return h, nil
}

// searchHostLog looks for tokens in a file or in a channel of the event log.
func searchHostLog(log string, tokens []string) (map[string]Found, error) {
	if filepath.IsAbs(log) {
		return SearchLog(log, tokens)
	}
	if len(tokens) > maxTokens {
		return nil, errors.New("too many tokens")
	}
	byNeedle, found := map[string]string{}, map[string]Found{}
	for _, t := range tokens {
		if !TokenPattern.MatchString(t) {
			return nil, fmt.Errorf("%q is not a token", t)
		}
		byNeedle[t], found[t] = t, Found{}
	}
	h, err := openChannel(log)
	if err != nil {
		return nil, err
	}
	defer evtClose.Call(h)
	end := time.Now().Add(maxLogTime)
	line := strings.NewReplacer("\r", " ", "\n", " ")
	var events [64]uintptr
	buf := make([]uint16, 32<<10)
	for read := 0; read < maxEvents; {
		if time.Now().After(end) {
			return nil, fmt.Errorf("the event log %s is too large to be searched in %s", log, maxLogTime)
		}
		var n uint32
		if ok, _, err := evtNext.Call(h, uintptr(len(events)), uintptr(unsafe.Pointer(&events[0])), 5000, 0, uintptr(unsafe.Pointer(&n))); ok == 0 {
			if errors.Is(err, noMoreItems) {
				break
			}
			return nil, failed("the event log "+log+" cannot be read", err)
		}
		read += int(n)
		for _, e := range events[:n] {
			var text string
			text, buf = render(e, buf)
			_, _, _ = evtClose.Call(e)
			t := tokenIn([]byte(text), byNeedle)
			if f := found[t]; t != "" && len(f.Lines) < maxLogLines {
				f.Lines = append(f.Lines, line.Replace(text))
				found[t] = f
			}
		}
	}
	for _, f := range found {
		slices.Reverse(f.Lines) // the oldest first, as in a file
	}
	return found, nil
}

// render returns an event as XML, and the buffer, which grows if needed.
func render(event uintptr, buf []uint16) (string, []uint16) {
	for range 2 {
		var used, count uint32
		ok, _, err := evtRender.Call(0, event, evtXML, uintptr(2*len(buf)), uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&used)), uintptr(unsafe.Pointer(&count)))
		if ok != 0 {
			return syscall.UTF16ToString(buf[:min(int(used+1)/2, len(buf))]), buf
		}
		if !errors.Is(err, tooSmall) {
			break
		}
		buf = make([]uint16, used/2+1)
	}
	return "", buf
}
