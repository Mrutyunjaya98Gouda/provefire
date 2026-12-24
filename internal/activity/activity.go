// Package activity holds harmless everyday activity of a few kinds. Each kind
// leaves a mark that only its own event can carry, so that a sensor which sees
// the program behind it does not count as one that sees the activity.
package activity

import (
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"strings"
	"time"

	"github.com/Mrutyunjaya98Gouda/provefire/internal/drill"
)

// The kinds. The drill of a kind is named "watch-" and the kind.
const (
	Program    = "program"
	File       = "file"
	SystemFile = "system-file"
	Network    = "network"
)

// Kinds lists the kinds of a system in the order in which they are tried.
func Kinds(system string) []string {
	if system == drill.Windows {
		return []string{Program, File, Network}
	}
	return []string{Program, File, SystemFile, Network}
}

// NotTried names activity that ProveFire never performs, because it would
// change the machine or leave it.
var NotTried = []string{"signing in", "changing accounts", "loading kernel modules", "reading the memory of other programs", "connections to other computers"}

//go:embed drills
var files embed.FS

var drills = func() map[string]map[string]*drill.Drill {
	out := map[string]map[string]*drill.Drill{}
	for _, system := range []string{drill.Linux, drill.Windows} {
		out[system] = map[string]*drill.Drill{}
		sub, err := fs.Sub(files, "drills/"+system)
		if err != nil {
			panic(err)
		}
		ds, err := drill.LoadFS(sub, true)
		if err != nil {
			panic(err) // the files are part of the program, and a test reads them
		}
		for _, d := range ds {
			out[system][strings.TrimPrefix(d.ID, "watch-")] = d
		}
	}
	return out
}()

// Drill returns the drill of a kind for a system.
func Drill(system, kind string) *drill.Drill { return drills[system][kind] }

// All returns the drills of all kinds for a system.
func All(system string) []*drill.Drill {
	var out []*drill.Drill
	for _, k := range Kinds(system) {
		out = append(out, drills[system][k])
	}
	return out
}

func sum(kind, token string) [32]byte { return sha256.Sum256([]byte(kind + " " + token)) }

func name(kind, token string) string {
	s := sum(kind, token)
	return "pf" + hex.EncodeToString(s[:8])
}

// address is a loopback address of its own for each token. Linux and Windows take
// all of 127.0.0.0/8.
func address(token string) net.IP {
	s := sum(Network, token)
	return net.IPv4(127, 1+s[0]%254, 1+s[1]%254, 1+s[2]%254).To4()
}

func systemFile(token string) string { return "/etc/cron.d/provefire-" + token + ".test" }

// Trace is what only the event of the activity itself names: an argument, a
// path or an address.
func Trace(kind, token string) string {
	switch kind {
	case SystemFile:
		return systemFile(token)
	case Network:
		return address(token).String()
	}
	return name(kind, token)
}

// Mark finds the trace in the text of an event. An event about the program that
// performed the activity has the token, but not this.
func Mark(kind, token string) *regexp.Regexp {
	t := Trace(kind, token)
	if kind == Network {
		// Linux audit writes family, port and address in hexadecimal.
		return regexp.MustCompile(`\b` + regexp.QuoteMeta(t) + `\b|(?i:0200[0-9a-f]{4}` + hex.EncodeToString(address(token)) + `)`)
	}
	// It can write a command line in hexadecimal too.
	return regexp.MustCompile(regexp.QuoteMeta(t) + "|(?i:" + hex.EncodeToString([]byte(t)) + ")")
}

// removal and creation are values that sensors use: of event.type and
// event.action in the Elastic Common Schema, of nametype in Linux audit, and of
// event in Wazuh's file check. A name such as "created": is not a value. Sysmon
// has a number for each, and a rule name that shippers put into event.action.
var (
	removal  = regexp.MustCompile(`(?i)nametype"?[=:]"?DELETE|rule: FileDelete|<EventID[^>]*>(?:23|26)</EventID>|"(?:file[-_ ])?(?:deletion|deleted?|removed)"(?:[^:]|$)`)
	creation = regexp.MustCompile(`(?i)nametype"?[=:]"?CREATE|rule: FileCreate\)|<EventID[^>]*>11</EventID>|"(?:file[-_ ])?(?:creation|created?|added)"(?:[^:]|$)`)
)

// ShownBy reports whether an event shows the activity itself. The cleanup
// removes the new file under the same name, so an event that only tells of a
// removal does not show that new files are seen.
func ShownBy(kind, token, event string) bool {
	if !Mark(kind, token).MatchString(event) {
		return false
	}
	return kind != File && kind != SystemFile || !removal.MatchString(event) || creation.MatchString(event)
}

// Main is the hidden command that performs one activity. The marks are not in
// its arguments, because then the event of its own start would carry them.
func Main(args []string, token string) error {
	if token == "" || len(args) == 0 {
		return errors.New("this command is only for ProveFire itself")
	}
	switch args[0] {
	case Program:
		return startNothing(name(Program, token))
	case File:
		return create(name(File, token))
	case SystemFile:
		return create(systemFile(token))
	case Network:
		return listen(token)
	case "connect": // the second half of Network
		if len(args) != 3 {
			return errors.New("connect needs the port and the token")
		}
		c, err := net.DialTimeout("tcp4", net.JoinHostPort(address(token).String(), args[1]), 5*time.Second)
		if err != nil {
			return err
		}
		if runtime.GOOS == "windows" {
			// Sysmon looks the program up a little later. If it is gone, the event
			// may not name it.
			time.Sleep(3 * time.Second)
		}
		return c.Close()
	}
	return fmt.Errorf("unknown activity %q", args[0])
}

func create(path string) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	return f.Close()
}

// listen waits for a second program that connects. Only that one has the token
// in its command line or in the name of its folder. An event of the waiting side
// can therefore not be taken for the connection.
func listen(token string) error {
	l, err := net.Listen("tcp4", net.JoinHostPort(address(token).String(), "0"))
	if err != nil {
		return err
	}
	defer l.Close()
	_, port, err := net.SplitHostPort(l.Addr().String())
	if err != nil {
		return err
	}
	self, err := ownProgram()
	if err != nil {
		return err
	}
	return exec.Command(self, "activity", "connect", port, token).Run()
}
