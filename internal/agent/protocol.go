// Package agent runs drills on one machine. The controller starts it, locally
// or through SSH, Docker or kubectl, and talks to it over standard input and
// output with one JSON message on each line.
//
// When standard input closes, the agent stops, cleans up and exits. A lost
// connection can therefore not leave a drill running.
package agent

import (
	"regexp"
	"time"

	"github.com/Mrutyunjaya98Gouda/provefire/internal/drill"
)

// Protocol is the version of the messages.
const Protocol = 2

// DefaultTimeout is for variants that name none. Some of the tests for Windows
// need more than half a minute.
const DefaultTimeout = 2 * time.Minute

// TokenEnv is the name under which a drill gets its token.
const TokenEnv = "PROVEFIRE_TOKEN"

// TokenPattern is what a token looks like: one word without punctuation, so
// that a search engine keeps it whole.
var TokenPattern = regexp.MustCompile(`^pf[0-9a-f]{16}$`)

// Hello is the first message from the agent. It says which machine this is.
type Hello struct {
	Protocol  int       `json:"protocol"`
	Version   string    `json:"version"`
	Hostname  string    `json:"hostname"`
	MachineID string    `json:"machine_id,omitempty"`
	OS        string    `json:"os"`
	UID       int       `json:"uid"`
	Time      time.Time `json:"time"`
	HostLog   string    `json:"host_log,omitempty"`
	// Leftover counts earlier runs that were cut off and were cleaned now.
	Leftover []Cleanup `json:"leftover,omitempty"`
}

// Request is one message from the controller. Exactly one field is set.
type Request struct {
	Step   *Step    `json:"step,omitempty"`
	Search []string `json:"search,omitempty"`
	// Sensors asks which security programs run.
	Sensors *Expected `json:"sensors,omitempty"`
}

// Expected names sensors that should run on this machine, by the id of a known
// one or by the name of the program.
type Expected struct {
	Names []string `json:"names,omitempty"`
}

// Step asks for one attempt.
type Step struct {
	Token   string `json:"token"`
	Drill   string `json:"drill"`
	Variant string `json:"variant"`
	Digest  string `json:"digest"`
	// Source is the drill file, only for drills that the agent does not have.
	Source []byte `json:"source,omitempty"`
}

// Reply answers one request.
type Reply struct {
	Error   string           `json:"error,omitempty"`
	Result  *Result          `json:"result,omitempty"`
	Search  map[string]Found `json:"search,omitempty"`
	Sensors *Sensors         `json:"sensors,omitempty"`
}

// Outcome says how an attempt ended on the machine.
type Outcome string

const (
	// Ran means that the command did what the drill expects.
	Ran Outcome = "ran"
	// Blocked means that the system refused to start it or killed it.
	Blocked Outcome = "blocked"
	// Failed means that the command did not work, so nothing was tested.
	Failed Outcome = "failed"
	// Skipped means that a program or root is missing.
	Skipped Outcome = "skipped"
)

// Result describes one attempt. It never holds what the command printed.
type Result struct {
	Token    string         `json:"token"`
	Outcome  Outcome        `json:"outcome"`
	Reason   string         `json:"reason,omitempty"`
	Command  []string       `json:"command"`
	PID      int            `json:"pid,omitempty"`
	Exit     int            `json:"exit"`
	Printed  int64          `json:"printed_bytes"`
	Started  time.Time      `json:"started"`
	Finished time.Time      `json:"finished"`
	Took     drill.Duration `json:"took"`
	Cleanup  Cleanup        `json:"cleanup"`
}

// Cleanup is the checked state after an attempt.
type Cleanup struct {
	Token string   `json:"token"`
	OK    bool     `json:"ok"`
	Left  []string `json:"left,omitempty"`
}

// Found is what the machine's own log holds about one token.
type Found struct {
	Lines []string `json:"lines"`
}
