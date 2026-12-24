//go:build !linux

package agent

import (
	"context"
	"errors"

	"github.com/Mrutyunjaya98Gouda/provefire/internal/drill"
)

// Runner exists only on Linux. Elsewhere ProveFire can test other machines, but
// not the one that it runs on.
type Runner struct{}

var errLinux = errors.New("only Linux machines can be tested. This program can still test others from here")

// NewRunner always refuses.
func NewRunner(string) (*Runner, error) { return nil, errLinux }

// Run never starts anything.
func (*Runner) Run(_ context.Context, token string, _ *drill.Drill, _ drill.Variant) Result {
	return Result{Token: token, Outcome: Failed, Reason: errLinux.Error(), Exit: -1, Cleanup: Cleanup{Token: token, OK: true}}
}

// LookAtSensors has nothing to look at.
func LookAtSensors(context.Context, []string) Sensors { return Sensors{Incomplete: errLinux.Error()} }

// Recover has nothing to clean.
func (*Runner) Recover() ([]Cleanup, error) { return nil, errLinux }
