//go:build !linux && !windows

package agent

import (
	"context"
	"errors"

	"github.com/Mrutyunjaya98Gouda/provefire/internal/drill"
)

// Runner exists only on Linux and Windows. Elsewhere ProveFire can test other machines, but
// not the one that it runs on.
type Runner struct{}

var errSystem = errors.New("only computers with Linux or Windows can be tested. This program can still test others from here")

// NewRunner always refuses.
func NewRunner(string) (*Runner, error) { return nil, errSystem }

// Run never starts anything.
func (*Runner) Run(_ context.Context, token string, _ *drill.Drill, _ drill.Variant) Result {
	return Result{Token: token, Outcome: Failed, Reason: errSystem.Error(), Exit: -1, Cleanup: Cleanup{Token: token, OK: true}}
}

// LookAtSensors has nothing to look at.
func LookAtSensors(context.Context, []string) Sensors { return Sensors{Incomplete: errSystem.Error()} }

// Recover has nothing to clean.
func (*Runner) Recover() ([]Cleanup, error) { return nil, errSystem }

func machineID() string { return "" }
