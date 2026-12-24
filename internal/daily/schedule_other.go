//go:build !linux && !windows

package daily

// Set cannot plan a start here.
func Set(program, suite, at string) error {
	if err := checkPlan(at, program, suite); err != nil {
		return err
	}
	return ErrNoPlan
}

// Off has nothing to take back.
func Off() error { return nil }

// Look finds nothing.
func Look() (Plan, error) { return Plan{}, ErrNoPlan }
