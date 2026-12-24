//go:build !windows

package agent

// CheckHostLog tells whether a log is there. One that this account may not read
// is reported later, with the answer about a test.
func CheckHostLog(log string) error { return logFile(log) }

func searchHostLog(log string, tokens []string) (map[string]Found, error) {
	return SearchLog(log, tokens)
}
