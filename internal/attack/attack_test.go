package attack

import (
	"regexp"
	"slices"
	"testing"
)

func TestMatrix(t *testing.T) {
	id, seen, tactics := regexp.MustCompile(`^T[0-9]{4}(\.[0-9]{3})?$`), map[string]bool{}, map[string]bool{}
	for _, x := range Matrix.Tactics {
		tactics[x.Short] = x.ID != "" && x.Name != ""
	}
	for _, x := range Matrix.Techniques {
		if !id.MatchString(x.ID) || seen[x.ID] || x.Name == "" || len(x.Systems) == 0 || len(x.Tactics) == 0 {
			t.Errorf("%+v", x)
		}
		seen[x.ID] = true
		if slices.ContainsFunc(x.Tactics, func(s string) bool { return !tactics[s] }) {
			t.Errorf("%s belongs to an unknown tactic", x.ID)
		}
	}
	for x := range seen {
		if !seen[Main(x)] {
			t.Errorf("%s has no main technique", x)
		}
	}
	if len(seen) < 400 || Matrix.Version == "" {
		t.Errorf("only %d techniques", len(seen))
	}
}
