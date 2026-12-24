package scope

import (
	"strings"
	"testing"
	"time"

	"github.com/Mrutyunjaya98Gouda/provefire/internal/drill"
)

const good = `schema: 1
owner: Example Ltd
approved_by: A. Admin
approved: 2026-12-01
expires: 2026-12-31
hosts:
  - hostname: web-1
    machine_id: abc
risk: [read-only]
`

func day(s string) time.Time {
	t, _ := time.Parse(time.DateOnly, s)
	return t
}

func TestAllowHost(t *testing.T) {
	s, err := Parse([]byte(good))
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name, id, on string
		ok           bool
	}{
		{"web-1", "abc", "2026-12-10", true},
		{"web-1", "abc", "2026-12-31", true},
		{"web-1", "abc", "2027-01-01", false},
		{"web-1", "abc", "2026-11-30", false},
		{"web-1", "other", "2026-12-10", false},
		{"web-2", "abc", "2026-12-10", false},
		{"", "", "2026-12-10", false},
	} {
		if err := s.AllowHost(c.name, c.id, day(c.on)); (err == nil) != c.ok {
			t.Errorf("%+v: %v", c, err)
		}
	}
}

func TestAllowDrill(t *testing.T) {
	s, _ := Parse([]byte(good))
	pinned := strings.Repeat("a", 64)
	s.Drills = []Pin{{ID: "x", SHA256: pinned}}
	for _, c := range []struct {
		d  drill.Drill
		ok bool
	}{
		{drill.Drill{Risk: "read-only", Builtin: true}, true},
		{drill.Drill{Risk: "workspace", Builtin: true}, false},
		{drill.Drill{Risk: "read-only", Builtin: true, NeedsRoot: true}, false},
		{drill.Drill{Risk: "read-only"}, false},
		{drill.Drill{Risk: "read-only", Digest: pinned}, true},
	} {
		if err := s.AllowDrill(&c.d); (err == nil) != c.ok {
			t.Errorf("%+v: %v", c.d, err)
		}
	}
}

func TestParseRefuses(t *testing.T) {
	for _, c := range [][2]string{
		{"owner: Example Ltd", "owner: ''"},
		{"approved_by: A. Admin", ""},
		{"expires: 2026-12-31", "expires: 2028-12-31"},
		{"expires: 2026-12-31", "expires: 2026-11-01"},
		{"hostname: web-1", "hostname: 'web-*'"},
		{"risk: [read-only]", "risk: [anything]"},
		{"risk: [read-only]", "risk: []"},
		{"schema: 1", "schema: 1\nextra: 1"},
	} {
		if _, err := Parse([]byte(strings.Replace(good, c[0], c[1], 1))); err == nil {
			t.Errorf("accepted %q", c[1])
		}
	}
}

func FuzzParse(f *testing.F) {
	f.Add([]byte(good))
	f.Fuzz(func(t *testing.T, b []byte) {
		s, err := Parse(b)
		if err != nil {
			return
		}
		if s.AllowHost("", "", s.Approved.Time) == nil || s.Expires.Sub(s.Approved.Time) > MaxLifetime {
			t.Errorf("accepted %+v", s)
		}
	})
}
