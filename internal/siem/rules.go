package siem

import (
	"context"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
)

// Listed is a rule in a list to choose from.
type Listed struct {
	Ref     string `json:"ref"`
	Name    string `json:"name"`
	Enabled bool   `json:"enabled"`
}

// RuleLister is a system that can show its rules.
type RuleLister interface {
	// Rules returns rules whose name or number contains search. Without search it
	// returns those that name one of the ATT&CK techniques.
	Rules(ctx context.Context, techniques []string, search string) ([]Listed, error)
}

// MaxListed is the longest list that is returned.
const MaxListed = 50

// Rules reads all rules, because the filter language of Kibana would need the
// search text to be escaped.
func (e *Elastic) Rules(ctx context.Context, techniques []string, search string) ([]Listed, error) {
	var out []Listed
	const size = 500
	for page := 1; page <= 20; page++ {
		var list struct {
			Total int              `json:"total"`
			Data  []map[string]any `json:"data"`
		}
		path := "/api/detection_engine/rules/_find?sort_field=name&sort_order=asc&per_page=" + itoa(size) + "&page=" + itoa(page)
		if err := e.kb.call(ctx, http.MethodGet, path, nil, &list); err != nil {
			return nil, err
		}
		for _, r := range list.Data {
			ref, name := text(r, "rule_id"), text(r, "name")
			if (search == "" && names(r["threat"], techniques)) || (search != "" && (has(name, search) || has(ref, search))) {
				on, _ := r["enabled"].(bool)
				out = append(out, Listed{ref, name, on})
			}
		}
		if len(list.Data) < size || page*size >= list.Total || len(out) >= MaxListed {
			break
		}
	}
	return shorten(out), nil
}

func has(s, part string) bool { return strings.Contains(strings.ToLower(s), strings.ToLower(part)) }

// names tells whether a value from JSON holds one of the technique ids. An id
// such as T1087.001 also fits a rule for the whole technique T1087.
func names(v any, techniques []string) bool {
	switch x := v.(type) {
	case string:
		return slices.ContainsFunc(techniques, func(t string) bool { return x != "" && (x == t || strings.HasPrefix(t, x+".")) })
	case []any:
		return slices.ContainsFunc(x, func(y any) bool { return names(y, techniques) })
	case map[string]any:
		for _, y := range x {
			if names(y, techniques) {
				return true
			}
		}
	}
	return false
}

// shorten puts rules that are on first.
func shorten(l []Listed) []Listed {
	slices.SortStableFunc(l, func(a, b Listed) int {
		if a.Enabled == b.Enabled {
			return 0
		}
		if a.Enabled {
			return -1
		}
		return 1
	})
	return l[:min(len(l), MaxListed)]
}

// Rules asks the manager.
func (w *Wazuh) Rules(ctx context.Context, techniques []string, search string) ([]Listed, error) {
	type item struct {
		ID          int    `json:"id"`
		Level       int    `json:"level"`
		Status      string `json:"status"`
		Description string `json:"description"`
	}
	ask := func(q url.Values) ([]item, error) {
		var a struct {
			Data struct {
				Items []item `json:"affected_items"`
			} `json:"data"`
		}
		q.Set("limit", "100")
		err := w.call(ctx, http.MethodGet, "/rules?"+q.Encode(), nil, &a)
		return a.Data.Items, err
	}
	var queries []url.Values
	if search != "" {
		queries = append(queries, url.Values{"search": {search}})
	} else {
		for _, t := range techniques {
			queries = append(queries, url.Values{"mitre": {t}})
			if whole, _, sub := strings.Cut(t, "."); sub {
				queries = append(queries, url.Values{"mitre": {whole}})
			}
		}
	}
	out, seen := []Listed(nil), map[int]bool{}
	for _, q := range queries {
		items, err := ask(q)
		if err != nil {
			return nil, err
		}
		for _, i := range items {
			// A rule of level 0 never raises an alert.
			if !seen[i.ID] && i.Level > 0 {
				seen[i.ID] = true
				out = append(out, Listed{itoa(i.ID), i.Description, i.Status == "enabled"})
			}
		}
	}
	return shorten(out), nil
}

func itoa(n int) string { return strconv.Itoa(n) }
