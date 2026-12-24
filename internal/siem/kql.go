package siem

import (
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"unicode"
)

// This file reads the part of Kibana's query language that detection rules use
// most. It only finds candidates for a change: whether one works is always
// tried in Elastic itself.

var errKQL = errors.New("this query is written in a way that ProveFire cannot change")

type kqlKind int

const (
	kqlLeaf kqlKind = iota
	kqlAnd
	kqlOr
	kqlNot
)

// kql is a query, or the values of one field.
type kql struct {
	kind       kqlKind
	kids       []*kql
	start, end int // the place in the text

	field  string // of a leaf of a query
	op     string // : < <= > >=
	values *kql   // of a leaf of a query

	value string // of a leaf of the values
	bare  bool   // not in quotes, so * stands for anything
}

type kqlWord struct {
	text       string
	quoted     bool
	start, end int
}

func kqlWords(s string) ([]kqlWord, error) {
	var out []kqlWord
	for i := 0; i < len(s); {
		c := s[i]
		start := i
		switch {
		case unicode.IsSpace(rune(c)):
			i++
		case c == '"':
			var b strings.Builder
			for i++; i < len(s) && s[i] != '"'; i++ {
				if s[i] == '\\' && i+1 < len(s) {
					i++
					switch s[i] {
					case 'n':
						b.WriteByte('\n')
						continue
					case 't':
						b.WriteByte('\t')
						continue
					case 'r':
						b.WriteByte('\r')
						continue
					case 'u':
						return nil, errKQL
					}
				}
				b.WriteByte(s[i])
			}
			if i == len(s) {
				return nil, errKQL
			}
			i++
			out = append(out, kqlWord{b.String(), true, start, i})
		case strings.IndexByte("():", c) >= 0:
			i++
			out = append(out, kqlWord{string(c), false, start, i})
		case c == '<' || c == '>':
			i++
			if i < len(s) && s[i] == '=' {
				i++
			}
			out = append(out, kqlWord{s[start:i], false, start, i})
		case strings.IndexByte("{}\\", c) >= 0:
			return nil, errKQL
		default:
			for i < len(s) && !unicode.IsSpace(rune(s[i])) && strings.IndexByte("():<>\"{}\\", s[i]) < 0 {
				i++
			}
			if i < len(s) && s[i] == '\\' {
				return nil, errKQL
			}
			out = append(out, kqlWord{s[start:i], false, start, i})
		}
	}
	return out, nil
}

type kqlParser struct {
	words []kqlWord
	depth int
}

func parseKQL(s string) (*kql, error) {
	words, err := kqlWords(s)
	if err != nil {
		return nil, err
	}
	p := &kqlParser{words: words}
	n, err := p.join(kqlOr, p.leaf)
	if err == nil && len(p.words) > 0 {
		err = errKQL
	}
	return n, err
}

func (p *kqlParser) next(text string) bool {
	return len(p.words) > 0 && !p.words[0].quoted && strings.EqualFold(p.words[0].text, text)
}

func (p *kqlParser) take() (w kqlWord, ok bool) {
	if len(p.words) == 0 {
		return w, false
	}
	w, p.words = p.words[0], p.words[1:]
	return w, true
}

func (p *kqlParser) join(kind kqlKind, leaf func() (*kql, error)) (*kql, error) {
	if p.depth++; p.depth > 200 {
		return nil, errKQL
	}
	defer func() { p.depth-- }()
	word, one := "or", func() (*kql, error) { return p.join(kqlAnd, leaf) }
	if kind == kqlAnd {
		word, one = "and", func() (*kql, error) { return p.single(leaf) }
	}
	n, err := one()
	if err != nil || !p.next(word) {
		return n, err
	}
	n = &kql{kind: kind, kids: []*kql{n}, start: n.start}
	for p.next(word) {
		p.take()
		k, err := one()
		if err != nil {
			return nil, err
		}
		n.kids, n.end = append(n.kids, k), k.end
	}
	return n, nil
}

func (p *kqlParser) single(leaf func() (*kql, error)) (*kql, error) {
	switch {
	case p.next("not"):
		w, _ := p.take()
		if p.depth++; p.depth > 200 {
			return nil, errKQL
		}
		defer func() { p.depth-- }()
		k, err := p.single(leaf)
		if err != nil {
			return nil, err
		}
		return &kql{kind: kqlNot, kids: []*kql{k}, start: w.start, end: k.end}, nil
	case p.next("("):
		w, _ := p.take()
		n, err := p.join(kqlOr, leaf)
		if err != nil {
			return nil, err
		}
		if !p.next(")") {
			return nil, errKQL
		}
		last, _ := p.take()
		n.start, n.end = w.start, last.end
		return n, nil
	}
	return leaf()
}

func (p *kqlParser) leaf() (*kql, error) {
	f, ok := p.take()
	op, ok2 := p.take()
	if !ok || !ok2 || f.quoted || op.quoted || strings.ContainsAny(f.text, "*():<>") || strings.IndexByte(":<>", op.text[0]) < 0 {
		return nil, errKQL
	}
	v, err := p.single(p.value)
	if err != nil {
		return nil, err
	}
	return &kql{field: f.text, op: op.text, values: v, start: f.start, end: v.end}, nil
}

func (p *kqlParser) value() (*kql, error) {
	w, ok := p.take()
	if !ok || !w.quoted && strings.IndexByte("():<>", w.text[0]) >= 0 {
		return nil, errKQL
	}
	return &kql{value: w.text, bare: !w.quoted, start: w.start, end: w.end}, nil
}

// values lists what an event holds in a field.
func values(v any) []string {
	switch x := v.(type) {
	case nil:
		return nil
	case string:
		return []string{x}
	case []any:
		var out []string
		for _, y := range x {
			out = append(out, values(y)...)
		}
		return out
	case map[string]any:
		return nil
	case float64:
		return []string{strconv.FormatFloat(x, 'f', -1, 64)}
	case json.Number:
		return []string{x.String()}
	}
	return []string{fmt.Sprint(v)}
}

// holds tells whether the values of a field satisfy the leaf of a query.
func (n *kql) holds(have []string) bool {
	switch n.kind {
	case kqlAnd:
		for _, k := range n.kids {
			if !k.holds(have) {
				return false
			}
		}
		return true
	case kqlOr:
		for _, k := range n.kids {
			if k.holds(have) {
				return true
			}
		}
		return false
	case kqlNot:
		return !n.kids[0].holds(have)
	}
	for _, h := range have {
		if h == n.value || n.bare && wild(n.value, h) {
			return true
		}
	}
	return false
}

// wild compares with a pattern in which * stands for anything.
func wild(pattern, s string) bool {
	parts := strings.Split(pattern, "*")
	if len(parts) == 1 {
		return pattern == s
	}
	if !strings.HasPrefix(s, parts[0]) {
		return false
	}
	s = s[len(parts[0]):]
	for _, p := range parts[1 : len(parts)-1] {
		i := strings.Index(s, p)
		if i < 0 {
			return false
		}
		s = s[i+len(p):]
	}
	return strings.HasSuffix(s, parts[len(parts)-1])
}

// lacking returns the leaves that keep a query from matching an event: all of
// them of an "and", those of the closest branch of an "or". It fails if the
// event is left out on purpose, by a "not".
func (n *kql) lacking(event map[string]any) ([]*kql, bool) {
	switch n.kind {
	case kqlAnd:
		var out []*kql
		for _, k := range n.kids {
			l, ok := k.lacking(event)
			if !ok {
				return nil, false
			}
			out = append(out, l...)
		}
		return out, true
	case kqlOr:
		var best []*kql
		found := false
		for _, k := range n.kids {
			if l, ok := k.lacking(event); ok && (!found || len(l) < len(best)) {
				best, found = l, true
			}
		}
		return best, found
	case kqlNot:
		l, ok := n.kids[0].lacking(event)
		return nil, !ok || len(l) > 0
	}
	have := values(lookup(event, n.field))
	if n.op == ":" {
		if n.values.holds(have) {
			return nil, true
		}
		return []*kql{n}, true
	}
	// Numbers that are too small or too large are a decision of the author.
	if n.values.kind != kqlLeaf {
		return nil, false
	}
	limit, err := strconv.ParseFloat(n.values.value, 64)
	for _, h := range have {
		x, err2 := strconv.ParseFloat(h, 64)
		if err == nil && err2 == nil && (n.op == "<" && x < limit || n.op == "<=" && x <= limit || n.op == ">" && x > limit || n.op == ">=" && x >= limit) {
			return nil, true
		}
	}
	return nil, false
}

func kqlQuote(s string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`, "\r", `\r`, "\t", `\t`).Replace(s) + `"`
}
