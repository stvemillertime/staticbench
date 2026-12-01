package rulesrc

import (
	"fmt"
	"slices"
	"strings"
)

// Bundles: a rule with everything it needs. The exporter's
// --standalone output, the publish step's index scan and `rule export`
// all start from a rule's closure: the rule, the rules its condition
// references (the set's private helpers and the prelude's), transitively,
// in definition order, and the modules any of them use.

// BundleRule is one rule of a closure.
type BundleRule struct {
	Name    string
	File    string // relative to the set ("_global/prelude.yar" for a prelude helper)
	Line    int
	Text    string // from its first token to its closing brace
	Prelude bool
	Private bool
	Global  bool
}

// Bundle is a closure of rules over a set and its prelude.
type Bundle struct {
	// Rules in an order YARA-X accepts: every rule after the rules it
	// references (prelude helpers first).
	Rules []BundleRule
	// Imports are the modules the bundled rules use, in the prelude's
	// order (only modules the prelude imports are known).
	Imports []string
}

// Names lists the bundled rules' names.
func (b Bundle) Names() []string {
	out := make([]string, len(b.Rules))
	for i, r := range b.Rules {
		out[i] = r.Name
	}
	return out
}

// Body is the bundle's rules without imports: what compiles against the
// prelude when the prelude helpers are left out (withPrelude false), or
// on its own after Imports (withPrelude true).
func (b Bundle) Body(withPrelude bool) string {
	var s strings.Builder
	for _, r := range b.Rules {
		if r.Prelude && !withPrelude {
			continue
		}
		if s.Len() > 0 {
			s.WriteString("\n\n")
		}
		s.WriteString(r.Text)
	}
	if s.Len() > 0 {
		s.WriteByte('\n')
	}
	return s.String()
}

// Standalone is the bundle as one self-contained source: the import lines
// it needs, the prelude helpers and set rules it uses, then the rules.
// It compiles without the prelude (the exporter
// inlines the imports and helpers a rule uses).
func (b Bundle) Standalone(header string) string {
	var s strings.Builder
	if header != "" {
		for _, l := range strings.Split(strings.TrimRight(header, "\n"), "\n") {
			s.WriteString("// " + l + "\n")
		}
		s.WriteByte('\n')
	}
	for _, m := range b.Imports {
		fmt.Fprintf(&s, "import %q\n", m)
	}
	if len(b.Imports) > 0 {
		s.WriteByte('\n')
	}
	s.WriteString(b.Body(true))
	return s.String()
}

// bundleEntry is a rule found while building a closure.
type bundleEntry struct {
	RuleText
	file    string
	raw     string
	prelude bool
}

// Closure builds the bundle of the named rules of src: each named rule
// (which must be in the set, not the prelude) with every rule it depends
// on. Global rules of the set and the prelude are included as well, since
// they constrain every rule. Names keep their order among the set's
// rules; helpers come before the rules that use them.
func (src *Source) Closure(names []string) (Bundle, error) {
	var all []bundleEntry
	byName := map[string]int{}
	add := func(f File, prelude bool) error {
		p, err := split(f.Raw)
		if err != nil {
			return fmt.Errorf("rulesets: %s: %w", f.Rel, err)
		}
		for _, r := range p.rules {
			if j, dup := byName[r.Name]; dup {
				return fmt.Errorf("rulesets: %s:%d: duplicate rule %s (first in %s)", f.Rel, r.Line, r.Name, all[j].file)
			}
			byName[r.Name] = len(all)
			all = append(all, bundleEntry{RuleText: r, file: f.Rel, raw: f.Raw, prelude: prelude})
		}
		return nil
	}
	if err := add(src.Prelude, true); err != nil {
		return Bundle{}, err
	}
	for _, f := range src.Files {
		if err := add(f, false); err != nil {
			return Bundle{}, err
		}
	}
	var out Bundle
	done := make([]bool, len(all))
	visiting := make([]bool, len(all))
	var visit func(i int)
	visit = func(i int) {
		if done[i] || visiting[i] {
			return // YARA-X rejects cycles; never loop on one
		}
		visiting[i] = true
		for _, ref := range all[i].Refs {
			if j, ok := byName[ref.Name]; ok && j != i {
				visit(j)
			}
		}
		visiting[i] = false
		done[i] = true
		e := all[i]
		text := ""
		if e.End <= len(e.raw) && e.Start < e.End {
			text = e.raw[e.Start:e.End]
		}
		out.Rules = append(out.Rules, BundleRule{Name: e.Name, File: e.file, Line: e.Line, Text: text,
			Prelude: e.prelude, Private: e.Private, Global: e.Global})
	}
	for i, e := range all {
		if e.Global {
			visit(i)
		}
	}
	for _, n := range names {
		i, ok := byName[n]
		if !ok || all[i].prelude {
			return Bundle{}, fmt.Errorf("%w: %s/%s", ErrNoRule, src.Set.Name, n)
		}
		visit(i)
	}
	// Prelude helpers first, keeping the dependency order within each part.
	slices.SortStableFunc(out.Rules, func(a, b BundleRule) int {
		switch {
		case a.Prelude == b.Prelude:
			return 0
		case a.Prelude:
			return -1
		}
		return 1
	})
	used := map[string]bool{}
	for _, r := range out.Rules {
		for _, ref := range all[byName[r.Name]].Refs {
			used[ref.Name] = true
		}
	}
	for _, m := range src.PreludeImports {
		if used[m] && !slices.Contains(out.Imports, m) {
			out.Imports = append(out.Imports, m)
		}
	}
	return out, nil
}

// MetaPair is one meta entry as written: the value keeps its quotes for a
// string ("\"loaderx\"") and is bare for numbers and booleans.
type MetaPair struct {
	Key, Value string
}

// Text is the value without quotes or escapes, for display.
func (m MetaPair) Text() string {
	v := m.Value
	if len(v) >= 2 && v[0] == '"' && v[len(v)-1] == '"' {
		v = v[1 : len(v)-1]
		r := strings.NewReplacer(`\"`, `"`, `\\`, `\`, `\n`, "\n", `\t`, "\t")
		return r.Replace(v)
	}
	return v
}

// RuleMeta is one rule's meta section and tags.
type RuleMeta struct {
	Name    string
	Line    int
	Private bool
	Global  bool
	Tags    []string
	Meta    []MetaPair
}

// Get is the first value of key ("" when absent), unquoted.
func (r RuleMeta) Get(key string) string {
	for _, m := range r.Meta {
		if m.Key == key {
			return m.Text()
		}
	}
	return ""
}

// All lists every value of key, unquoted, with list values (a string of
// comma- or space-separated items, the wizard's "list" type) split.
func (r RuleMeta) All(key string) []string {
	var out []string
	for _, m := range r.Meta {
		if m.Key != key {
			continue
		}
		for _, f := range strings.FieldsFunc(m.Text(), func(c rune) bool { return c == ',' || c == ' ' || c == ';' }) {
			if !slices.Contains(out, f) {
				out = append(out, f)
			}
		}
	}
	return out
}

// ReadMeta lists each rule's meta entries and tags, without compiling.
// Like the rest of the lexer, it only reads; YARA-X decides validity.
func ReadMeta(src string) ([]RuleMeta, error) {
	toks, err := tokenize(src)
	if err != nil {
		return nil, err
	}
	p, err := split(src)
	if err != nil {
		return nil, err
	}
	var out []RuleMeta
	ti := 0
	for _, r := range p.rules {
		rm := RuleMeta{Name: r.Name, Line: r.Line, Private: r.Private, Global: r.Global}
		for ti < len(toks) && toks[ti].start < r.Start {
			ti++
		}
		j := ti
		for j < len(toks) && toks[j].end <= r.End && !(toks[j].kind == tPunct && toks[j].text == "{") {
			if toks[j].kind == tWord && j > 0 && toks[j-1].text != "rule" && toks[j].text != "rule" &&
				toks[j].text != "private" && toks[j].text != "global" && toks[j].text != r.Name {
				rm.Tags = append(rm.Tags, toks[j].text)
			}
			j++
		}
		inMeta := false
		for j++; j < len(toks) && toks[j].end <= r.End; j++ {
			t := toks[j]
			if t.kind == tWord && j+1 < len(toks) && toks[j+1].text == ":" {
				switch t.text {
				case "meta":
					inMeta = true
					j++
					continue
				case "strings", "condition":
					inMeta = false
				}
			}
			if !inMeta || t.kind != tWord || j+2 >= len(toks) || toks[j+1].text != "=" {
				continue
			}
			v := toks[j+2]
			val := v.text
			if v.kind == tPunct && v.text == "-" && j+3 < len(toks) { // a negative number
				val = "-" + toks[j+3].text
				j++
			}
			rm.Meta = append(rm.Meta, MetaPair{Key: t.text, Value: val})
			j += 2
		}
		ti = j
		out = append(out, rm)
	}
	return out, nil
}

// ReadRules reads the set's rules with their source hashes and guards
// without compiling (the detection library's status check). It works on
// a copy, so the source can still be compiled afterwards.
func (src *Source) ReadRules() ([]Rule, error) {
	c := *src
	c.Files = append([]File(nil), src.Files...)
	c.Notes = nil
	c.Rules = nil
	if err := c.Prepare(); err != nil {
		return nil, err
	}
	if err := c.ComputeRules(); err != nil {
		return nil, err
	}
	return c.Rules, nil
}
