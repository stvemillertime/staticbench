package rulesrc

import (
	"errors"
	"fmt"
)

// ErrNoRule: the rule set has no rule of that name.
var ErrNoRule = errors.New("rulesets: no such rule")

// RuleSource is one rule's text exactly as written in its set, for the
// detection cart's "existing rule" item (a copy to start a variant from).
// It reads the set from disk; call it off the UI goroutine.
type RuleSource struct {
	Text string // from the rule's first token to its closing brace
	File string // relative to the set
	Line int
}

// FindRule reads rule name's source from the set named set under
// rulesetsDir.
func FindRule(rulesetsDir, set, name string) (RuleSource, error) {
	s, err := SetFor(rulesetsDir, set)
	if err != nil {
		return RuleSource{}, err
	}
	files, _, _, err := readSetFiles(s)
	if err != nil {
		return RuleSource{}, err
	}
	for _, f := range files {
		p, err := split(f.Raw)
		if err != nil {
			continue
		}
		for _, r := range p.rules {
			if r.Name == name && r.End <= len(f.Raw) && r.Start < r.End {
				return RuleSource{Text: f.Raw[r.Start:r.End], File: f.Rel, Line: r.Line}, nil
			}
		}
	}
	return RuleSource{}, fmt.Errorf("%w: %s/%s", ErrNoRule, set, name)
}

// RuleTexts is each rule of a source file by name: its text from "rule"
// to its closing brace, as written.
func RuleTexts(src string) map[string]string {
	p, err := split(src)
	if err != nil {
		return nil
	}
	out := make(map[string]string, len(p.rules))
	for _, r := range p.rules {
		if r.End <= len(src) && r.Start < r.End {
			out[r.Name] = src[r.Start:r.End]
		}
	}
	return out
}

// RuleNames lists the rules a source defines, in order.
func RuleNames(src string) ([]string, error) {
	p, err := split(src)
	if err != nil {
		return nil, err
	}
	out := make([]string, len(p.rules))
	for i, r := range p.rules {
		out[i] = r.Name
	}
	return out, nil
}

// SplitRules is every rule of a source file as the splitter sees it, in
// order: its name, its byte range, the rules its condition may name and
// the modules it uses. The file's import lines belong to no rule.
func SplitRules(src string) ([]RuleText, error) {
	p, err := split(src)
	if err != nil {
		return nil, err
	}
	out := p.rules[:0:0]
	for _, r := range p.rules {
		if r.End <= len(src) && r.Start < r.End {
			out = append(out, r)
		}
	}
	return out, nil
}
