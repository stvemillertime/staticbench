package rulesrc

import (
	"fmt"
	"strings"
)

// ShadowSuffix names a rule's near-miss shadow: <rule>__nearmiss.
const ShadowSuffix = "__nearmiss"

// PatternDef is one pattern of a rule's strings section as written.
type PatternDef struct {
	ID   string   // "$s1" ("$" for an anonymous pattern)
	Line int      // in the source
	Body string   // the value: "..." with escapes, /regex/flags or { hex }
	Mods []string // modifier words (ascii, wide, nocase, xor, base64, …)
}

// RuleParts is a rule read from its source for the corpus test:
// its patterns, the raw text of its strings section, and
// the top-level conjuncts of its condition that the scanner's guard
// reader understands.
type RuleParts struct {
	Name            string
	Line            int
	Private, Global bool
	Patterns        []PatternDef
	// Strings is the strings section's body exactly as written ("" when
	// the rule has none).
	Strings string
	// GuardTerms are the condition's top-level "and" conjuncts that are a
	// bare identifier (a helper such as is_pe or another rule) or a
	// filesize comparison with a literal, as written. Nil when the
	// condition has a top-level "or".
	GuardTerms []string
	// Cond is the condition exactly as written; Tags the rule's tags
	// (a rule copy becomes a wizard variant with its strings
	// and condition).
	Cond string
	Tags []string
	// Start and End are the rule's byte range in src (RuleText's).
	Start, End int
}

// ParseRules reads every rule of src (no imports expected; import lines
// are skipped).
func ParseRules(src string) ([]RuleParts, error) {
	p, err := split(src)
	if err != nil {
		return nil, err
	}
	toks, err := tokenize(src)
	if err != nil {
		return nil, err
	}
	out := make([]RuleParts, 0, len(p.rules))
	for _, r := range p.rules {
		var rt []token
		for _, t := range toks {
			if t.start >= r.Start && t.end <= r.End {
				rt = append(rt, t)
			}
		}
		out = append(out, ruleParts(src, r, rt))
	}
	return out, nil
}

func ruleParts(src string, r RuleText, toks []token) RuleParts {
	rp := RuleParts{Name: r.Name, Line: r.Line, Private: r.Private, Global: r.Global, Start: r.Start, End: r.End}
	open := -1
	for i, t := range toks {
		if t.kind == tPunct && t.text == "{" {
			open = i
			break
		}
	}
	if open < 0 || len(toks) < 2 {
		return rp
	}
	for i := 0; i < open; i++ {
		if toks[i].kind == tPunct && toks[i].text == ":" {
			for _, t := range toks[i+1 : open] {
				if t.kind == tWord {
					rp.Tags = append(rp.Tags, t.text)
				}
			}
			break
		}
	}
	body := toks[open+1 : len(toks)-1] // inside the rule's braces
	// Section keywords at depth 0 of the body.
	sec := map[string]int{}
	depth := 0
	for i, t := range body {
		switch {
		case t.kind == tPunct && (t.text == "{" || t.text == "(" || t.text == "["):
			depth++
		case t.kind == tPunct && (t.text == "}" || t.text == ")" || t.text == "]"):
			depth--
		case depth == 0 && t.kind == tWord && i+1 < len(body) && body[i+1].text == ":" &&
			(t.text == "meta" || t.text == "strings" || t.text == "condition"):
			if _, dup := sec[t.text]; !dup {
				sec[t.text] = i
			}
		}
	}
	si, hasStrings := sec["strings"]
	ci, hasCond := sec["condition"]
	if hasStrings {
		end := len(body)
		if hasCond && ci > si {
			end = ci
		}
		st := body[si+2 : end]
		if len(st) > 0 {
			rp.Strings = src[st[0].start:st[len(st)-1].end]
		}
		rp.Patterns = patternDefs(src, st)
	}
	if hasCond {
		ct := body[ci+2:]
		rp.GuardTerms = guardTermTexts(src, ct)
		if len(ct) > 0 {
			rp.Cond = src[ct[0].start:ct[len(ct)-1].end]
		}
	}
	return rp
}

// patternDefs splits a strings section's tokens into patterns: each starts
// at a "$x =" pair.
func patternDefs(src string, st []token) []PatternDef {
	var starts []int
	for i := 0; i+1 < len(st); i++ {
		if st[i].kind == tPatRef && st[i].text[0] == '$' && st[i+1].kind == tPunct && st[i+1].text == "=" {
			starts = append(starts, i)
		}
	}
	var out []PatternDef
	for n, s := range starts {
		end := len(st)
		if n+1 < len(starts) {
			end = starts[n+1]
		}
		val := st[s+2 : end]
		d := PatternDef{ID: st[s].text, Line: st[s].line}
		if len(val) == 0 {
			out = append(out, d)
			continue
		}
		// The body: one literal or regex, or a brace-balanced hex string.
		b := 1
		if val[0].kind == tPunct && val[0].text == "{" {
			depth := 0
			for b = 0; b < len(val); b++ {
				if val[b].kind == tPunct && val[b].text == "{" {
					depth++
				} else if val[b].kind == tPunct && val[b].text == "}" {
					depth--
					if depth == 0 {
						b++
						break
					}
				}
			}
		}
		b = min(b, len(val))
		d.Body = src[val[0].start:val[b-1].end]
		depth := 0
		for _, t := range val[b:] {
			switch {
			case t.kind == tPunct && t.text == "(":
				depth++
			case t.kind == tPunct && t.text == ")":
				depth--
			case depth == 0 && t.kind == tWord:
				d.Mods = append(d.Mods, t.text)
			}
		}
		out = append(out, d)
	}
	return out
}

// guardTermTexts is condGuardTerms keeping each term's text.
func guardTermTexts(src string, toks []token) []string {
	var terms []string
	depth, start := 0, 0
	flush := func(end int) {
		c := toks[start:end]
		start = end + 1
		if len(c) == 0 {
			return
		}
		if len(c) == 1 && (c[0].text == "true" || c[0].text == "false") {
			return
		}
		if _, ok := guardTermOf(c); ok {
			terms = append(terms, src[c[0].start:c[len(c)-1].end])
		}
	}
	for j, t := range toks {
		switch {
		case t.kind == tPunct && (t.text == "(" || t.text == "[" || t.text == "{"):
			depth++
		case t.kind == tPunct && (t.text == ")" || t.text == "]" || t.text == "}"):
			depth--
			if depth < 0 {
				return nil
			}
		case depth == 0 && t.kind == tWord && t.text == "or":
			return nil
		case depth == 0 && t.kind == tWord && t.text == "and":
			flush(j)
		}
	}
	if depth != 0 {
		return nil
	}
	flush(len(toks))
	if terms == nil {
		terms = []string{}
	}
	return terms
}

// Shadow is the near-miss shadow of a rule:
// the same strings, and a condition of the rule's guard
// terms and "any of them". YARA-X reports only matching rules, so a file
// where the shadow matches and the rule does not is a near-miss, with
// exactly the patterns that hit. Keeping the guard terms keeps the
// scanner's file-type and filesize narrowing. ok is false for a rule with
// no patterns, or a private or global rule.
func (rp RuleParts) Shadow() (name, text string, ok bool) {
	if len(rp.Patterns) == 0 || rp.Strings == "" || rp.Private || rp.Global {
		return "", "", false
	}
	name = rp.Name + ShadowSuffix
	cond := append(append([]string{}, rp.GuardTerms...), "any of them")
	var b strings.Builder
	fmt.Fprintf(&b, "rule %s\n{\n    strings:\n        %s\n    condition:\n        %s\n}\n", name, rp.Strings, strings.Join(cond, "\n        and "))
	return name, b.String(), true
}

// TextSource is the Source of rule text src in namespace against
// prelude, as the corpus test's draft and its shadows are compiled
// (rulesets.CompileText), without its cache key.
func TextSource(namespace, prelude, src string) (*Source, error) {
	s := &Source{Set: Set{Name: namespace, Role: RoleDrafts}, Prelude: File{Rel: PreludeRel, Raw: prelude, Src: prelude}}
	var err error
	if s.Prelude.parsed, err = split(prelude); err != nil {
		return nil, fmt.Errorf("rulesets: %s: %w", PreludeRel, err)
	}
	for _, im := range s.Prelude.imports {
		s.PreludeImports = append(s.PreludeImports, im.Module)
	}
	s.Files = []File{{Rel: DraftOrigin, Raw: src}}
	return s, nil
}

// StripImports blanks a rule file's import lines (rules never carry
// imports; the prelude supplies them), keeping line numbers.
func StripImports(src string) (string, error) {
	p, err := split(src)
	if err != nil {
		return "", err
	}
	return stripImports(src, p.imports), nil
}

// RenameRule renames rule old to name in src: the identifier after
// "rule" only (YARA-X conditions cannot reference the rule itself, and a
// rule with another rule's name in its condition refers to that rule).
// It is how A/B variants of one rule share a compiled set.
func RenameRule(src, old, name string) (string, error) {
	toks, err := tokenize(src)
	if err != nil {
		return "", err
	}
	for i := 0; i+1 < len(toks); i++ {
		t, n := toks[i], toks[i+1]
		if t.kind == tWord && t.text == "rule" && n.kind == tWord && n.text == old {
			return src[:n.start] + name + src[n.end:], nil
		}
	}
	return "", fmt.Errorf("rulesets: no rule %s", old)
}
