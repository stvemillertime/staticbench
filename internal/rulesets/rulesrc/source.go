package rulesrc

import (
	"fmt"
	"strings"
)

// This file is a small YARA lexer: just enough to find top-level import
// lines, split a file into rules, normalize each rule's text and list the
// identifiers its condition references. It never decides whether a rule is
// valid; YARA-X does that, and the splitter runs only on sources YARA-X
// compiled (or on the prelude before it is compiled, where a lexer error is
// reported as such).

type tokKind uint8

const (
	tWord   tokKind = iota // identifier, keyword or number
	tString                // "..." with escapes
	tRegex                 // /.../flags
	tPatRef                // $a, #a, @a, !a, $a*, $
	tPunct                 // any other single byte
)

type token struct {
	kind       tokKind
	text       string
	start, end int // byte offsets in the source
	line       int // 1-based
}

func isWordByte(c byte) bool {
	return c == '_' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

// LexError is a lexer failure with its line.
type LexError struct {
	Line int
	Msg  string
}

func (e *LexError) Error() string { return fmt.Sprintf("line %d: %s", e.Line, e.Msg) }

// tokenize splits src into tokens, dropping whitespace and comments.
func tokenize(src string) ([]token, error) {
	var toks []token
	line := 1
	emit := func(k tokKind, start, end, ln int) {
		toks = append(toks, token{kind: k, text: src[start:end], start: start, end: end, line: ln})
	}
	for i := 0; i < len(src); {
		c := src[i]
		switch {
		case c == '\n':
			line++
			i++
		case c == ' ' || c == '\t' || c == '\r' || c == '\f' || c == '\v':
			i++
		case c == '/' && i+1 < len(src) && src[i+1] == '/':
			for i < len(src) && src[i] != '\n' {
				i++
			}
		case c == '/' && i+1 < len(src) && src[i+1] == '*':
			end := strings.Index(src[i+2:], "*/")
			if end < 0 {
				return nil, &LexError{line, "unterminated comment"}
			}
			line += strings.Count(src[i:i+2+end+2], "\n")
			i += 2 + end + 2
		case c == '"':
			j, err := scanQuoted(src, i, '"', line)
			if err != nil {
				return nil, err
			}
			emit(tString, i, j, line)
			i = j
		case c == '/': // YARA divides with '\', so any other '/' opens a regex
			j, err := scanQuoted(src, i, '/', line)
			if err != nil {
				return nil, err
			}
			for j < len(src) && src[j] >= 'a' && src[j] <= 'z' { // flags: i, s
				j++
			}
			emit(tRegex, i, j, line)
			i = j
		case (c == '$' || c == '#' || c == '@' || c == '!') && (c == '$' || i+1 < len(src) && (isWordByte(src[i+1]) || src[i+1] == '*')):
			j := i + 1
			for j < len(src) && isWordByte(src[j]) {
				j++
			}
			if j < len(src) && src[j] == '*' {
				j++
			}
			emit(tPatRef, i, j, line)
			i = j
		case isWordByte(c):
			j := i
			for j < len(src) && isWordByte(src[j]) {
				j++
			}
			emit(tWord, i, j, line)
			i = j
		default:
			emit(tPunct, i, i+1, line)
			i++
		}
	}
	return toks, nil
}

// scanQuoted returns the offset just past the closing quote of the literal
// that opens at src[i].
func scanQuoted(src string, i int, quote byte, line int) (int, error) {
	for j := i + 1; j < len(src); j++ {
		switch src[j] {
		case '\\':
			j++
		case '\n':
			return 0, &LexError{line, "unterminated literal"}
		case quote:
			return j + 1, nil
		}
	}
	return 0, &LexError{line, "unterminated literal"}
}

// Import is a top-level import line.
type Import struct {
	Module     string
	Line       int
	start, end int // the bytes from "import" through the module string
}

// Ref is a condition's reference to another rule by name. YARA-X 1.23
// has no rule-name wildcards in "of" expressions (any of (Foo*) is a
// syntax error), so names are exact.
type Ref struct {
	Name string
}

// RuleText is one rule as the splitter sees it.
type RuleText struct {
	Name    string
	Line    int
	Private bool
	Global  bool
	Norm    string // the rule's tokens joined by single spaces; comments dropped
	// Logic is what the rule matches, as tokens: its modifiers (private,
	// global), its strings section and its condition. The name, the tags,
	// the meta section and the comments are not in it, so editing those
	// is not a change of the rule (Rule.SourceHash).
	Logic string
	Refs  []Ref       // identifiers in the condition that may name rules
	Mods  []ModuleUse // known modules the condition names (pe in pe.is_dll())
	guard []guardTerm
	// Start and End are the rule's byte range in its file: its first
	// token ("private", "global" or "rule") to its closing brace.
	Start, End int
}

// parsed is a split source file.
type parsed struct {
	imports []Import
	rules   []RuleText
}

// split tokenizes src and splits it into imports and rules.
func split(src string) (parsed, error) {
	toks, err := tokenize(src)
	if err != nil {
		return parsed{}, err
	}
	var p parsed
	for i := 0; i < len(toks); {
		t := toks[i]
		if t.kind == tWord && (t.text == "import" || t.text == "include") {
			if i+1 >= len(toks) || toks[i+1].kind != tString {
				return p, &LexError{t.line, t.text + " without a string"}
			}
			if t.text == "include" {
				return p, &LexError{t.line, "include is not supported: every rule file is compiled on its own"}
			}
			s := toks[i+1]
			p.imports = append(p.imports, Import{Module: s.text[1 : len(s.text)-1], Line: t.line, start: t.start, end: s.end})
			i += 2
			continue
		}
		r, next, err := splitRule(toks, i)
		if err != nil {
			return p, err
		}
		p.rules = append(p.rules, r)
		i = next
	}
	return p, nil
}

// splitRule reads one rule starting at toks[i] and returns the index after
// its closing brace.
func splitRule(toks []token, i int) (RuleText, int, error) {
	first := i
	r := RuleText{Line: toks[i].line}
	for i < len(toks) && toks[i].kind == tWord && (toks[i].text == "private" || toks[i].text == "global") {
		r.Private = r.Private || toks[i].text == "private"
		r.Global = r.Global || toks[i].text == "global"
		i++
	}
	if i+1 >= len(toks) || toks[i].kind != tWord || toks[i].text != "rule" || toks[i+1].kind != tWord {
		return r, 0, &LexError{toks[min(i, len(toks)-1)].line, "expected a rule"}
	}
	r.Name = toks[i+1].text
	i += 2
	for i < len(toks) && !(toks[i].kind == tPunct && toks[i].text == "{") {
		i++ // ": tag1 tag2"
	}
	if i >= len(toks) {
		return r, 0, &LexError{r.Line, "rule " + r.Name + " has no body"}
	}
	depth, cond := 0, -1
	end := -1
	for j := i; j < len(toks); j++ {
		t := toks[j]
		if t.kind != tPunct {
			if depth == 1 && cond < 0 && t.kind == tWord && t.text == "condition" && j+1 < len(toks) && toks[j+1].text == ":" {
				cond = j + 2
			}
			continue
		}
		switch t.text {
		case "{":
			depth++
		case "}":
			depth--
		}
		if depth == 0 {
			end = j
			break
		}
	}
	if end < 0 {
		return r, 0, &LexError{r.Line, "rule " + r.Name + " is not closed"}
	}
	var b strings.Builder
	for j := first; j <= end; j++ {
		if j > first {
			b.WriteByte(' ')
		}
		b.WriteString(toks[j].text)
	}
	r.Norm = b.String()
	r.Logic = logicOf(toks, first, i, end)
	r.Start, r.End = toks[first].start, toks[end].end
	if cond >= 0 {
		r.Refs = condRefs(toks[cond:end])
		r.Mods = condModules(toks[cond:end])
		r.guard = condGuardTerms(toks[cond:end])
	}
	return r, end + 1, nil
}

// logicOf joins the tokens of a rule that decide what it matches: the
// modifiers before "rule" (toks[first:]), and the body (toks[open] is its
// "{", toks[end] its "}") without the meta section. The meta section runs
// from "meta:" to "strings:" or "condition:", and only before them: a
// meta key is followed by "=", never by ":".
func logicOf(toks []token, first, open, end int) string {
	var b strings.Builder
	add := func(s string) {
		if b.Len() > 0 {
			b.WriteByte(' ')
		}
		b.WriteString(s)
	}
	for j := first; j < open && toks[j].kind == tWord && toks[j].text != "rule"; j++ {
		add(toks[j].text)
	}
	section := func(j int, name string) bool {
		return toks[j].kind == tWord && toks[j].text == name && j+1 < end && toks[j+1].kind == tPunct && toks[j+1].text == ":"
	}
	inMeta, body := false, false
	for j := open; j <= end; j++ {
		if !body {
			switch {
			case section(j, "strings"), section(j, "condition"):
				inMeta, body = false, true
			case section(j, "meta"):
				inMeta = true
			}
		}
		if !inMeta {
			add(toks[j].text)
		}
	}
	return b.String()
}

// condRefs lists the identifiers in a condition that could name a rule:
// words that start with a letter or '_' and do not follow a '.'.
// Over-matching (keywords, module names) is harmless: a reference only
// counts when a rule has that name.
func condRefs(toks []token) []Ref {
	var refs []Ref
	seen := map[Ref]bool{}
	for j, t := range toks {
		if t.kind != tWord || t.text[0] >= '0' && t.text[0] <= '9' {
			continue
		}
		if j > 0 && toks[j-1].kind == tPunct && toks[j-1].text == "." {
			continue
		}
		ref := Ref{Name: t.text}
		if !seen[ref] {
			seen[ref] = true
			refs = append(refs, ref)
		}
	}
	return refs
}

// stripImports blanks the given import lines, keeping every newline so
// line numbers in compiler messages still match the file.
func stripImports(src string, imps []Import) string {
	if len(imps) == 0 {
		return src
	}
	b := []byte(src)
	for _, im := range imps {
		for k := im.start; k < im.end; k++ {
			if b[k] != '\n' {
				b[k] = ' '
			}
		}
	}
	return string(b)
}
