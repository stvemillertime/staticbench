package wizard

import (
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"staticbench/internal/rulesets/rulesrc"
)

// Severity of a lint finding.
type Severity uint8

const (
	SevError   Severity = iota // the rule does not compile, or cannot be saved
	SevWarning                 // it compiles, but look at it
	SevInfo
)

// Finding is one lint result (wizard step 4).
type Finding struct {
	Sev  Severity
	Line int    // 1-based line in the rule text; 0 for the whole rule
	Code string // YARA-X's code ("E009", "slow_pattern") or the wizard's ("short_atom")
	Text string
}

func (f Finding) String() string {
	if f.Line > 0 {
		return fmt.Sprintf("line %d: %s", f.Line, f.Text)
	}
	return f.Text
}

// LintResult is the lint of one rendered rule.
type LintResult struct {
	Compiles bool
	Findings []Finding
}

// Errors counts the error findings.
func (l LintResult) Errors() int {
	n := 0
	for _, f := range l.Findings {
		if f.Sev == SevError {
			n++
		}
	}
	return n
}

// Modules YARA-X 1.25.0 knows (rulesrc.KnownModules); a condition naming
// an approved one the prelude does not import gets a clearer message than
// YARA-X's "unknown identifier". One that is not approved is refused by
// the compile check (rulesrc.CheckModules), which says so itself.
var Modules = rulesrc.KnownModules

var reModuleRef = regexp.MustCompile(`(?:^|[^A-Za-z0-9_.$])([a-z]+)\.[a-z_]`)

// LintChecked is the wizard's lint of r given YARA-X's compile of it
// against the prelude (chk, or the compiler's err): its errors and
// warnings, and the wizard's own checks: a module the prelude does not
// import, atoms too short or too common for YARA-X to search well
// (YARA-X 1.23.0 warns only for some slow patterns, not short ones),
// and a condition with no cart item in it.
// wizhome.Lint compiles and calls it; this package compiles nothing, so
// the views that draw a draft never reach YARA-X (ADR 0003).
func LintChecked(r Rendered, imports []string, chk rulesrc.DraftCheck, err error) LintResult {
	var res LintResult
	add := func(sev Severity, line int, code, format string, a ...any) {
		res.Findings = append(res.Findings, Finding{Sev: sev, Line: line, Code: code, Text: fmt.Sprintf(format, a...)})
	}
	if msg := CheckName(r.Name); msg != "" {
		add(SevError, 1, "name", "%s", msg)
	}
	if err != nil {
		add(SevError, 0, "compiler", "YARA-X compiler: %v", err)
		return res
	}
	res.Compiles = chk.OK()
	for _, d := range chk.Errors {
		line := d.Line
		if d.File != rulesrc.DraftOrigin {
			line = 0
			d.Title = rulesrc.PreludeRel + ": " + d.Title
		}
		add(SevError, line, d.Code, "%s", d.Title)
	}
	for _, d := range chk.Warnings {
		if d.File != rulesrc.DraftOrigin {
			continue // the prelude's own warnings are not this rule's
		}
		add(SevWarning, d.Line, d.Code, "%s%s", d.Title, varOn(r, d.Line))
	}

	// Modules the prelude does not import.
	condLines := map[int]bool{}
	for i, li := range r.Lines {
		if li.Section == "condition" {
			condLines[i+1] = true
		}
	}
	lines := strings.Split(r.Text, "\n")
	seen := map[string]bool{}
	for n, l := range lines {
		if !condLines[n+1] {
			continue
		}
		for _, m := range reModuleRef.FindAllStringSubmatch(stripLiterals(l), -1) {
			mod := m[1]
			if seen[mod] || !slices.Contains(Modules, mod) || !rulesrc.ModuleApproved(mod) || slices.Contains(imports, mod) {
				continue
			}
			seen[mod] = true
			add(SevError, n+1, "missing_module", "module %s is not imported by the prelude (add it to %s)", mod, rulesrc.PreludeRel)
		}
	}

	// Atoms.
	for _, e := range r.Entries {
		if !e.Used() || e.Var == "" || e.Line == 0 {
			continue
		}
		if f, ok := AtomCheck(e.Var, e.Item.Body, e.Mods); ok {
			f.Line = e.Line
			res.Findings = append(res.Findings, f)
		}
	}
	if r.Empty {
		add(SevError, 0, "no_items", "the condition uses no cart item: it would match every file its guard admits")
	}
	slices.SortStableFunc(res.Findings, func(a, b Finding) int {
		if a.Sev != b.Sev {
			return int(a.Sev) - int(b.Sev)
		}
		return a.Line - b.Line
	})
	return res
}

// AtomCheck is the wizard's atom check of one pattern (id "$s1", body a
// text literal or a hex string as written, mods its modifiers): an atom
// too short (short_atom), a short nocase string (nocase_atom, info) or a
// common best atom (common_atom). YARA-X 1.23.0 reports none of these.
// Regexes are left to YARA-X. The corpus test's
// atom quality metric reads the same check. ok is false
// when the pattern's atoms are fine.
func AtomCheck(id, body string, mods []string) (Finding, bool) {
	var run []byte
	switch {
	case strings.HasPrefix(body, `"`):
		run, _ = Unquote(body)
	case strings.HasPrefix(body, "{"):
		run = longestFixed(body)
	default:
		return Finding{}, false
	}
	switch {
	case len(run) < minAtom:
		return Finding{Sev: SevWarning, Code: "short_atom", Text: fmt.Sprintf("%s: %d fixed bytes, too short for a good atom (4 or more)", id, len(run))}, true
	case slices.Contains(mods, "nocase") && len(run) < 2*minAtom:
		return Finding{Sev: SevInfo, Code: "nocase_atom", Text: fmt.Sprintf("%s: nocase on a short string multiplies its atoms", id)}, true
	default:
		if a, q := bestAtom(run); q < commonAtom {
			return Finding{Sev: SevWarning, Code: "common_atom", Text: fmt.Sprintf("%s: best atom %s is common (quality %d)", id, atomLabel(a), q)}, true
		}
	}
	return Finding{}, false
}

// minAtom is YARA-X's atom length.
const minAtom = 4

// commonAtom is the quality under which an atom is reported common.
const commonAtom = 48

// varOn names the pattern on line n, for a YARA-X warning.
func varOn(r Rendered, n int) string {
	for _, e := range r.Entries {
		if e.Line == n && e.Var != "" {
			return " (" + e.Var + ")"
		}
	}
	return ""
}

// stripLiterals blanks quoted strings so their text is not read as code.
func stripLiterals(s string) string {
	b := []byte(s)
	in := false
	for i := 0; i < len(b); i++ {
		switch {
		case in && b[i] == '\\':
			b[i] = ' '
			if i+1 < len(b) {
				b[i+1] = ' '
			}
			i++
		case b[i] == '"':
			in = !in
		case in:
			b[i] = ' '
		}
	}
	return string(b)
}

// longestFixed is the longest run of fixed bytes in a hex pattern
// ("{ 8B 45 ?? 89 45 FC }" → 89 45 FC).
func longestFixed(hex string) []byte {
	var best, cur []byte
	for tok := range strings.FieldsSeq(strings.Trim(hex, "{} ")) {
		if v, err := strconv.ParseUint(tok, 16, 8); err == nil && len(tok) == 2 {
			cur = append(cur, byte(v))
			if len(cur) > len(best) {
				best = slices.Clone(cur)
			}
			continue
		}
		cur = cur[:0]
	}
	return best
}

// bestAtom picks the 4-byte window YARA-X would most like, by a quality
// score after YARA's: common bytes (00, 20, 90, CC, FF) score low, letters
// and digits a little lower than other bytes, and repeated bytes lose
// most of their value. It is the wizard's heuristic, not YARA-X's exact
// atom choice.
func bestAtom(b []byte) ([]byte, int) {
	if len(b) < minAtom {
		return b, 0
	}
	best, bq := b[:minAtom], -1
	for i := 0; i+minAtom <= len(b); i++ {
		if q := atomQuality(b[i : i+minAtom]); q > bq {
			best, bq = b[i:i+minAtom], q
		}
	}
	return best, bq
}

func atomQuality(a []byte) int {
	q := 0
	distinct := map[byte]bool{}
	for _, c := range a {
		distinct[c] = true
		switch {
		case c == 0x00 || c == 0x20 || c == 0x90 || c == 0xCC || c == 0xFF:
			q += 4
		case c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9':
			q += 14
		default:
			q += 18
		}
	}
	q += 2 * len(distinct)
	if len(distinct) == 1 {
		q /= 2
	}
	return q
}

func atomLabel(a []byte) string {
	text := true
	for _, c := range a {
		if c < 0x20 || c >= 0x7f {
			text = false
		}
	}
	if text {
		return "'" + string(a) + "'"
	}
	return fmt.Sprintf("{ % X }", a)
}
