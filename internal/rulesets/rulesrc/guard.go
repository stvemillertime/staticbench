package rulesrc

import (
	"math"
	"slices"
	"strconv"
	"strings"
)

// Guard is the set of files a rule can match, as far as it can be read from
// the rule text without evaluating it:
// the sample formats its file-type guard admits and its filesize bounds.
// It is always a superset: a file outside the guard cannot match the rule.
// The corpus test scanner uses it to skip files by sample.format and size.
type Guard struct {
	// Formats are the sample.format values (format.PE, …) the rule can
	// match; nil means any format, an empty non-nil slice none.
	Formats []string `json:"formats"`
	MinSize int64    `json:"min_size"` // inclusive
	MaxSize int64    `json:"max_size"` // inclusive; math.MaxInt64 when unbounded
}

// AnyFile is the guard of a rule nothing narrows.
func AnyFile() Guard { return Guard{MaxSize: math.MaxInt64} }

// Narrowed reports whether the guard excludes anything.
func (g Guard) Narrowed() bool {
	return g.Formats != nil || g.MinSize > 0 || g.MaxSize != math.MaxInt64
}

// Verdict is what a guard says about a file from its metadata.
type Verdict int

const (
	Skip  Verdict = iota // the file cannot match
	Scan                 // the file may match
	Check                // "unknown" format: AdmitsData decides from the bytes
)

// Unknown is format.Unknown, repeated here so rulesets does not import
// the format package.
const Unknown = "unknown"

// Check judges a file by its sample.format and size. A file of the
// "unknown" format can still match a file-type helper: format.Sniff needs
// more of the header than the helper reads (PE: 26 bytes past e_lfanew;
// ELF: 20 bytes; Mach-O: 8 bytes), so a truncated header sniffs as
// unknown. Such files get Check, and AdmitsData applies the helper's own
// test to the bytes. No other format can satisfy a helper: zip, dex and lnk
// have other magic, an MZ without "PE\0\0" sniffs as unknown, and a fat
// Mach-O never matches is_macho.
func (g Guard) Check(format string, size int64) Verdict {
	switch {
	case size < g.MinSize || size > g.MaxSize:
		return Skip
	case g.Formats == nil || slices.Contains(g.Formats, format):
		return Scan
	case format == Unknown && len(g.Formats) > 0:
		return Check
	}
	return Skip
}

// Admits reports whether a file of this format and size can match, with
// unknown-format files admitted whenever their bytes might (Check).
func (g Guard) Admits(format string, size int64) bool { return g.Check(format, size) != Skip }

// AdmitsData applies the trusted helpers' tests to a file's bytes: true
// when the bytes satisfy the helper of one of the guard's formats. It reads
// at most the first 64 bytes and 4 bytes at e_lfanew.
func (g Guard) AdmitsData(data []byte) bool {
	n := int64(len(data))
	if n < g.MinSize || n > g.MaxSize {
		return false
	}
	if g.Formats == nil {
		return true
	}
	for _, f := range g.Formats {
		if helperMatches(f, data) {
			return true
		}
	}
	return false
}

// helperMatches mirrors the default prelude's helper conditions; a YARA-X
// integer read past the end is undefined, which makes them false.
func helperMatches(format string, d []byte) bool {
	le32 := func(off uint64) (uint32, bool) {
		if off > uint64(len(d)) || uint64(len(d))-off < 4 {
			return 0, false
		}
		return uint32(d[off]) | uint32(d[off+1])<<8 | uint32(d[off+2])<<16 | uint32(d[off+3])<<24, true
	}
	switch format {
	case "pe":
		if len(d) < 2 || d[0] != 'M' || d[1] != 'Z' {
			return false
		}
		lfanew, ok := le32(0x3c)
		if !ok {
			return false
		}
		sig, ok := le32(uint64(lfanew))
		return ok && sig == 0x00004550
	case "elf":
		v, ok := le32(0)
		return ok && v == 0x464C457F
	case "macho":
		v, ok := le32(0)
		return ok && (v == 0xFEEDFACF || v == 0xFEEDFACE)
	}
	return false
}

// String is a short description, such as "pe, ≤ 2097152 bytes".
func (g Guard) String() string {
	var parts []string
	switch {
	case g.Formats == nil:
		parts = append(parts, "any format")
	case len(g.Formats) == 0:
		parts = append(parts, "no file")
	default:
		parts = append(parts, strings.Join(g.Formats, "|"))
	}
	if g.MinSize > 0 {
		parts = append(parts, "≥ "+strconv.FormatInt(g.MinSize, 10)+" bytes")
	}
	if g.MaxSize != math.MaxInt64 {
		parts = append(parts, "≤ "+strconv.FormatInt(g.MaxSize, 10)+" bytes")
	}
	return strings.Join(parts, ", ")
}

// intersect is the guard of "a and b".
func (g Guard) intersect(o Guard) Guard {
	out := Guard{MinSize: max(g.MinSize, o.MinSize), MaxSize: min(g.MaxSize, o.MaxSize)}
	switch {
	case g.Formats == nil:
		out.Formats = slices.Clone(o.Formats)
	case o.Formats == nil:
		out.Formats = slices.Clone(g.Formats)
	default:
		out.Formats = []string{}
		for _, f := range g.Formats {
			if slices.Contains(o.Formats, f) {
				out.Formats = append(out.Formats, f)
			}
		}
	}
	return out
}

// union is the smallest guard covering both: a set of rules scans every
// file any of its rules could match.
func (g Guard) union(o Guard) Guard {
	out := Guard{MinSize: min(g.MinSize, o.MinSize), MaxSize: max(g.MaxSize, o.MaxSize)}
	if g.Formats != nil && o.Formats != nil {
		out.Formats = slices.Clone(g.Formats)
		for _, f := range o.Formats {
			if !slices.Contains(out.Formats, f) {
				out.Formats = append(out.Formats, f)
			}
		}
		slices.Sort(out.Formats)
	}
	return out
}

// SetGuard is the union of the guards of the set's public rules: the files
// a scan with the set has to read. Private rules never report a match, so a
// set without public rules has a guard that admits no file.
func SetGuard(rules []Rule) Guard {
	var g Guard
	seen := false
	for _, r := range rules {
		if r.Private {
			continue
		}
		if !seen {
			g, seen = r.Guard, true
			continue
		}
		g = g.union(r.Guard)
	}
	if !seen {
		return Guard{Formats: []string{}, MaxSize: -1}
	}
	return g
}

// trustedHelpers are the default prelude's file-type helpers and the
// sample.format values each can match. A helper is trusted only while its
// text in the prelude is exactly the default (compared token by token), so
// an edited helper narrows nothing. The mapping follows format.Sniff:
//
//   - is_pe (MZ and "PE\0\0" at e_lfanew) → pe
//   - is_elf (the magic) → elf
//   - is_macho (a thin little-endian 32- or 64-bit magic) → macho; fat
//     files (macho-fat) do not match it
//
// plus the truncated headers Sniff calls "unknown" (see Check), which
// helperMatches re-tests on the bytes. TestGuardSuperset scans the
// generator's variants and truncations to keep the two in step.
var trustedHelpers = func() map[string]trustedHelper {
	formats := map[string][]string{"is_pe": {"pe"}, "is_elf": {"elf"}, "is_macho": {"macho"}}
	p, err := split(DefaultPrelude)
	if err != nil {
		panic("rulesets: default prelude: " + err.Error())
	}
	out := map[string]trustedHelper{}
	for _, r := range p.rules {
		if f, ok := formats[r.Name]; ok {
			out[r.Name] = trustedHelper{norm: r.Norm, formats: f}
		}
	}
	if len(out) != len(formats) {
		panic("rulesets: default prelude lacks a file-type helper")
	}
	return out
}()

type trustedHelper struct {
	norm    string
	formats []string
}

// guardTerm is one top-level conjunct of a condition that can narrow it: a
// bare identifier (maybe a rule) or a filesize comparison.
type guardTerm struct {
	ref      string
	min, max int64 // for a filesize term
}

// condGuardTerms reads the conjuncts of a condition joined by "and" at the
// top level. Any top-level "or" makes the whole condition unnarrowable
// (nil). Conjuncts that are neither a bare identifier nor a filesize
// comparison with a literal are ignored, which only widens the guard.
func condGuardTerms(toks []token) []guardTerm {
	var terms []guardTerm
	depth, start := 0, 0
	flush := func(end int) {
		if t, ok := guardTermOf(toks[start:end]); ok {
			terms = append(terms, t)
		}
		start = end + 1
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
	return terms
}

func guardTermOf(c []token) (guardTerm, bool) {
	if len(c) == 1 && c[0].kind == tWord && !isDigitByte(c[0].text[0]) {
		return guardTerm{ref: c[0].text}, true
	}
	// filesize OP N, or N OP filesize; OP is one or two punct tokens.
	if len(c) < 3 || len(c) > 4 {
		return guardTerm{}, false
	}
	op := ""
	for _, t := range c[1 : len(c)-1] {
		if t.kind != tPunct {
			return guardTerm{}, false
		}
		op += t.text
	}
	lhs, rhs := c[0], c[len(c)-1]
	var lit token
	switch {
	case lhs.kind == tWord && lhs.text == "filesize":
		lit = rhs
	case rhs.kind == tWord && rhs.text == "filesize":
		lit = lhs
		op = flipOp(op)
	default:
		return guardTerm{}, false
	}
	n, ok := intLiteral(lit)
	if !ok {
		return guardTerm{}, false
	}
	t := guardTerm{min: 0, max: math.MaxInt64}
	switch op {
	case "<":
		t.max = n - 1
	case "<=":
		t.max = n
	case ">":
		if n == math.MaxInt64 {
			return guardTerm{}, false
		}
		t.min = n + 1
	case ">=":
		t.min = n
	case "==":
		t.min, t.max = n, n
	default:
		return guardTerm{}, false
	}
	return t, true
}

func flipOp(op string) string {
	switch op {
	case "<":
		return ">"
	case "<=":
		return ">="
	case ">":
		return "<"
	case ">=":
		return "<="
	}
	return op
}

func isDigitByte(c byte) bool { return c >= '0' && c <= '9' }

// intLiteral parses a YARA integer literal: decimal, 0x hex or 0o octal,
// with an optional KB or MB suffix. Anything else (floats, overflow) is
// not a literal the guard uses.
func intLiteral(t token) (int64, bool) {
	if t.kind != tWord || !isDigitByte(t.text[0]) {
		return 0, false
	}
	s, mult := t.text, int64(1)
	switch {
	case strings.HasSuffix(s, "KB"):
		s, mult = s[:len(s)-2], 1<<10
	case strings.HasSuffix(s, "MB"):
		s, mult = s[:len(s)-2], 1<<20
	}
	var n int64
	var err error
	switch {
	case strings.HasPrefix(s, "0x"):
		n, err = strconv.ParseInt(s[2:], 16, 64)
	case strings.HasPrefix(s, "0o"):
		n, err = strconv.ParseInt(s[2:], 8, 64)
	default:
		n, err = strconv.ParseInt(s, 10, 64)
	}
	if err != nil || n < 0 || n > math.MaxInt64/mult {
		return 0, false
	}
	return n * mult, true
}
