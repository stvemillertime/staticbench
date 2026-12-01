package mutate

import (
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"staticbench/internal/cart"
	"staticbench/internal/wizard"
)

// Line is one pattern of a rule.
type Line struct {
	Ident   string // "$kernel32dll_flipflop"
	Pattern string // `"eknrle23d.ll"`, `"…" wide`, `{ 68 … }`
	Comment string // `flipflop of "kernel32.dll"`
	Weak    bool   // the wizard's atom check finds its atoms short or common
}

// Stats counts what Lines made.
type Stats struct {
	Inputs   int // strings mutated
	Patterns int // lines
	Weak     int // lines with weak atoms
	Dupes    int // patterns two mutations or two strings share (one line)
	Skipped  int // empty, over MaxInput, repeated, or no mutation applies
	OverCap  bool
}

// MaxPatterns is the most patterns one rule gets. YARA-X has no per-rule
// limit of its own that this many text patterns reach (1.25.0 refuses
// rules with too many atoms, E049; measured with 1.23.0: 20,000 text
// patterns compile in 0.75 s, 100,000 in 20 s); past this a rule is a word
// list, the wizard's live lint of it is slow, and so is its corpus scan.
const MaxPatterns = 5000

// Lines is the patterns of ids' mutations of each input, deduplicated, in
// input order and then catalogue order. Identifiers start with prefix
// ("" for the string's own word) and avoid taken.
func Lines(inputs, ids []string, prefix string, taken map[string]bool) ([]Line, Stats) {
	var st Stats
	var lines []Line
	byPat := map[string]int{}
	used := map[string]bool{}
	for k := range taken {
		used[k] = true
	}
	var ms []*Mutation
	for _, m := range catalogue {
		if slices.Contains(ids, m.ID) {
			ms = append(ms, m)
		}
	}
	seen := map[string]bool{}
	for _, s := range inputs {
		if s == "" || len(s) > MaxInput || seen[s] {
			st.Skipped++
			continue
		}
		seen[s] = true
		st.Inputs++
		word := identWord(s)
		if prefix != "" {
			word = prefix + "_" + word
		}
		made := 0
		for _, m := range ms {
			for _, o := range m.Apply(s) {
				p := pattern(o)
				comment := fmt.Sprintf("%s of %s", m.Label, quoteComment(s))
				if i, ok := byPat[p]; ok {
					if !strings.Contains(lines[i].Comment, comment) {
						lines[i].Comment += "; " + comment
					}
					st.Dupes++
					continue
				}
				id := "$" + word + "_" + m.ID
				if o.Variant != "" {
					id += "_" + o.Variant
				}
				id = unique(id, used)
				byPat[p] = len(lines)
				l := Line{Ident: id, Pattern: p, Comment: comment}
				if body, mods := split(p); body != "" {
					_, l.Weak = wizard.AtomCheck(id, body, mods)
				}
				if l.Weak {
					st.Weak++
				}
				lines = append(lines, l)
				made++
			}
		}
		if made == 0 {
			st.Skipped++
			st.Inputs--
		}
	}
	st.Patterns = len(lines)
	st.OverCap = st.Patterns > MaxPatterns
	return lines, st
}

// pattern is o as YARA-X writes it. Text with no modifiers that is mostly
// unprintable reads better as a hex string.
func pattern(o Out) string {
	if o.Kind == Hex {
		return "{ " + o.Hex + " }"
	}
	if o.Mods == "" && !printable(o.Bytes) {
		return cart.HexPattern(o.Bytes)
	}
	p := cart.Quote(o.Bytes)
	if o.Mods != "" {
		p += " " + o.Mods
	}
	return p
}

// split is a pattern's body and modifiers, for the atom check.
func split(p string) (string, []string) {
	if strings.HasPrefix(p, "{") {
		return p, nil
	}
	// The literal ends at the last quote not escaped; modifiers follow.
	end := -1
	for i := 1; i < len(p); i++ {
		if p[i] == '\\' {
			i++
			continue
		}
		if p[i] == '"' {
			end = i
			break
		}
	}
	if end < 0 {
		return "", nil
	}
	return p[:end+1], strings.Fields(p[end+1:])
}

var nonIdent = regexp.MustCompile(`[^A-Za-z0-9_]+`)

// identWord is s as an identifier part: letters, digits and _, at most
// 24, "s" in front of a leading digit or when nothing is left.
func identWord(s string) string {
	w := nonIdent.ReplaceAllString(s, "")
	if len(w) > 24 {
		w = w[:24]
	}
	if w == "" || (w[0] >= '0' && w[0] <= '9') {
		w = "s" + w
	}
	return w
}

func unique(id string, used map[string]bool) string {
	u := id
	for n := 2; used[u]; n++ {
		u = id + "_" + strconv.Itoa(n)
	}
	used[u] = true
	return u
}

// quoteComment is s quoted for a // comment: Go's quoting, so a control
// byte or a non-ASCII rune is an escape and the comment stays one line.
func quoteComment(s string) string {
	q := strconv.QuoteToASCII(s)
	if len(q) > 48 {
		q = q[:45] + `..."`
	}
	return q
}

// Opts shape a rule.
type Opts struct {
	Name string // "" is NEW_Mutations
	// N is the count of "N of them"; 0 is "any of them".
	N int
	// PE gates the rule on the prelude's is_pe.
	PE bool
}

// Condition is the condition Opts asks for over the lines.
func (o Opts) Condition(lines int) string {
	c := "any of them"
	if o.N > 1 {
		c = fmt.Sprintf("%d of them", min(o.N, max(lines, 1)))
	}
	if o.PE {
		c = "is_pe and " + c
	}
	return c
}

// Rule is one rule over the mutations of inputs. It has no meta section:
// the wizard's SetHand adds the fields it keeps when the rule tab opens
// it. A rule over no pattern is "" with the stats saying why.
func Rule(inputs, ids []string, o Opts) (string, Stats) {
	lines, st := Lines(inputs, ids, "", nil)
	if len(lines) == 0 || st.OverCap {
		return "", st
	}
	name := o.Name
	if name == "" {
		name = "NEW_Mutations"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "rule %s\n{\n    strings:\n", name)
	writeLines(&b, lines)
	fmt.Fprintf(&b, "    condition:\n        %s\n}\n", o.Condition(len(lines)))
	return b.String(), st
}

// writeLines writes the lines with their "=" lined up and each comment
// right after its pattern: padding the patterns to one column made the
// long ones (stack strings, base-N) push every comment off the panel,
// and the wizard folded every line.
func writeLines(b *strings.Builder, lines []Line) {
	idW := 0
	for _, l := range lines {
		idW = max(idW, len(l.Ident))
	}
	for _, l := range lines {
		fmt.Fprintf(b, "        %-*s = %s  // %s\n", idW, l.Ident, l.Pattern, l.Comment)
	}
}

var (
	reStrings   = regexp.MustCompile(`(?m)^[ \t]*strings[ \t]*:[ \t]*$`)
	reCondition = regexp.MustCompile(`\bcondition[ \t]*:`)
	reIdent     = regexp.MustCompile(`\$[A-Za-z0-9_]+`)
)

// AppendStrings adds the mutations of inputs to the one rule in text: at
// the end of its strings section, or in a new one before its condition.
// Every new identifier starts with $mut_. YARA-X refuses a pattern no
// condition uses, so a condition that does not already cover them ("of
// them", "$mut_*") becomes "(old) or any of ($mut_*)"; widened says so.
func AppendStrings(text string, inputs, ids []string) (out string, st Stats, widened bool, err error) {
	ci := reCondition.FindStringIndex(text)
	end := strings.LastIndexByte(text, '}')
	if ci == nil || end < ci[1] {
		return "", st, false, fmt.Errorf("the rule has no condition: section")
	}
	taken := map[string]bool{}
	for _, id := range reIdent.FindAllString(text, -1) {
		taken[id] = true
	}
	lines, st := Lines(inputs, ids, "mut", taken)
	if len(lines) == 0 {
		return "", st, false, fmt.Errorf("no mutation applies to the strings")
	}
	if st.OverCap {
		return "", st, false, fmt.Errorf("%d patterns: more than one rule takes (%d)", st.Patterns, MaxPatterns)
	}
	cond := text[ci[1]:end]
	if !strings.Contains(cond, "them") && !strings.Contains(cond, "$mut_*") {
		cond = "\n        (" + strings.TrimSpace(cond) + ") or any of ($mut_*)\n"
		widened = true
	}
	var b strings.Builder
	if reStrings.FindStringIndex(text[:ci[0]]) == nil {
		b.WriteString("    strings:\n")
	}
	writeLines(&b, lines)
	// The strings section ends where condition: starts: on its own line
	// as a rule is laid out, or after whatever precedes it on that line.
	at := strings.LastIndexByte(text[:ci[0]], '\n') + 1
	head, indent := text[:at], text[at:ci[0]]
	if strings.TrimSpace(indent) != "" {
		head, indent = text[:ci[0]]+"\n", "    "
	}
	out = head + b.String() + indent + text[ci[0]:ci[1]] + cond + text[end:]
	return out, st, widened, nil
}
