package triage

import (
	"cmp"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"staticbench/internal/engine/yarax/modschema"
	"staticbench/internal/evidence"
	"staticbench/internal/session"
	"staticbench/internal/termsafe"
)

// Hidden characters as evidence.
// A name or a string that holds a control, a bidi control
// or a character that draws nothing is a finding in itself: x.exe U+202E
// exe.txt reads as x.exetxt.exe. Every view draws such a character as an
// escape (theme.Tokens.Esc); here each kind found in the file's name and
// its evidence's text becomes one feature row,
// feature:sb.hidden.char=U+202E, whose spans are where it was found. The
// TUI runs this once a store has settled (every slot, and the stack
// strings), and staticbench triage at the end of a run, so both hold the
// same rows (TestTriageParity).

// SlotHidden is the engine name the store files these rows under, and
// HiddenPath their feature path.
const (
	SlotHidden = "hidden"
	HiddenPath = "sb.hidden.char"
)

// maxHiddenSpans is the most spans one row keeps.
const maxHiddenSpans = 64

// HiddenItem is one text of the sample's that is scanned: Where names it
// ("the file name", a feature's path, "a region"), Text is the sample's
// own, and Spans are where it is in the file.
type HiddenItem struct {
	Where string
	Text  string
	Spans []evidence.Span
}

// HiddenItems are the file's name and the text of every entry of st but
// its strings (HiddenEvidence reads those itself), the rules' and capa's,
// and the hidden-character rows. It reads st, so it runs where st is
// owned (the UI goroutine in the TUI); the items can then be scanned
// anywhere.
func HiddenItems(name string, st *session.Store) []HiddenItem {
	var out []HiddenItem
	if name != "" {
		out = append(out, HiddenItem{Where: "the file name", Text: name})
	}
	for _, e := range st.All() {
		switch e.Kind {
		case evidence.KindYaraRule, evidence.KindCapaRule:
			continue // the rule's own text, not the sample's
		case evidence.KindString:
			continue
		}
		where := featurePathOf(e.Key)
		if where == HiddenPath || modschema.ClassOf(where) == modschema.BytesBinary {
			continue
		}
		if e.Kind == evidence.KindRegion {
			k, _, _ := strings.Cut(strings.TrimPrefix(e.Key, "region:"), ":")
			where = "a " + k + " region"
		}
		out = append(out, HiddenItem{Where: where, Text: e.Value, Spans: e.Spans})
	}
	return out
}

// A feature whose value is a blob (modschema.BytesBinary: the Rich
// header, a public key token, a shell item) is hex, not the sample's
// text, and is not scanned. A UTF-16 one (a .NET user string, a resource
// name) is scanned as the text the features adapter decoded it to, so
// its zero bytes are not U+0000 and a U+202E in it is found.

func featurePathOf(key string) string {
	p, _, _ := strings.Cut(strings.TrimPrefix(key, "feature:"), "=")
	return p
}

// hiddenKind is a kind of hidden character: a rune, or a byte that is not
// UTF-8 (bad).
type hiddenKind struct {
	r   rune
	bad bool
}

type hiddenFound struct {
	where   map[string]int // what holds it, and how many of each
	strings int            // the strings that hold it
	spans   []evidence.Span
	reads   string // the file name as it reads, for a bidi control in it
}

// HiddenEvidence is one feature row for each kind of hidden character in
// items and in the strings of strs, in code-point order (bytes that are
// not UTF-8 last). strs may be a strings snapshot (session.Store.
// StringsSnapshot) read off the UI goroutine. Text that hides nothing
// costs one scan.
func HiddenEvidence(id evidence.BufferID, items []HiddenItem, strs *session.Store) []evidence.Evidence {
	found := map[hiddenKind]*hiddenFound{}
	add := func(where, text string, spans []evidence.Span, isString bool) {
		if !termsafe.NeedsLine(text) {
			return
		}
		seen := map[hiddenKind]bool{}
		for i := 0; i < len(text); {
			r, n := utf8.DecodeRuneInString(text[i:])
			k := hiddenKind{r: r}
			switch {
			case r == utf8.RuneError && n == 1:
				k = hiddenKind{r: rune(text[i]), bad: true}
			case r == '\t' || r == '\n' || r == '\r' || !termsafe.Hidden(r):
				// Tabs and line ends are in text everywhere: drawn as
				// escapes, not findings.
				i += n
				continue
			}
			i += n
			if seen[k] {
				continue
			}
			seen[k] = true
			f := found[k]
			if f == nil {
				f = &hiddenFound{where: map[string]int{}}
				found[k] = f
			}
			if isString {
				f.strings++
			} else {
				f.where[where]++
			}
			if where == "the file name" && termsafe.ClassOf(r) == termsafe.Bidi && !k.bad {
				f.reads = readsAs(text)
			}
			for _, sp := range spans {
				if len(f.spans) < maxHiddenSpans && sp.BufferID == id {
					f.spans = append(f.spans, sp)
				}
			}
		}
	}
	for _, it := range items {
		add(it.Where, it.Text, it.Spans, false)
	}
	if strs != nil {
		var sc session.Scratch
		strs.EachString(&sc, func(_ session.SID, e *session.Entry) bool {
			add("", e.Value, e.Spans, true)
			return true
		})
	}
	kinds := make([]hiddenKind, 0, len(found))
	for k := range found {
		kinds = append(kinds, k)
	}
	slices.SortFunc(kinds, func(a, b hiddenKind) int {
		if a.bad != b.bad {
			if a.bad {
				return 1
			}
			return -1
		}
		return cmp.Compare(a.r, b.r)
	})
	out := make([]evidence.Evidence, 0, len(kinds))
	for _, k := range kinds {
		f := found[k]
		value, name, esc, about := fmt.Sprintf("U+%04X", k.r), termsafe.Name(k.r), termsafe.Escape(k.r), termsafe.ClassOf(k.r).About()
		if k.bad {
			c := byte(k.r) //nolint:gosec // a bad kind holds the byte it is
			value, name, esc, about = fmt.Sprintf("0x%02X", c), termsafe.ByteName(c), termsafe.EscapeByte(c), termsafe.BadByte.About()
		}
		key, err := evidence.FeatureKey(HiddenPath, value)
		if err != nil {
			continue
		}
		e := evidence.New(key, "sb", value)
		e.Meta = map[string]string{"path": HiddenPath, "name": name, "escape": esc, "in": hiddenWhere(f), "about": about}
		if f.reads != "" {
			e.Meta["reads_as"] = f.reads
		}
		slices.SortFunc(f.spans, func(a, b evidence.Span) int {
			return cmp.Or(cmp.Compare(a.Offset, b.Offset), cmp.Compare(a.Length, b.Length), strings.Compare(a.Label, b.Label))
		})
		e.Spans = slices.CompactFunc(f.spans, func(a, b evidence.Span) bool { return a == b })
		out = append(out, e)
	}
	return out
}

// hiddenWhere says what holds a kind: "the file name · pe.sections.name ·
// 3 strings".
func hiddenWhere(f *hiddenFound) string {
	var parts []string
	if f.where["the file name"] > 0 {
		parts = append(parts, "the file name")
	}
	for _, w := range slices.Sorted(func(yield func(string) bool) {
		for w := range f.where {
			if w != "the file name" && !yield(w) {
				return
			}
		}
	}) {
		if n := f.where[w]; n > 1 {
			parts = append(parts, w+" ×"+strconv.Itoa(n))
		} else {
			parts = append(parts, w)
		}
	}
	switch f.strings {
	case 0:
	case 1:
		parts = append(parts, "1 string")
	default:
		parts = append(parts, strconv.Itoa(f.strings)+" strings")
	}
	return strings.Join(parts, " · ")
}

// readsAs is how a name with bidi controls in it reads on a screen that
// obeys them, as far as the overrides go: the text after RLO (or RLE, or
// RLI) up to its PDF (PDI) is drawn reversed, and the controls draw
// nothing. x.exe U+202E exe.txt reads as x.exetxt.exe. Other bidi controls
// are dropped. It is the trick's effect, not a full bidi layout.
func readsAs(name string) string {
	var b strings.Builder
	var run []string // the tokens inside an override, to be drawn reversed
	rev := 0         // depth inside right-to-left overrides
	flush := func() {
		for i := len(run) - 1; i >= 0; i-- {
			b.WriteString(run[i])
		}
		run = run[:0]
	}
	for i := 0; i < len(name); {
		r, n := utf8.DecodeRuneInString(name[i:])
		tok := name[i : i+n]
		if r == utf8.RuneError && n == 1 {
			tok = termsafe.EscapeByte(name[i]) // a byte that is not UTF-8, as it is drawn
		}
		i += n
		switch {
		case r == 0x202e || r == 0x202b || r == 0x2067:
			rev++
		case r == 0x202c || r == 0x2069:
			if rev > 0 {
				rev--
				if rev == 0 {
					flush()
				}
			}
		case termsafe.Hidden(r):
		case rev > 0:
			run = append(run, tok)
		default:
			b.WriteString(tok)
		}
	}
	flush()
	return b.String()
}
