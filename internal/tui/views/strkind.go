package views

import (
	"slices"
	"strings"

	"staticbench/internal/session"
	"staticbench/internal/theme"
)

// What a string is and what colour that is, for every view that lists
// strings (Strings, the Evidence panel's STRINGS section): one answer,
// so a wide string is the same colour in both.

// Kinds a string row shows: the encoding for static strings, "dotnet"
// for a .NET user string (stored as type "us"), and "stack" for one a
// deobfuscation built (FLOSS's stack, tight and decoded strings and the
// stack-string detector's), with a + when the file holds it as is too.
// "xor" is an address the scan for XOR-encoded addresses found
// that nothing else built: one FLOSS or the detector
// has too is "stack".
const (
	KindASCII  = "ascii"
	KindWide   = "wide"
	KindUTF8   = "utf8"
	KindDotnet = "dotnet"
	KindStack  = "stack"
	// KindCopied: FLOSS saw it on the stack, and it is plain text the
	// function copied from the file's data (evidence.Copied). It is drawn
	// as file text, and "stack?" is a stack string no build was found for.
	KindCopied = "copied"
	// KindXor: an IPv4 address, a domain name or a URL the file holds
	// under an XOR key, found by the scan alone (evidence.Scanned).
	KindXor = "xor"
)

// RowKind is the kind of e: "stack+" for a string in the file that a
// stack string also builds (not "ascii", which hid the stack).
func RowKind(e *session.Entry) string {
	f := e.Found()
	switch {
	case f.Built() && e.Scanned() && f&session.FoundStatic != 0:
		return KindXor + "+"
	case f.Built() && e.Scanned():
		return KindXor
	case f.Built() && f&session.FoundStatic != 0:
		return KindStack + "+"
	case f.Built() && e.Unplaced():
		return KindStack + "?"
	case f.Built():
		return KindStack
	case f&session.FoundCopied != 0 && f&session.FoundStatic == 0:
		return KindCopied
	case f&session.FoundUS != 0:
		return KindDotnet
	}
	// A Go or Rust string FLOSS pulled out of its runtime's string table
	// (Meta language): the language, in place of its encoding (UTF-8).
	if l := e.Meta["language"]; l == "go" || l == "rust" {
		return l
	}
	return EncodingKind(e)
}

// EncodingKind is e's encoding as a kind column and chip name it.
func EncodingKind(e *session.Entry) string { return e.EncodingKind() }

// StrKindRole is the colour of a string kind: of its cell and, when the kind is
// not plain file text, of the string.
func StrKindRole(kind string) theme.Role {
	switch strings.TrimRight(kind, "+?") {
	case KindWide:
		return theme.KindWide
	case KindUTF8:
		return theme.KindUTF8
	case KindDotnet:
		return theme.KindDotnet
	case KindStack, KindXor:
		return theme.KindStack
	case "go", "rust":
		return theme.KindLang
	}
	return theme.Text
}

// FLOSS's tag rules (render/default.py DEFAULT_TAG_RULES) that more than
// one view reads. They are read through MuteTags and HighlightTags
// (chaffTags is NoisyTags' own): no view package has an exported variable.
var (
	muteTags      = []string{"#common", "#duplicate"}
	highlightTags = []string{"#capa"}
	chaffTags     = []string{"#common", "#duplicate", "#reloc"}
)

// MuteTags are the tags FLOSS draws dim.
func MuteTags() []string { return muteTags }

// HighlightTags are the tags FLOSS highlights: capa's rules name the
// string.
func HighlightTags() []string { return highlightTags }

// TagRole is the role a tag is drawn in, a foreground, by its class:
// #capa (FLOSS's highlight) in Rare, a Windows API name in TagAPI, the
// noise FLOSS mutes or calls junk in Dim, and the rest, which say where
// the string belongs (#code, #reloc, #msvc, a library's name), in TagLib.
func TagRole(t string) theme.Role {
	switch {
	case slices.Contains(highlightTags, t):
		return theme.Rare
	case t == "#winapi":
		return theme.TagAPI
	case slices.Contains(muteTags, t), t == "#code-junk":
		return theme.Dim
	}
	return theme.TagLib
}

// TagRank orders a string's tags as a row lists them: the highlighted
// first, the noise last, so the telling one shows.
func TagRank(t string) int {
	switch TagRole(t) {
	case theme.Rare:
		return 0
	case theme.TagAPI:
		return 1
	case theme.Dim:
		return 3
	}
	return 2
}

// SortedTags are e's tags by TagRank.
func SortedTags(e *session.Entry) []string {
	tags := e.Tags()
	slices.SortStableFunc(tags, func(a, b string) int { return TagRank(a) - TagRank(b) })
	return tags
}

// AnyTag reports whether one of tags is in set.
func AnyTag(tags, set []string) bool {
	for _, t := range tags {
		if slices.Contains(set, t) {
			return true
		}
	}
	return false
}

// AnyOccurrence reports whether ok holds for the tags of one of a
// tagger's static occurrences of e (its children of Value static).
// FLOSS judges each occurrence by its own tags (a string at two offsets,
// #common at one, is shown for the other); a string a tagger lists with
// no static occurrence (a stack or decoded one) is one occurrence with
// no tags.
func AnyOccurrence(e *session.Entry, taggers []string, ok func([]string) bool) bool {
	n := 0
	for i := range e.Children {
		c := &e.Children[i]
		if c.Value != "static" || !slices.Contains(taggers, c.Source) {
			continue
		}
		n++
		if ok(strings.Fields(c.Meta["tags"])) {
			return true
		}
	}
	return n == 0 && ok(nil)
}

// LearnTaggers is taggers with the engines that tagged or placed an
// occurrence of e (its children carry tags, a section or a structure),
// sorted. It is a new slice when one is added: a filter made before (a
// rebuild's job) keeps reading the old one.
func LearnTaggers(taggers []string, e *session.Entry) []string {
	for i := range e.Children {
		c := &e.Children[i]
		if c.Source == "" || c.Meta["tags"] == "" && c.Meta["section"] == "" && c.Meta["structure"] == "" {
			continue
		}
		if p, found := slices.BinarySearch(taggers, c.Source); !found {
			taggers = slices.Insert(slices.Clone(taggers), p, c.Source)
		}
	}
	return taggers
}

// NoisyTags reports whether a tagger called e noise: it tagged it
// #common, #duplicate or #reloc at every place it found it, and capa's
// rules name it at none. "uncommon" leaves these out too. FLOSS tags the
// repeats of a string and leaves its first place bare (checked on real
// PEs, Nov 24 2026), so a string that is in the file twice keeps its
// row, by that first place, and only a row that is all repeats (the
// UTF-16 copy of an ASCII string) goes. A string no tagger tagged is not
// noise.
func NoisyTags(e *session.Entry, taggers []string) bool {
	if len(taggers) == 0 || len(e.Children) == 0 || e.Found().Built() {
		return false // a string a deobfuscation built is never noise
	}
	return !AnyOccurrence(e, taggers, func(tags []string) bool { return !AnyTag(tags, chaffTags) || AnyTag(tags, highlightTags) })
}

// Chaff reports whether e is common in goodware, what the strings'
// filter leaves out from "uncommon" on (StringFilters) and "all" draws
// dim: the chaff filter marks it, or a tagger calls it noise. A string a deobfuscation built is never chaff.
func Chaff(e *session.Entry, taggers []string) bool {
	return e.Noise() || NoisyTags(e, taggers)
}

// TagCell is e's tags as a column w cells wide: plain is the text,
// styled the same with each tag in its role (styled is "" when e has no
// tags, and plain a dash).
func TagCell(tk *theme.Tokens, e *session.Entry, w int) (plain, styled string) {
	tags := SortedTags(e)
	if len(tags) == 0 {
		return "—" + strings.Repeat(" ", max(w-1, 0)), ""
	}
	var p, s strings.Builder
	x := 0
	for i, t := range tags {
		sep := ""
		if i > 0 {
			sep = " "
		}
		if x+len(sep)+len(t) > w {
			if x < w {
				p.WriteString(strings.Repeat(" ", w-1-x) + "…")
				s.WriteString(strings.Repeat(" ", w-1-x) + tk.Render(theme.Dim, "…"))
				x = w
			}
			break
		}
		p.WriteString(sep + t)
		s.WriteString(sep + tk.Render(TagRole(t), t))
		x += len(sep) + len(t)
	}
	pad := strings.Repeat(" ", max(w-x, 0))
	return p.String() + pad, s.String() + pad
}
