package strs

import (
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/charmbracelet/x/ansi"

	"staticbench/internal/session"
	"staticbench/internal/theme"
	"staticbench/internal/tui/views"
)

// An engine's own words for a string (ADR 0006):
// FLOSS 4's tags, and the layout section and structure it found the
// string in. The table shows the tags in a column, each in its class's
// colour, and filters with four chips:
//
//	source:    all | each source that found a string (strx, floss,
//	           stackstr, xorscan) | only <source> | 2+ sources | 1 source
//	tags:      all | floss (FLOSS's default rules) | interesting | one tag
//	section:   all | one section
//	structure: all | one structure
//
// The source chip is drawn when more than one engine reported strings,
// the other three once one of them tagged or placed a string (a
// "tagger": its children carry tags, a section or a structure). Nothing
// here knows an engine by name: the sources and taggers are what the
// strings say.
//
// "floss" is what floss prints by default: #code, #reloc and #code-junk
// hidden, #common and #duplicate muted, #capa highlighted
// (render/default.py DEFAULT_TAG_RULES, 4.0.0a2). "interesting" is
// floss --interesting: no occurrence with a noisy tag unless it is
// highlighted (render/filter.py is_interesting). A string no tagger
// reported passes a tag, section or structure chip only at "all".

// FLOSS's tag rules (render/default.py DEFAULT_TAG_RULES).
var (
	hideTags      = []string{"#code", "#reloc", "#code-junk"}
	muteTags      = views.MuteTags()
	highlightTags = views.HighlightTags()
	// noisyTags is render/filter.py NOISY_TAGS.
	noisyTags = []string{"#common", "#duplicate", "#code", "#reloc", "#code-junk"}
)

// The tag chip's first modes; after them come the tags themselves.
const (
	tagsAll         = "all"
	tagsFLOSS       = "floss"
	tagsInteresting = "interesting"
)

// flossChips are the four chips' settings. A source, tag, section or
// structure is kept by name, so the chip holds while more arrive.
// taggers is the vocab's, as it was when the filter was made.
type flossChips struct {
	source    string // "" all
	tags      string // "" or tagsAll, tagsFLOSS, tagsInteresting, or a tag
	section   string // "" all
	structure string // "" all
	taggers   []string
}

func (c flossChips) any() bool {
	return c.source != "" || c.tags != "" && c.tags != tagsAll || c.section != "" || c.structure != ""
}

// tagged reports whether a tagger reported e.
func tagged(e *session.Entry, taggers []string) bool { return views.AnyTag(e.Sources(), taggers) }

// match reports whether e passes the four chips.
func (c flossChips) match(e *session.Entry) bool {
	if !c.any() {
		return true
	}
	if !e.FromSource(c.source) {
		return false
	}
	if c.tags != "" && c.tags != tagsAll {
		if !tagged(e, c.taggers) {
			return false
		}
		switch c.tags {
		case tagsFLOSS:
			if !views.AnyOccurrence(e, c.taggers, func(tags []string) bool { return !views.AnyTag(tags, hideTags) }) {
				return false
			}
		case tagsInteresting:
			if !views.AnyOccurrence(e, c.taggers, interesting) {
				return false
			}
		default:
			if !slices.Contains(e.Tags(), c.tags) {
				return false
			}
		}
	}
	if c.section != "" && !slices.Contains(e.Sections(), c.section) {
		return false
	}
	if c.structure != "" && !slices.Contains(e.Structures(), c.structure) {
		return false
	}
	return true
}

// interesting is render/filter.py is_interesting for one occurrence's
// tags.
func interesting(tags []string) bool {
	return views.AnyTag(tags, highlightTags) || !views.AnyTag(tags, noisyTags)
}

// vocab is what the store's strings say, gathered as strings fold in:
// the engines that reported them, those that tagged or placed one, and
// the tags, sections and structures, each sorted.
type vocab struct {
	// sources are the sources that found a string (Entry.FoundBy), in
	// the ledger's order; alone those of them with a string no other
	// found, shared those with a string another found too. many: a
	// string two sources found is there; one: a string one alone did.
	sources, alone, shared []string
	many, one              bool
	// pairs are the pairs of sources that both found some string, each
	// as session.SourceBoth names it, the sources in the ledger's order.
	pairs                     []string
	taggers                   []string
	tags, sections, structure []string
	maxLen                    int // the longest string, in characters: the len column's width
}

func (w *vocab) learn(e *session.Entry) {
	w.maxLen = max(w.maxLen, utf8.RuneCountInString(e.Value))
	by := e.FoundBy()
	for _, s := range by {
		w.sources = addOne(w.sources, s)
		if len(by) == 1 {
			w.alone = addOne(w.alone, s)
		} else {
			w.shared = addOne(w.shared, s)
		}
	}
	w.many = w.many || len(by) > 1
	w.one = w.one || len(by) == 1
	for i, a := range by {
		for _, b := range by[i+1:] {
			if session.SourceLess(a, b) > 0 {
				a, b = b, a
			}
			if p := a + session.SourceBoth + b; !slices.Contains(w.pairs, p) {
				w.pairs = append(w.pairs, p)
			}
		}
	}
	if len(e.Children) == 0 {
		return
	}
	w.taggers = views.LearnTaggers(w.taggers, e)
	w.tags = addSorted(w.tags, e.Tags())
	w.sections = addSorted(w.sections, e.Sections())
	w.structure = addSorted(w.structure, e.Structures())
}

// addOne adds s to the set of sources, kept in the ledger's order
// (session.SourceRank, then by name), unless it is "" or there.
func addOne(set []string, s string) []string {
	if s == "" {
		return set
	}
	if i, found := slices.BinarySearchFunc(set, s, session.SourceLess); !found {
		set = slices.Insert(set, i, s)
	}
	return set
}

// sourceChoices are the source chip's values in the order it steps: all
// (""), each source that found a string, "only" a source for the ones
// some of whose strings another found too (for the rest it would list
// what the source itself does), then the strings two or more sources
// found and the ones one alone did. A choice that would list nothing is
// not one (CLAUDE.md "Working style").
func (w *vocab) sourceChoices() []string {
	out := append([]string{""}, w.sources...)
	for _, s := range w.sources {
		if slices.Contains(w.alone, s) && slices.Contains(w.shared, s) {
			out = append(out, session.SourceOnly+s)
		}
	}
	if w.many {
		out = append(out, session.SourceMany)
		if w.one {
			out = append(out, session.SourceOne)
		}
	}
	return out
}

// words reports whether the tag, section and structure chips are drawn.
func (w *vocab) words() bool { return len(w.taggers) > 0 }

func addSorted(set, add []string) []string {
	for _, s := range add {
		if i, found := slices.BinarySearch(set, s); !found {
			set = slices.Insert(set, i, s)
		}
	}
	return set
}

// cycle is the value after (n 1) or before (n -1) cur in all, which
// starts with the chip's "all" value.
func cycle(all []string, cur string, n int) string {
	i := max(slices.Index(all, cur), 0)
	return all[wrap(i+n, len(all))]
}

// The chips' names, for StepFLOSS and the App's commands.
const (
	ChipSource    = "source"
	ChipTags      = "tags"
	ChipSection   = "section"
	ChipStructure = "structure"
)

// StepFLOSS moves the chip named chip (ChipSource…) by n. It is false,
// and changes nothing, when the chip is not drawn: one engine reported
// every string, or none tagged or placed one.
func (v *View) StepFLOSS(chip string, n int) bool {
	v.sync()
	switch {
	case chip == ChipSource && len(v.words.sources) > 1:
		v.fl.source = cycle(v.words.sourceChoices(), v.fl.source, n)
	case !v.words.words():
		return false
	case chip == ChipTags:
		v.fl.tags = cycle(append([]string{tagsAll, tagsFLOSS, tagsInteresting}, v.words.tags...), orAll(v.fl.tags), n)
	case chip == ChipSection:
		v.fl.section = cycle(append([]string{""}, v.words.sections...), v.fl.section, n)
	case chip == ChipStructure:
		v.fl.structure = cycle(append([]string{""}, v.words.structure...), v.fl.structure, n)
	default:
		return false
	}
	v.rebuild()
	return true
}

// HasFLOSS reports whether the tag, section and structure chips are
// drawn: an engine tagged or placed a string (FLOSS 4).
func (v *View) HasFLOSS() bool { v.sync(); return v.words.words() }

// flossChipText is the chip's text as drawn.
func (v *View) flossChipText(chip string) string {
	switch chip {
	case ChipSource:
		return "source: " + orAll(v.fl.source)
	case ChipTags:
		return "tags: " + orAll(v.fl.tags)
	case ChipSection:
		return "section: " + orAll(v.fl.section)
	}
	return "structure: " + orAll(v.fl.structure)
}

// orAll is s, or "all" for "".
func orAll(s string) string {
	if s == "" {
		return "all"
	}
	return s
}

// tagCols is the content width from which the table shows the tags
// column; under it the column is the first to go.
const tagCols = 96

// tagW is the tags column's width: three tags ("#msvc #winapi #common").
const tagW = 22

// tagCell is e's tags column, tagW cells (views.TagCell).
func tagCell(tk *theme.Tokens, e *session.Entry) (plain, styled string) {
	return views.TagCell(tk, e, tagW)
}

func padTo(s string, w int) string {
	return s + strings.Repeat(" ", max(w-ansi.StringWidth(s), 0))
}

// muted reports whether e is drawn dim under the tags chip's "floss"
// rules: FLOSS mutes an occurrence with a muted tag and nothing
// highlighted; a row is dim when every occurrence is.
func (v *View) muted(e *session.Entry) bool {
	if v.fl.tags != tagsFLOSS || e.Found().Built() {
		return false
	}
	return !views.AnyOccurrence(e, v.words.taggers, func(tags []string) bool { return !views.AnyTag(tags, muteTags) || views.AnyTag(tags, highlightTags) })
}

// putFLOSSChips draws the chips: source when more than one engine
// reported strings, the other three when one tagged or placed one.
func (v *View) putFLOSSChips(put func(theme.Role, string, views.Zone)) {
	for _, c := range [...]struct {
		name string
		zone views.Zone
	}{{ChipSource, views.ZoneFLOSSSource}, {ChipTags, views.ZoneFLOSSTags}, {ChipSection, views.ZoneFLOSSSection}, {ChipStructure, views.ZoneFLOSSStructure}} {
		if c.name == ChipSource && len(v.words.sources) < 2 || c.name != ChipSource && !v.words.words() {
			continue
		}
		t := v.flossChipText(c.name)
		put(views.ChipRole(!strings.HasSuffix(t, ": all")), "["+t+"]", c.zone)
	}
}

// flChips are the chips as a filter, with the taggers known now (a
// slice learn never writes under).
func (v *View) flChips() flossChips {
	c := v.fl
	c.taggers = v.words.taggers
	return c
}
