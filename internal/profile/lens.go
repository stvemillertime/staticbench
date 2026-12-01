package profile

import (
	"fmt"
	"slices"
	"strconv"
	"unicode/utf8"

	"staticbench/internal/evidence"
	"staticbench/internal/session"
)

// Chip is a quick-toggle chip.
type Chip uint8

const (
	ChipZeroGood Chip = iota // good == 0
	ChipRare                 // good% < rare_good_pct and mal% <= rare_mal_pct
	ChipCapa                 // capa rows shown (the profile's capa)
	ChipFeatures             // feature rows shown (the profile's features)
	ChipCarted               // carted
	NumChips
)

// ChipInfo describes a chip: its ID (palette, Args), its label and the
// short label the 26-cell Evidence panel draws.
type ChipInfo struct {
	ID, Label, Short string
}

var chipInfo = [NumChips]ChipInfo{
	ChipZeroGood: {"0good", "0 good", "0g"},
	ChipRare:     {"rare", "rare", "rare"},
	ChipCapa:     {"capa", "capa", "capa"},
	ChipFeatures: {"features", "features", "feat"},
	ChipCarted:   {"carted", "in cart", "crt"}, // three letters: the short labels fit the 26 cells
}

// Info describes c.
func (c Chip) Info() ChipInfo {
	if c >= NumChips {
		return ChipInfo{}
	}
	return chipInfo[c]
}

// ChipByID finds a chip by its ID.
func ChipByID(id string) (Chip, bool) {
	for c := range NumChips {
		if chipInfo[c].ID == id {
			return c, true
		}
	}
	return 0, false
}

// fmtPct prints a threshold for a chip clause.
func fmtPct(f float64) string { return strconv.FormatFloat(f, 'f', -1, 64) }

// clause is a restricting chip's expression, in the query language
// itself, so a saved profile carries it as text.
func (c Chip) clause(t Thresholds) string {
	switch c {
	case ChipZeroGood:
		return "good == 0"
	case ChipRare:
		return "good% < " + fmtPct(t.RareGoodPct) + " and mal% <= " + fmtPct(t.RareMalPct)
	case ChipCarted:
		return "carted"
	}
	return ""
}

// Lens is what a view filters and sorts through: a profile, the chips,
// and an optional :filter replacing the profile's filter for the session.
// Everything is compiled when it changes; Keep and Sort only evaluate.
// Ver moves on every change, so a view can tell it must rebuild.
type Lens struct {
	base      *Profile
	filterSrc string
	override  bool // filterSrc came from :filter, not the profile
	on        [NumChips]bool
	viewSort  Sort // config.toml [views.<view>] sort; wins over the profile's
	ver       int

	// compiled
	filter *Filter
	chips  *Filter
	sort   Sort
	kinds  map[string]bool
	minLen int
}

// NewLens makes a lens over p. viewSort, when set, replaces every
// profile's sort for this view.
func NewLens(p *Profile, viewSort []string) (*Lens, error) {
	vs, err := ParseSort(viewSort)
	if err != nil {
		return nil, err
	}
	l := &Lens{viewSort: vs}
	if err := l.Use(p); err != nil {
		return nil, err
	}
	return l, nil
}

// Use switches to p: its filter, and the chips back to its defaults.
func (l *Lens) Use(p *Profile) error {
	f, err := Compile(p.Filter)
	if err != nil {
		return err
	}
	s, err := ParseSort(p.Sort)
	if err != nil {
		return err
	}
	l.base, l.filterSrc, l.override, l.filter = p, p.Filter, false, f
	l.sort = s
	if len(l.viewSort) > 0 {
		l.sort = l.viewSort
	}
	l.on = [NumChips]bool{}
	l.on[ChipCapa], l.on[ChipFeatures] = p.Capa, p.Features
	l.kinds = nil
	if len(p.Strings.Kinds) > 0 {
		l.kinds = map[string]bool{}
		for _, k := range p.Strings.Kinds {
			if k == KindDotnet {
				k = "us" // the stored type
			}
			l.kinds[k] = true
		}
	}
	l.minLen = p.Strings.MinLen
	return l.recompile()
}

func (l *Lens) recompile() error {
	src := ""
	for c := range NumChips {
		if cl := c.clause(l.Thresholds()); cl != "" && l.on[c] {
			src = and(src, cl)
		}
	}
	f, err := Compile(src)
	if err != nil {
		return err // the chip clauses are fixed text: a bug, not input
	}
	l.chips = f
	l.ver++
	return nil
}

// and joins two expressions, parenthesising each.
func and(a, b string) string {
	switch {
	case a == "":
		return b
	case b == "":
		return a
	}
	return "(" + a + ") and (" + b + ")"
}

// Frozen is a copy of the lens a job may read while the lens goes on
// changing: everything the lens compiles is replaced on a change, never
// written in place.
func (l *Lens) Frozen() *Lens {
	c := *l
	return &c
}

// Toggle flips chip c.
func (l *Lens) Toggle(c Chip) {
	if c >= NumChips {
		return
	}
	l.on[c] = !l.on[c]
	_ = l.recompile()
}

// SetChip sets chip c on or off, when it is not already.
func (l *Lens) SetChip(c Chip, on bool) {
	if c < NumChips && l.on[c] != on {
		l.Toggle(c)
	}
}

// On reports whether chip c is lit: a restricting chip is in effect, or
// capa / features rows are shown.
func (l *Lens) On(c Chip) bool { return c < NumChips && l.on[c] }

// SetFilter replaces the filter for the session (:filter); "" clears it
// back to the profile's own.
func (l *Lens) SetFilter(src string) error {
	if src == "" {
		src = l.base.Filter
	}
	f, err := Compile(src)
	if err != nil {
		return err
	}
	l.filterSrc, l.filter, l.override = src, f, src != l.base.Filter
	l.ver++
	return nil
}

// Hide adds `key != "<key>"` to the filter ("hide via profile").
func (l *Lens) Hide(key string) error {
	return l.SetFilter(and(l.filterSrc, "key != "+Quote(key)))
}

// FilterText is the filter in effect, canonical.
func (l *Lens) FilterText() string { return l.filter.String() }

// Profile is the profile the lens started from.
func (l *Lens) Profile() *Profile { return l.base }

// Ver moves on every change.
func (l *Lens) Ver() int { return l.ver }

// Sort is the sort in effect.
func (l *Lens) Sort() Sort { return l.sort }

// Thresholds are the profile's.
func (l *Lens) Thresholds() Thresholds {
	if l == nil || l.base == nil {
		return DefaultThresholds
	}
	return l.base.Thresholds
}

// Modified reports whether chips or :filter differ from the profile.
func (l *Lens) Modified() bool {
	if l.override {
		return true
	}
	for c := range NumChips {
		def := false
		switch c {
		case ChipCapa:
			def = l.base.Capa
		case ChipFeatures:
			def = l.base.Features
		}
		if l.on[c] != def {
			return true
		}
	}
	return false
}

// Title is the profile's ID, with "*" when modified ("rare-mal*").
func (l *Lens) Title() string {
	if l.Modified() {
		return l.base.ID + "*"
	}
	return l.base.ID
}

// Label is Title in the chip's words: the profile's Label, with "*"
// when modified ("rare*").
func (l *Lens) Label() string {
	if l.Modified() {
		return l.base.Label() + "*"
	}
	return l.base.Label()
}

// LabelFor is Label on the section of kind k (Profile.LabelFor).
func (l *Lens) LabelFor(k evidence.Kind) string {
	if l.Modified() {
		return l.base.LabelFor(k) + "*"
	}
	return l.base.LabelFor(k)
}

// Keep reports whether e passes: the profile's kind, rule set and string
// options, the chips, then the filter.
func (l *Lens) Keep(e *session.Entry, env *Env) bool {
	switch e.Kind {
	case evidence.KindCapaRule:
		if !l.on[ChipCapa] {
			return false
		}
	case evidence.KindFeature:
		if !l.on[ChipFeatures] {
			return false
		}
	case evidence.KindString:
		if !l.keepString(e) {
			return false
		}
	}
	return l.chips.Match(e, env) && l.filter.Match(e, env)
}

func (l *Lens) keepString(e *session.Entry) bool {
	if l.minLen > 0 && utf8.RuneCountInString(e.Value) < l.minLen {
		return false
	}
	if l.kinds == nil {
		return true
	}
	// A copied string is plain text of the file's data: its encoding
	// (FLOSS's utf-16be is little-endian in the file, read off an odd byte).
	switch t := e.StringType(); t {
	case "static", evidence.Copied:
		if enc := e.Meta["encoding"]; enc == evidence.EncUTF16LE || t == evidence.Copied && enc == "utf-16be" {
			return l.kinds["wide"]
		}
		return l.kinds["ascii"]
	default:
		return l.kinds[t]
	}
}

// Apply splits ents into the kept and the hidden, each sorted.
func (l *Lens) Apply(ents []*session.Entry, env *Env) (kept, hidden []*session.Entry) {
	kept = make([]*session.Entry, 0, len(ents))
	for _, e := range ents {
		if l.Keep(e, env) {
			kept = append(kept, e)
		} else {
			hidden = append(hidden, e)
		}
	}
	return l.sort.Apply(kept, env), l.sort.Apply(hidden, env)
}

// Snapshot is the lens as a new profile id: the profile with the
// restricting chips and-ed into its filter, and capa / features as the
// chips are set (":profile save <name>").
func (l *Lens) Snapshot(id string) (*Profile, error) {
	if !ValidID(id) {
		return nil, fmt.Errorf("profile name %q: use letters, digits, . _ - (at most 64)", id)
	}
	src := l.filterSrc
	for c := range NumChips {
		if cl := c.clause(l.Thresholds()); cl != "" && l.on[c] {
			src = and(src, cl)
		}
	}
	f, err := Compile(src)
	if err != nil {
		return nil, err
	}
	p := *l.base
	p.ID, p.Name, p.Builtin, p.Path = id, id, false, ""
	p.Filter = f.String()
	p.Capa, p.Features = l.on[ChipCapa], l.on[ChipFeatures]
	p.Sort = l.sort.Strings()
	p.Rulesets = slices.Clone(p.Rulesets)
	p.Strings.Kinds = slices.Clone(p.Strings.Kinds)
	if l.base.Description != "" {
		p.Description = l.base.Description
		if l.Modified() {
			p.Description = "from " + l.base.ID + ": " + l.base.Description
		}
	}
	return &p, nil
}

// Rare reports whether p is rare under t: in fewer goodware files than
// RareGoodPct of the goodware corpus, and at most RareMalPct of malware.
func (t Thresholds) Rare(p *evidence.Prevalence) bool {
	return p != nil && t.RareGood(p) && Pct(p.MalFiles, p.MalTotal) <= t.RareMalPct
}

// RareGood reports whether p is rarer in goodware than the threshold.
func (t Thresholds) RareGood(p *evidence.Prevalence) bool {
	return p != nil && Pct(p.GoodFiles, p.GoodTotal) < t.RareGoodPct
}
