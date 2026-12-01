// Package wizard is the rule wizard's editor half:
// it turns the
// detection cart's items into one YARA-X rule through a template, a
// mapping of items to clauses, per-item tuning of string modifiers and
// rule-level tuning (file-type guard, filesize bound, the N of a "N of"),
// lints it against the prelude, checks its metadata against the rule set's
// schema.toml and saves it as a draft.
//
// The package is pure apart from Home (setup.go, save.go), whose methods
// do the I/O and are called off the UI goroutine. A Draft is the wizard's
// state; Render turns it into rule text and the per-item entries the view
// shows. Rules never carry imports: the prelude supplies them.
package wizard

import (
	"cmp"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"staticbench/internal/cart"
	"staticbench/internal/evidence"
	"staticbench/internal/rulesets/rulesrc"
)

// Template is a rule template. M2 ships four;
// cluster came with M3b's commonality finder
// (finder.go) and capa-rule waits for capa.
type Template string

const (
	StringsNofM   Template = "strings-n-of-m"
	FeatureAnchor Template = "feature-anchor"
	ConfigBlob    Template = "config-blob"
	CodePattern   Template = "code-pattern"
	FinderCluster Template = "cluster"
)

// Templates are the M2 templates, in the order the wizard cycles them.
// cluster follows them once the commonality finder has put rows in
// the cart (Draft.TemplateList).
var Templates = []Template{StringsNofM, FeatureAnchor, ConfigBlob, CodePattern}

// About is a template's one-line description.
func (t Template) About() string {
	switch t {
	case StringsNofM:
		return "file-type guard, size bound, N of the cart's strings"
	case FeatureAnchor:
		return "one rare module feature plus 1–2 supporting strings"
	case ConfigBlob:
		return "exact bytes: a blob's hash or its hex pattern"
	case CodePattern:
		return "hex patterns from code optionally in an executable section"
	case FinderCluster:
		return "the commonality finder's rows: N of them tuned to match every cluster member"
	}
	return ""
}

// Slot is where an item goes in the rule (wizard step 2, "Map items to
// clauses").
type Slot uint8

const (
	SlotAuto      Slot = iota // the template decides
	SlotCounted               // a string counted in "N of (...)"
	SlotRequired              // a string that must match: "and $s1"
	SlotCondition             // a condition ANDed into the rule
	SlotOff                   // left out of the rule
)

var slotNames = map[Slot]string{SlotAuto: "auto", SlotCounted: "N of", SlotRequired: "must", SlotCondition: "cond", SlotOff: "off"}

func (s Slot) String() string { return cmp.Or(slotNames[s], "?") }

// Tune is the analyst's choices for one item (wizard steps 2 and 3). The
// zero Tune is the template's default.
type Tune struct {
	Slot Slot
	// String modifiers (strings only). Set
	// marks that the analyst chose them; otherwise they are the item's own
	// (as found) plus the FLOSS default.
	Set                         bool
	ASCIIWide, Nocase, Xor, B64 bool
}

// Guards are the file-type guards the wizard offers: prelude helpers the
// corpus scanner understands. "" is no guard.
var Guards = []string{"", "is_pe", "is_pe_dll", "is_dotnet", "is_elf", "is_macho"}

// Sizes are the filesize bounds the wizard cycles through; 0 is none.
var Sizes = []int64{0, 256 << 10, 512 << 10, 1 << 20, 2 << 20, 5 << 20, 10 << 20, 20 << 20, 50 << 20, 100 << 20}

// SizeLabel is a bound as YARA-X writes it: "2MB", "512KB", "none".
func SizeLabel(n int64) string {
	switch {
	case n <= 0:
		return "none"
	case n%(1<<20) == 0:
		return strconv.FormatInt(n>>20, 10) + "MB"
	case n%(1<<10) == 0:
		return strconv.FormatInt(n>>10, 10) + "KB"
	}
	return strconv.FormatInt(n, 10)
}

// Sample is what the wizard knows about the case's sample.
type Sample struct {
	SHA256 evidence.BufferID
	Size   int64
	Format string // format.Sniff: "pe", "elf", "macho", …
	DLL    bool   // a PE with IMAGE_FILE_DLL
	// Transform is how the sample was made when it is a derived buffer:
	// the root sample and the recipes from it ("from <sha256>: slice(…) |
	// rc4(…) | zlib"). The config-blob template notes it in meta, because
	// its bytes exist only after that transform.
	Transform string
	// None: the rule is written from an idea, with no sample.
	// It has no reference binary and no case, and no
	// guard or size is suggested.
	None bool
}

// BlankRule is the text a rule with no sample starts from: a name, one
// string to replace and a condition, for the analyst to write over. The
// wizard adds the metadata it keeps (Draft.SetHand).
func BlankRule(name string) string {
	return "rule " + name + "\n{\n    strings:\n        $s1 = \"replace this text\"\n    condition:\n        $s1\n}\n"
}

// AutoGuard is the guard the sample's format suggests.
func (s Sample) AutoGuard() string {
	switch s.Format {
	case "pe":
		if s.DLL {
			return "is_pe_dll"
		}
		return "is_pe"
	case "elf":
		return "is_elf"
	case "macho":
		return "is_macho"
	}
	return ""
}

// AutoSize is the smallest bound of at least four times the sample's
// size, or none past 100 MB.
func (s Sample) AutoSize() int64 {
	for _, b := range Sizes[1:] {
		if b >= 4*s.Size {
			return b
		}
	}
	return 0
}

// Draft is the wizard's state for one rule.
type Draft struct {
	Template Template
	Items    []cart.Item
	Tunes    map[evidence.CartID]Tune
	Sample   Sample

	// Rule-level tuning. Guard and Size are used when GuardSet/SizeSet;
	// otherwise the sample's AutoGuard/AutoSize. N is the count of the
	// "N of" (0: the template's default). InCode puts code-pattern's hex
	// in an executable section (PE only).
	Guard    string
	GuardSet bool
	Size     int64
	SizeSet  bool
	N        int
	InCode   bool
	// Cond replaces the generated condition when set (edited by hand).
	Cond string

	// Name is the rule name; NameSet once the analyst typed one,
	// otherwise it follows the sample and Suffix. Suffix is what the
	// rule was started from when that is narrower than the sample
	// ("Code_4015b2" for g L on a function), so two rules from one
	// sample do not share an automatic name.
	Name    string
	NameSet bool
	Suffix  string
	Meta    Meta

	// Cluster is what the cart's probes say about the malware the rule's
	// strings match; nil until the wizard has asked. The
	// automatic guard and size come from it once the probes are done.
	Cluster *Cluster

	// Finder is the commonality finder's cluster (finder.go):
	// nil until c on a Common row. TemplateSet: the analyst picked the
	// template, so the finder's rows no longer choose it.
	Finder      *Finder
	TemplateSet bool

	// Hand is the whole rule as the analyst typed it.
	// When set it is the rule: the cart, the tuning, the template and the
	// generated metadata no longer shape the text, the name and Meta are
	// read back from it, and ClearHand returns to the generated rule.
	Hand string
	// HandErr is why Hand is not one rule the wizard can read (it is
	// being typed). The text is kept and drawn as typed;
	// the lint says what YARA-X makes of it, and it is not saved, tested
	// or published until it reads.
	HandErr string
}

// HandWhy is why a cart item has no clause while the text is hand-edited.
const HandWhy = "the rule text is edited by hand (w E: back to the generated rule)"

// SetHand makes text the rule. It must hold exactly one rule; its name and
// meta values become the draft's (Meta's fields keep their schema). The
// fields the wizard keeps (Auto: date, version, status…) and the required
// ones that the text left out are put back into its meta section with
// their current values, so deleting one does not block the save. YARA-X's verdict on the text
// comes from Lint, as for a generated rule.
func (d *Draft) SetHand(text string) error {
	ms, err := rulesrc.ReadMeta(text)
	if err != nil {
		return err
	}
	if len(ms) != 1 {
		return fmt.Errorf("the text holds %d rules: the wizard edits one", len(ms))
	}
	m := ms[0]
	if msg := CheckName(m.Name); msg != "" {
		return errors.New(msg)
	}
	vals := map[string]string{}
	for _, p := range m.Meta {
		if _, ok := vals[p.Key]; !ok {
			vals[p.Key] = p.Text()
		}
	}
	var add []string
	for _, f := range d.Meta.Fields {
		if _, ok := vals[f.Name]; ok || !(f.Auto || f.Required) || f.Name == "cart_flags" {
			continue // cart_flags names cart items, and a hand rule has none
		}
		if lit, ok := d.Meta.literal(f); ok {
			vals[f.Name] = d.Meta.Values[f.Name]
			add = append(add, "        "+f.Name+" = "+lit)
		}
	}
	text = insertMeta(strings.TrimSuffix(text, "\n"), add) + "\n"
	d.Hand, d.HandErr = text, ""
	d.Name, d.NameSet = m.Name, true
	d.Meta.Values = vals
	return nil
}

// SetHandText makes text the rule exactly as it is typed, a keystroke at
// a time (the rule is edited where it is drawn). Unlike
// SetHand it adds nothing to the text and refuses nothing: while the text
// holds one readable rule its name and meta values become the draft's;
// while it does not, HandErr says why and the name and values stay.
func (d *Draft) SetHandText(text string) {
	d.Hand, d.HandErr = text, ""
	ms, err := rulesrc.ReadMeta(text)
	switch {
	case err != nil:
		d.HandErr = err.Error()
		return
	case len(ms) != 1:
		d.HandErr = fmt.Sprintf("the text holds %d rules: the wizard edits one", len(ms))
		return
	}
	if msg := CheckName(ms[0].Name); msg != "" {
		d.HandErr = msg
		return
	}
	vals := map[string]string{}
	for _, p := range ms[0].Meta {
		if _, ok := vals[p.Key]; !ok {
			vals[p.Key] = p.Text()
		}
	}
	// What the wizard keeps (date, version, status…) and the required
	// fields hold their values while the text leaves them out: SetHand
	// writes them back into it when the typing is done.
	for _, f := range d.Meta.Fields {
		if _, ok := vals[f.Name]; !ok && (f.Auto || f.Required) && f.Name != "cart_flags" {
			if v, had := d.Meta.Values[f.Name]; had {
				vals[f.Name] = v
			}
		}
	}
	d.Name, d.NameSet = ms[0].Name, true
	d.Meta.Values = vals
}

// WithText is the draft after text was typed over base's rule
// (the name and the metadata are edited in the rule's
// text, where they are, and no longer in a list beside it). When all the
// text changes is the rule's name and the values of metadata fields the
// schema has, the draft takes them and is still generated from the cart:
// its items, clauses and tuning go on shaping it. Anything else makes the
// text the rule (SetHandText). base is not changed.
func (base *Draft) WithText(text string) *Draft {
	c := base.Clone()
	if base.Hand == "" && c.takeMeta(text) {
		return c
	}
	c = base.Clone()
	c.SetHandText(text)
	return c
}

// takeMeta sets the draft's name and metadata from text and reports
// whether the draft then generates text: the same lines outside the meta
// section, and the same meta lines in any order.
func (d *Draft) takeMeta(text string) bool {
	ms, err := rulesrc.ReadMeta(text)
	if err != nil || len(ms) != 1 || CheckName(ms[0].Name) != "" {
		return false
	}
	vals := map[string]string{}
	for _, p := range ms[0].Meta {
		if _, dup := vals[p.Key]; dup {
			return false
		}
		if _, ok := (Schema{Fields: d.Meta.Fields}).Field(p.Key); !ok {
			return false
		}
		vals[p.Key] = p.Text()
	}
	if ms[0].Name != d.Name {
		d.Name, d.NameSet = ms[0].Name, true
	}
	for _, f := range d.Meta.Fields {
		d.Meta.Set(f.Name, vals[f.Name])
	}
	return sameButMetaOrder(d.Sync().Text, text)
}

// sameButMetaOrder compares two rule texts line by line, the lines of the
// meta section as a set.
func sameButMetaOrder(a, b string) bool {
	split := func(s string) (pre, meta, post []string) {
		ls := strings.Split(strings.TrimRight(s, "\n"), "\n")
		m := slices.IndexFunc(ls, func(l string) bool { return strings.TrimSpace(l) == "meta:" })
		if m < 0 {
			return ls, nil, nil
		}
		end := len(ls)
		for i := m + 1; i < len(ls); i++ {
			if t := strings.TrimSpace(ls[i]); t == "strings:" || t == "condition:" {
				end = i
				break
			}
		}
		for _, l := range ls[m+1 : end] {
			if t := strings.TrimSpace(l); t != "" {
				meta = append(meta, t)
			}
		}
		slices.Sort(meta)
		return ls[:m+1], meta, ls[end:]
	}
	ap, am, az := split(a)
	bp, bm, bz := split(b)
	return slices.Equal(ap, bp) && slices.Equal(am, bm) && slices.Equal(az, bz)
}

// insertMeta adds lines at the end of the rule's meta section, opening one
// after the rule's "{" when it has none.
func insertMeta(text string, add []string) string {
	if len(add) == 0 {
		return text
	}
	ls := strings.Split(text, "\n")
	at, inMeta := -1, false
	for i, l := range ls {
		switch strings.TrimSpace(l) {
		case "meta:":
			inMeta, at = true, i+1
			continue
		case "strings:", "condition:":
			if inMeta {
				return join(ls, at, add)
			}
		}
		if inMeta && strings.TrimSpace(l) != "" {
			at = i + 1
		}
	}
	if inMeta {
		return join(ls, at, add)
	}
	for i, l := range ls {
		if strings.Contains(l, "{") {
			return join(ls, i+1, append([]string{"    meta:"}, add...))
		}
	}
	return text
}

func join(ls []string, at int, add []string) string {
	out := append(append(append([]string{}, ls[:at]...), add...), ls[at:]...)
	return strings.Join(out, "\n")
}

// Problems is Meta.Validate for this draft: a hand-edited rule has no
// cart items, so its cart_flags may be empty.
func (d *Draft) Problems() []Problem {
	if d.HandErr != "" { // being typed: not one readable rule yet
		return []Problem{{Field: "rule", Text: d.HandErr}}
	}
	ps := d.Meta.Validate()
	if d.Hand == "" {
		return ps
	}
	return slices.DeleteFunc(ps, func(p Problem) bool { return p.Field == "cart_flags" })
}

// ClearHand drops the hand edit: the rule is generated from the cart again,
// under the name and metadata the hand edit left.
func (d *Draft) ClearHand() { d.Hand, d.HandErr = "", "" }

// renderHand is a hand-edited draft: its text as typed, each line in the
// section its keyword opened, every cart item out of the rule.
func (d *Draft) renderHand() Rendered {
	r := Rendered{Name: d.Name, Text: d.Hand}
	sec := "head"
	for l := range strings.SplitSeq(strings.TrimSuffix(d.Hand, "\n"), "\n") {
		switch strings.TrimSpace(l) {
		case "meta:":
			sec = "meta"
		case "strings:":
			sec = "strings"
		case "condition:":
			sec = "condition"
		case "}":
			sec = "head"
		}
		r.Lines = append(r.Lines, LineInfo{Section: sec})
	}
	if ps, err := rulesrc.ParseRules(d.Hand); err == nil && len(ps) == 1 {
		r.Cond = ps[0].Cond
	}
	for _, it := range d.Items {
		r.Entries = append(r.Entries, Entry{Item: it, Slot: SlotOff, Why: HandWhy})
	}
	return r
}

// New starts a draft over the cart's items with the template the items
// suggest and metadata pre-filled from the setup.
func New(items []cart.Item, s Sample, setup Setup, today string) *Draft {
	d := &Draft{Items: items, Tunes: map[evidence.CartID]Tune{}, Sample: s, InCode: true}
	d.Template = Suggest(items)
	d.Meta = NewMeta(setup.Schema, setup.Author, today, s)
	d.Name = d.AutoName()
	return d
}

// Suggest is wizard step 1: the template the items' kinds suggest.
func Suggest(items []cart.Item) Template {
	var str, hex, feat, blob int
	for _, it := range items {
		if it.Snippet == "" {
			continue
		}
		switch it.Kind {
		case cart.KindString:
			str++
		case cart.KindHex:
			hex++
		case cart.KindFeature:
			feat++
		case cart.KindBlob:
			blob++
		}
	}
	switch {
	case blob > 0 && str+feat == 0:
		return ConfigBlob
	case feat > 0:
		return FeatureAnchor
	case hex > 0 && hex >= str:
		return CodePattern
	}
	return StringsNofM
}

// SetItems replaces the items (the cart changed); tunings of cart items still
// in the cart are kept.
func (d *Draft) SetItems(items []cart.Item) {
	d.Items = items
	keep := map[evidence.CartID]Tune{}
	for _, it := range items {
		if t, ok := d.Tunes[it.ID]; ok {
			keep[it.ID] = t
		}
	}
	d.Tunes = keep
}

// GuardNow is the guard in effect: the analyst's, else the cluster's (see
// Shape), else the sample's.
func (d *Draft) GuardNow() string {
	if d.GuardSet {
		return d.Guard
	}
	if d.Cluster == nil && d.Finder == nil {
		return d.Sample.AutoGuard()
	}
	return d.Render().Guard
}

// SizeNow is the filesize bound in effect (0: none).
func (d *Draft) SizeNow() int64 {
	if d.SizeSet {
		return d.Size
	}
	if d.Cluster == nil && d.Finder == nil {
		return d.Sample.AutoSize()
	}
	return d.Render().Size
}

// InCodeNow: code-pattern's hex patterns are matched only inside an
// executable PE section (needs a PE guard).
func (d *Draft) InCodeNow() bool { return d.inCode(d.GuardNow()) }

func (d *Draft) inCode(g string) bool {
	return d.Template == CodePattern && d.InCode && (g == "is_pe" || g == "is_pe_dll" || g == "is_dotnet")
}

// AutoName is MAL_<OS>_<sha256 prefix>[_<Suffix>]: MAL_Win_06d7db54,
// MAL_Win_06d7db54_Code_4015b2.
func (d *Draft) AutoName() string {
	os := "Any"
	switch d.Sample.Format {
	case "pe":
		os = "Win"
	case "elf":
		os = "Lnx"
	case "macho", "macho-fat":
		os = "Mac"
	}
	name := fmt.Sprintf("MAL_%s_%x", os, d.Sample.SHA256[:4])
	if d.Suffix != "" {
		name += "_" + d.Suffix
	}
	return name
}

// SetSuffix sets what the automatic name ends with. A different suffix
// is a different rule, so a name kept from an earlier one is dropped.
func (d *Draft) SetSuffix(s string) {
	if s == d.Suffix {
		return
	}
	d.Suffix, d.NameSet = s, false
}

// CodeSuffix is the name suffix of a rule made from the function fn:
// Code_4015b2 for sub_4015b2, Code_<name> for a named one (identifier
// characters only, at most 40).
func CodeSuffix(fn string) string {
	var b strings.Builder
	for _, r := range strings.TrimPrefix(fn, "sub_") {
		if b.Len() >= 40 {
			break
		}
		switch {
		case r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9':
			b.WriteRune(r)
		case b.Len() > 0 && !strings.HasSuffix(b.String(), "_"):
			b.WriteByte('_')
		}
	}
	s := strings.TrimRight(b.String(), "_")
	if s == "" {
		return "Code"
	}
	return "Code_" + s
}

// Entry is one item as the rendered rule uses it.
type Entry struct {
	Item cart.Item
	Slot Slot   // resolved (never SlotAuto)
	Var  string // "$s1"; "" for conditions
	// Text is what the rule says for it: the string definition with its
	// modifiers, or the condition.
	Text string
	Mods []string // the modifiers in effect (strings)
	// Tunable: the item is a text string whose modifiers can change.
	Tunable bool
	// Why says why an item is off or cannot be used ("pending: hashing…").
	Why string
	// Line is the entry's line in the rule text (1-based), or 0.
	Line int
}

// Used is true when the entry is in the rule.
func (e Entry) Used() bool { return e.Slot != SlotOff }

// Rendered is a draft as rule text.
type Rendered struct {
	Name    string
	Text    string
	Entries []Entry
	Counted int    // strings in the N of
	N       int    // the N in effect (0 when nothing is counted)
	Cond    string // the condition, generated or hand-written
	// Empty: the condition has no item in it (only a guard and a size, or
	// nothing), so the rule would match every file of its type.
	Empty bool
	// Lines: the section each line of Text belongs to.
	Lines []LineInfo
	// Guard and Size are the guard and filesize bound in effect (GuardSet,
	// SizeSet: the analyst's); Shape the cluster the automatic ones come
	// from.
	Guard             string
	Size              int64
	GuardSet, SizeSet bool
	Shape             Shape
	// Cover is how the rule sits on the commonality finder's cluster;
	// its Members is 0 without one.
	Cover Cover
}

// LineInfo tags a line of the rule text.
type LineInfo struct {
	Section string          // "head", "meta", "strings", "condition"
	Item    evidence.CartID // the item the line comes from, or 0
}

// defaultSlot is the template's mapping of one item (wizard step 2's
// "accept the template's mapping"); rank is how many items of its kind
// came before it, which feature-anchor uses.
func (d *Draft) defaultSlot(it cart.Item, rank int) Slot {
	t := d.Template
	if t == FinderCluster {
		switch it.Kind {
		case cart.KindString, cart.KindHex:
			return SlotCounted
		case cart.KindFeature:
			// A condition every member must pass: only a row the finder
			// saw in every one of them (FinderHint names the others).
			if d.Finder.everyone(it.ID) {
				return SlotCondition
			}
		}
		return SlotOff
	}
	switch it.Kind {
	case cart.KindString:
		switch t {
		case StringsNofM:
			return SlotCounted
		case FeatureAnchor:
			if rank < 2 {
				return SlotCounted
			}
		}
		return SlotOff
	case cart.KindHex:
		switch t {
		case StringsNofM, CodePattern, ConfigBlob:
			return SlotCounted
		case FeatureAnchor:
			if rank < 2 {
				return SlotCounted
			}
		}
		return SlotOff
	case cart.KindFeature:
		switch t {
		case StringsNofM:
			return SlotCondition
		case FeatureAnchor:
			if rank == 0 {
				return SlotCondition
			}
		}
		return SlotOff
	case cart.KindBlob:
		if t == ConfigBlob {
			return SlotCondition
		}
	}
	return SlotOff
}

// rankKind counts strings and hex patterns together: feature-anchor takes
// the first two of either.
func rankKind(k cart.Kind) cart.Kind {
	if k == cart.KindHex {
		return cart.KindString
	}
	return k
}

// SlotsFor are the slots an item can take, in cycle order.
func SlotsFor(it cart.Item) []Slot {
	switch it.Kind {
	case cart.KindString, cart.KindHex:
		return []Slot{SlotCounted, SlotRequired, SlotOff}
	case cart.KindFeature, cart.KindBlob:
		return []Slot{SlotCondition, SlotOff}
	}
	return []Slot{SlotOff}
}

// defaultN is the template's count for m counted strings.
func defaultN(t Template, m int) int {
	switch {
	case m == 0:
		return 0
	case t == FeatureAnchor || t == ConfigBlob:
		return 1
	case t == CodePattern || m <= 2:
		return m
	}
	return max(2, (m+1)/2)
}

// floss is a FLOSS string whose plaintext is not in the file as is.
func floss(it cart.Item) bool { return it.FLOSS != "" && it.FLOSS != "static" }

// modsOf is an item's modifiers under tune t.
func modsOf(it cart.Item, t Tune) []string {
	if !t.Set {
		if floss(it) && isText(it) {
			return []string{"ascii", "wide", "xor"} // the probe's default for FLOSS strings
		}
		return slices.Clone(it.Mods)
	}
	var m []string
	if t.ASCIIWide {
		m = append(m, "ascii", "wide")
	} else {
		m = append(m, it.Mods...)
	}
	if t.Nocase {
		m = append(m, "nocase")
	}
	if t.Xor {
		m = append(m, "xor")
	}
	if t.B64 {
		m = append(m, "base64")
	}
	return m
}

// mods is modsOf under the draft's template: cluster writes a
// string "ascii wide" when the cluster's members hold it both ways, since
// the cart item says only how this sample holds it.
func (d *Draft) mods(it cart.Item, t Tune) []string {
	m := modsOf(it, t)
	if t.Set || d.Template != FinderCluster || d.Finder == nil || !isText(it) || !d.Finder.Rows[it.ID].BothWidths {
		return m
	}
	for _, w := range []string{"ascii", "wide"} {
		if !slices.Contains(m, w) {
			m = append(m, w)
		}
	}
	slices.SortStableFunc(m, func(a, b string) int { return modRank(a) - modRank(b) })
	return m
}

func modRank(m string) int {
	switch m {
	case "ascii":
		return 0
	case "wide":
		return 1
	}
	return 2
}

// isText: a string item rendered as a text literal (not as hex).
func isText(it cart.Item) bool {
	return it.Kind == cart.KindString && strings.HasPrefix(it.Body, `"`)
}

// TuneOf is the tune in effect for an item: the analyst's, or the one the
// item's own modifiers imply.
func (d *Draft) TuneOf(it cart.Item) Tune {
	t := d.Tunes[it.ID]
	if t.Set {
		return t
	}
	m := d.mods(it, t)
	t.ASCIIWide = slices.Contains(m, "ascii") && slices.Contains(m, "wide")
	t.Nocase, t.Xor, t.B64 = slices.Contains(m, "nocase"), slices.Contains(m, "xor"), slices.Contains(m, "base64")
	return t
}

// Render is the draft as rule text.
func (d *Draft) Render() Rendered {
	if d.Hand != "" {
		return d.renderHand()
	}
	r := Rendered{Name: d.Name}
	rank := map[cart.Kind]int{}
	seenVar := map[string]evidence.CartID{}
	for _, it := range d.Items {
		e := Entry{Item: it, Tunable: isText(it)}
		t := d.Tunes[it.ID]
		switch {
		case it.Pending != "":
			e.Slot, e.Why = SlotOff, "waiting: "+it.Pending
		case it.Problem != "":
			e.Slot, e.Why = SlotOff, it.Problem
		case it.Kind == cart.KindRule:
			// The cart takes no rule's match; one that got here all the
			// same is never written into another rule.
			e.Slot, e.Why = SlotOff, "an existing rule is not rule content"
		case it.Kind == cart.KindString || it.Kind == cart.KindHex:
			if first, dup := seenVar[it.Var]; dup {
				e.Slot, e.Why = SlotOff, "same pattern as "+first.String()
				break
			}
			seenVar[it.Var] = it.ID
			fallthrough
		default:
			e.Slot = t.Slot
			if e.Slot == SlotAuto {
				e.Slot = d.defaultSlot(it, rank[rankKind(it.Kind)])
			}
			if !slices.Contains(SlotsFor(it), e.Slot) {
				e.Slot = SlotsFor(it)[0]
			}
		}
		if it.Snippet != "" {
			rank[rankKind(it.Kind)]++
		}
		switch it.Kind {
		case cart.KindString, cart.KindHex:
			e.Var = it.Var
			if it.Body != "" {
				e.Mods = d.mods(it, t)
				if it.Kind == cart.KindHex || !e.Tunable {
					e.Mods = nil
				}
				e.Text = strings.Join(append([]string{e.Var + " = " + it.Body}, e.Mods...), " ")
			}
		case cart.KindFeature, cart.KindBlob:
			e.Text = it.Snippet
		}
		r.Entries = append(r.Entries, e)
	}

	// The condition.
	var counted, required, conds []string
	var countedIDs []evidence.CartID
	for _, e := range r.Entries {
		switch e.Slot {
		case SlotCounted:
			counted = append(counted, e.Var)
			countedIDs = append(countedIDs, e.Item.ID)
		case SlotRequired:
			required = append(required, e.Var)
		case SlotCondition:
			conds = append(conds, e.Text)
		}
	}
	r.Counted = len(counted)
	if d.Finder != nil {
		r.Cover = d.cover(countedIDs)
	}
	if r.Counted > 0 {
		r.N = d.N
		if r.N <= 0 {
			r.N = defaultN(d.Template, r.Counted)
			if d.Template == FinderCluster && r.Cover.Counted > 0 {
				// The most every member reaches; the items the finder
				// knows nothing of are left for the analyst to count on.
				r.N = max(r.Cover.Tuned, 1)
			}
		}
		r.N = min(r.N, r.Counted)
	}
	if d.Finder != nil {
		d.short(&r, &r.Cover)
	}
	r.Shape = d.shape(&r)
	r.Guard, r.Size, r.GuardSet, r.SizeSet = r.Shape.Guard, r.Shape.Size, d.GuardSet, d.SizeSet
	if d.GuardSet {
		r.Guard = d.Guard
	}
	if d.SizeSet {
		r.Size = d.Size
	}
	var terms []string
	if g := r.Guard; g != "" {
		terms = append(terms, g)
	}
	if s := r.Size; s > 0 {
		terms = append(terms, "filesize < "+SizeLabel(s))
	}
	items := len(conds) + len(required) + r.Counted
	terms = append(terms, conds...)
	if r.Counted > 0 {
		set := breakSet(counted, d.inCode(r.Guard))
		q := strconv.Itoa(r.N)
		switch {
		case r.N == r.Counted && r.Counted > 1:
			q = "all"
		case r.N == 1 && r.Counted > 1:
			q = "any"
		}
		expr := q + " of " + set
		if r.Counted == 1 {
			expr = counted[0]
		}
		if d.inCode(r.Guard) {
			if r.Counted == 1 {
				expr = "any of " + set
			}
			expr = "for any section in pe.sections : (\n            section.characteristics & pe.SECTION_MEM_EXECUTE != 0\n            and " + expr +
				" in (section.raw_data_offset..section.raw_data_offset + section.raw_data_size)\n        )"
		}
		terms = append(terms, expr)
	}
	terms = append(terms, required...)
	r.Cond = strings.Join(terms, "\n        and ")
	r.Empty = items == 0
	if d.Cond != "" {
		r.Cond = d.Cond
		r.Empty = false
	}
	if r.Cond == "" {
		r.Cond = "false"
	}

	// The text.
	var b strings.Builder
	line := 0
	put := func(sec string, id evidence.CartID, s string) {
		for l := range strings.SplitSeq(s, "\n") {
			b.WriteString(l)
			b.WriteByte('\n')
			line++
			r.Lines = append(r.Lines, LineInfo{Section: sec, Item: id})
		}
	}
	put("head", 0, "rule "+d.Name)
	put("head", 0, "{")
	put("meta", 0, "    meta:")
	for _, f := range d.Meta.Fields {
		if v, ok := d.Meta.literal(f); ok {
			put("meta", 0, "        "+f.Name+" = "+v)
		}
	}
	var strs []int
	for i, e := range r.Entries {
		if (e.Slot == SlotCounted || e.Slot == SlotRequired) && e.Text != "" {
			strs = append(strs, i)
		}
	}
	if len(strs) > 0 {
		put("strings", 0, "    strings:")
		for _, i := range strs {
			r.Entries[i].Line = line + 1
			put("strings", r.Entries[i].Item.ID, "        "+breakHex(r.Entries[i].Text, "        "))
		}
	}
	put("condition", 0, "    condition:")
	// Each condition item's line: its first line's text, matched once.
	byText := map[string]int{}
	for i, e := range r.Entries {
		if e.Slot == SlotCondition {
			if _, dup := byText[firstLine(e.Text)]; !dup {
				byText[firstLine(e.Text)] = i
			}
		}
	}
	for n, l := range strings.Split(r.Cond, "\n") {
		if n == 0 {
			l = "        " + l // later lines carry their own indent
		}
		id := evidence.CartID(0)
		term := strings.TrimPrefix(strings.TrimSpace(l), "and ")
		if i, ok := byText[term]; ok {
			r.Entries[i].Line = line + 1
			id = r.Entries[i].Item.ID
			delete(byText, term)
		}
		put("condition", id, l)
	}
	put("head", 0, "}")
	r.Text = b.String()
	return r
}

// RuleWidth is the column the generated rule text keeps to, as code keeps
// to a line length (a long hex pattern or a long "of"
// list was one line that ran off the panel, and the wizard does not scroll
// sideways). A hex pattern and an "of" list are broken into lines that
// start under one another; YARA-X reads white space in both as it reads a
// space. A text string cannot be broken (a literal is one line): the view
// folds it.
const RuleWidth = 100

// breakHex writes a hex pattern "$h = { AA BB … }" that does not fit in
// RuleWidth on several lines, its bytes in rows of 16 tokens under the
// name, indented one level more than indent (the indent of the line it
// starts on). Anything else is returned as it is.
func breakHex(text, indent string) string {
	if len(indent)+len(text) <= RuleWidth {
		return text
	}
	head, body, ok := strings.Cut(text, "= {")
	if !ok || !strings.HasSuffix(strings.TrimSpace(body), "}") {
		return text
	}
	body = strings.TrimSuffix(strings.TrimSpace(body), "}")
	toks := strings.Fields(body)
	if len(toks) == 0 {
		return text
	}
	in := indent + "    "
	var b strings.Builder
	b.WriteString(head + "= {")
	col, n := RuleWidth, 0 // start a line
	for _, t := range toks {
		if n == 16 || col+1+len(t) > RuleWidth {
			b.WriteString("\n" + in + t)
			col, n = len(in)+len(t), 1
			continue
		}
		b.WriteString(" " + t)
		col += 1 + len(t)
		n++
	}
	b.WriteString("\n" + indent + "}")
	return b.String()
}

// breakSet writes the string set of an "N of (…)" term: on one line when
// it fits, else the names in rows under one another, inside brackets on
// their own lines. deep is the term's place inside the in-code loop, one
// level further in.
func breakSet(names []string, deep bool) string {
	one := "(" + strings.Join(names, ", ") + ")"
	indent := "        "
	if deep {
		indent += "    "
	}
	if len(indent)+len("and 99 of ")+len(one) <= RuleWidth {
		return one
	}
	in := indent + "    "
	var b strings.Builder
	b.WriteString("(")
	col := RuleWidth
	for i, n := range names {
		if i < len(names)-1 {
			n += ","
		}
		if col+1+len(n) > RuleWidth {
			b.WriteString("\n" + in + n)
			col = len(in) + len(n)
			continue
		}
		b.WriteString(" " + n)
		col += 1 + len(n)
	}
	b.WriteString("\n" + indent + ")")
	return b.String()
}

// noteTransform keeps config-blob's "transform" metadata: a rule over a
// blob from a derived buffer says which transform produces the bytes it
// matches. Any other template, or a raw file, has no such field.
func (d *Draft) noteTransform() {
	want := ""
	if d.Template == ConfigBlob {
		want = d.Sample.Transform
	}
	switch {
	case want != "":
		if d.Meta.Get("transform") != want {
			d.Meta.Note("transform", want)
		}
	case d.Meta.Get("transform") != "":
		d.Meta.Set("transform", "")
	}
}

func firstLine(s string) string {
	l, _, _ := strings.Cut(s, "\n")
	return l
}

// Sync brings the fields that follow the rest up to date — cart_flags
// from the items in the rule, the name from the sample until the analyst
// names the rule — and renders.
func (d *Draft) Sync() Rendered {
	if d.Hand != "" {
		return d.Render()
	}
	if !d.NameSet {
		d.Name = d.AutoName()
	}
	d.noteTransform()
	r := d.Render()
	if f := r.CartFlags(); f != d.Meta.Get("cart_flags") {
		d.Meta.Set("cart_flags", f)
		r = d.Render()
	}
	return r
}

// CartFlags is the cart_flags value: the flags of the items in the rule.
func (r Rendered) CartFlags() string {
	var ids []string
	for _, e := range r.Entries {
		if e.Used() {
			ids = append(ids, e.Item.ID.String())
		}
	}
	return strings.Join(ids, ",")
}

// --- tuning (wizard steps 2 and 3) ---

// CycleTemplate moves to the next (d > 0) or previous template. Item
// mappings and N go back to the new template's defaults.
func (d *Draft) CycleTemplate(step int) {
	ts := d.TemplateList()
	i := slices.Index(ts, d.Template)
	n := len(ts)
	d.setTemplate(ts[((i+step)%n+n)%n])
	d.TemplateSet = true
}

// setTemplate changes the template and puts the mappings and N back to
// its defaults.
func (d *Draft) setTemplate(t Template) {
	d.Template = t
	d.N = 0
	for f, t := range d.Tunes {
		t.Slot = SlotAuto
		d.Tunes[f] = t
	}
}

// CycleSlot moves item f to its next or previous slot.
func (d *Draft) CycleSlot(f evidence.CartID, step int) (Slot, error) {
	r := d.Render()
	for _, e := range r.Entries {
		if e.Item.ID != f {
			continue
		}
		if e.Why != "" && e.Slot == SlotOff {
			return SlotOff, fmt.Errorf("%v cannot be used: %s", f, e.Why)
		}
		slots := SlotsFor(e.Item)
		i := slices.Index(slots, e.Slot)
		n := len(slots)
		t := d.Tunes[f]
		t.Slot = slots[((i+step)%n+n)%n]
		d.Tunes[f] = t
		return t.Slot, nil
	}
	return SlotOff, fmt.Errorf("%v is not in the cart", f)
}

// SetSlot puts item f in slot s, which must be one SlotsFor allows it.
func (d *Draft) SetSlot(f evidence.CartID, s Slot) error {
	for _, it := range d.Items {
		if it.ID != f {
			continue
		}
		if !slices.Contains(SlotsFor(it), s) {
			return fmt.Errorf("%v cannot take the %s clause", f, slotNames[s])
		}
		t := d.Tunes[f]
		t.Slot = s
		d.Tunes[f] = t
		return nil
	}
	return fmt.Errorf("%v is not in the cart", f)
}

// Only leaves every item but f out of the rule, and puts f back in when it
// was off. It returns how many other items it switched off.
func (d *Draft) Only(f evidence.CartID) (int, error) {
	r := d.Render()
	i := slices.IndexFunc(r.Entries, func(e Entry) bool { return e.Item.ID == f })
	if i < 0 {
		return 0, fmt.Errorf("%v is not in the cart", f)
	}
	if e := r.Entries[i]; e.Slot == SlotOff {
		if e.Why != "" {
			return 0, fmt.Errorf("%v cannot be used: %s", f, e.Why)
		}
		if err := d.SetSlot(f, SlotsFor(e.Item)[0]); err != nil {
			return 0, err
		}
	}
	n := 0
	for _, e := range r.Entries {
		if e.Item.ID != f && e.Slot != SlotOff {
			t := d.Tunes[e.Item.ID]
			t.Slot = SlotOff
			d.Tunes[e.Item.ID] = t
			n++
		}
	}
	return n, nil
}

// Modifier names a string modifier the wizard toggles.
type Modifier string

const (
	ModASCIIWide Modifier = "ascii wide"
	ModNocase    Modifier = "nocase"
	ModXor       Modifier = "xor"
	ModBase64    Modifier = "base64"
)

// Modifiers lists them in the order the view shows them.
var Modifiers = []Modifier{ModASCIIWide, ModNocase, ModXor, ModBase64}

// Toggle flips modifier m on item f and says what changed. YARA-X 1.23.0
// rejects nocase with xor or base64, and xor with base64 (E019, checked),
// so turning one on turns the others off; base64 needs 3
// bytes or more.
func (d *Draft) Toggle(f evidence.CartID, m Modifier) (string, error) {
	var it *cart.Item
	for i := range d.Items {
		if d.Items[i].ID == f {
			it = &d.Items[i]
		}
	}
	switch {
	case it == nil:
		return "", fmt.Errorf("%v is not in the cart", f)
	case !isText(*it):
		return "", fmt.Errorf("%v: only text strings take modifiers", f)
	}
	t := d.TuneOf(*it)
	t.Set = true
	note := ""
	switch m {
	case ModASCIIWide:
		t.ASCIIWide = !t.ASCIIWide
	case ModNocase:
		t.Nocase = !t.Nocase
		if t.Nocase && (t.Xor || t.B64) {
			t.Xor, t.B64, note = false, false, " (xor and base64 off: YARA-X does not combine them with nocase)"
		}
	case ModXor:
		t.Xor = !t.Xor
		if t.Xor && (t.Nocase || t.B64) {
			t.Nocase, t.B64, note = false, false, " (nocase and base64 off: YARA-X does not combine them with xor)"
		}
	case ModBase64:
		if !t.B64 {
			if b, ok := Unquote(it.Body); !ok || len(b) < 3 {
				return "", fmt.Errorf("%v: base64 needs a string of 3 bytes or more", f)
			}
		}
		t.B64 = !t.B64
		if t.B64 && (t.Nocase || t.Xor) {
			t.Nocase, t.Xor, note = false, false, " (nocase and xor off: YARA-X does not combine them with base64)"
		}
	default:
		return "", fmt.Errorf("unknown modifier %q", m)
	}
	t.Slot = d.Tunes[f].Slot
	d.Tunes[f] = t
	return strings.Join(d.mods(*it, t), " ") + note, nil
}

// CycleGuard moves the file-type guard.
func (d *Draft) CycleGuard(step int) string {
	i := slices.Index(Guards, d.GuardNow())
	n := len(Guards)
	d.Guard, d.GuardSet = Guards[((i+step)%n+n)%n], true
	return d.Guard
}

// CycleSize moves the filesize bound.
func (d *Draft) CycleSize(step int) int64 {
	cur := d.SizeNow()
	i := slices.Index(Sizes, cur)
	if i < 0 {
		i = 0
	}
	n := len(Sizes)
	d.Size, d.SizeSet = Sizes[((i+step)%n+n)%n], true
	return d.Size
}

// StepN moves the N of "N of" between 1 and the counted strings.
func (d *Draft) StepN(step int) (n, m int) {
	r := d.Render()
	if r.Counted == 0 {
		return 0, 0
	}
	d.N = min(max(r.N+step, 1), r.Counted)
	return d.N, r.Counted
}

// Unquote decodes a YARA-X text literal as cart.Quote writes it.
func Unquote(lit string) ([]byte, bool) {
	if len(lit) < 2 || lit[0] != '"' || lit[len(lit)-1] != '"' {
		return nil, false
	}
	s := lit[1 : len(lit)-1]
	out := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c != '\\' {
			out = append(out, c)
			continue
		}
		if i+1 >= len(s) {
			return nil, false
		}
		i++
		switch s[i] {
		case '"', '\\':
			out = append(out, s[i])
		case 't':
			out = append(out, '\t')
		case 'n':
			out = append(out, '\n')
		case 'r':
			out = append(out, '\r')
		case 'x':
			if i+3 > len(s) {
				return nil, false
			}
			v, err := strconv.ParseUint(s[i+1:i+3], 16, 8)
			if err != nil {
				return nil, false
			}
			out = append(out, byte(v))
			i += 2
		default:
			return nil, false
		}
	}
	return out, true
}
