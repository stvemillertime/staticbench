// Package samplediff compares two samples:
// what only the first has, what only the second has and what
// both have.
//
// Sections are aligned by name, then by content (equal bytes, then the
// nearest TLSH digest) for the ones a rebuild or a packer renamed, and
// each aligned pair gets a byte diff (Bytes). Evidence keys diff as sets:
// rule matches, capa matches, and every feature value, with the imports,
// exports and resources among them listed apart. A feature path that has
// one value on each side diffs by value instead: "imphash a → b". Strings
// are the native extractor's, compared by their text, and resources are
// compared by name and content.
//
// "Both" is what survived from one build to the next, which is the
// strongest rule material: the shell hands the two samples to the
// commonality finder for it.
//
// The package is pure. It reads the two mapped buffers under
// buffer.Guard, never writes to them, and keeps only small copies.
package samplediff

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"slices"
	"strings"

	"staticbench/internal/buffer"
	"staticbench/internal/code"
	"staticbench/internal/evidence"
	"staticbench/internal/parsers/obj"
	"staticbench/internal/parsers/pe"
	"staticbench/internal/similarity"
	"staticbench/internal/strx"
)

// Limits.
const (
	// MaxSections is how many sections of one sample are aligned.
	MaxSections = similarity.MaxSections
	// MaxLoose is how many sections of one side with no namesake are
	// compared with each other's digests.
	MaxLoose = 64
	// NearTLSH is the furthest two sections with different names may be
	// and still be one section ("related", as the Near view colours it).
	NearTLSH = 70
	// MinString and MaxString bound a string, in characters, and MaxScan
	// the bytes of a sample read for them: the commonality finder's
	// bounds, so that what both samples have here is what it counts.
	MinString = 6
	MaxString = 1024
	MaxScan   = 256 << 20
	// MaxResources is how many resources of one sample are compared.
	MaxResources = 2048
	// MaxRows caps the rows of one group on one side.
	MaxRows = 50_000
	// dirCLR is the PE data directory of a .NET assembly's CLR header.
	dirCLR = 14
	// MaxTLSH is the largest sample whose whole-file digest is computed
	// here when the caller has none.
	MaxTLSH = 64 << 20
)

// Where says which sample has a row.
type Where uint8

const (
	OnlyA   Where = iota // the first sample alone
	OnlyB                // the second alone
	Both                 // both, the same
	Changed              // both, differently: a value, or a section's bytes
	NumWhere
)

func (w Where) String() string {
	return [...]string{"A only", "B only", "both", "changed"}[w]
}

// Group is what a row is.
type Group uint8

const (
	GroupValue    Group = iota // a feature path whose one value changed
	GroupRule                  // YARA-X rule matches
	GroupCapa                  // capa matches
	GroupImport                // imported functions and libraries
	GroupExport                // exported names
	GroupResource              // resources: their types and names, and each one's bytes
	GroupFeature               // every other feature value
	GroupString                // strings
	NumGroups
)

func (g Group) String() string {
	return [...]string{"values", "rules", "capa", "imports", "exports", "resources", "features", "strings"}[g]
}

// Input is one sample.
type Input struct {
	ID   evidence.BufferID
	Data []byte
	// File is the object-file parse (nil for a document or a raw buffer:
	// it has no sections and no resources to align).
	File *obj.File
	// Keys are its evidence keys: rule matches, capa matches and
	// features.
	Keys []string
	// TLSH is the whole file's digest when the caller has it.
	TLSH string
}

// Section is one aligned pair of sections, or a section only one sample
// has.
type Section struct {
	// Name is the section's name in A (in B for a section only B has),
	// and NameB its name in B when that differs.
	Name, NameB string
	Where       Where // OnlyA, OnlyB, Both (equal bytes) or Changed
	// A and B are the file ranges; the one of a side that lacks the
	// section is empty.
	A, B obj.Range
	// By says what paired them: "name", "sha256" or "tlsh".
	By string
	// Dist is the TLSH distance of the two, -1 when either has no digest
	// (under 50 bytes, or too uniform).
	Dist int
	// KeyA and KeyB are the sections' sha256 feature keys, for
	// prevalence and pivots.
	KeyA, KeyB string
	// Ops are the changes of a Changed pair, as file offsets, in order.
	Ops []Op
	// BytesA and BytesB total the changed bytes on each side.
	BytesA, BytesB int64
	// Insts: both sides were read as instructions, and each Op's Kind
	// says whether its instructions changed or only their addresses.
	// Not set: Op.Small goes by size.
	Insts bool
	// Funcs are the functions of a section read as instructions that
	// are not the same in both: changed, or only one side has them.
	// FuncsSame counts the others.
	Funcs     []Func
	FuncsSame int
	// FuncsMoved are the ones of FuncsSame that were paired by their
	// instructions and not by where their bytes align: at another place
	// in B, or in a stretch the byte alignment could not follow.
	FuncsMoved int
	// Capped: a limit cut the byte diff short (MaxDiff, MaxOps), or the
	// list of functions (MaxFuncs).
	Capped bool
}

// Row is one item of the set and value diff.
type Row struct {
	Group Group
	Where Where
	// Key is the evidence key ("" for a string or a resource's bytes);
	// for a Changed row it is A's and KeyB is B's.
	Key, KeyB string
	// Text is what the row says: a rule name, "path = value", a string.
	// For a Changed row it is the path, and ValA → ValB the values.
	Text       string
	ValA, ValB string
	// Enc is a string's encoding: "", "wide" or "ascii, wide".
	Enc string
	// AOff and BOff are where a string or a resource is in each sample
	// (-1: not there, or not known), ALen and BLen its length in bytes.
	AOff, BOff int64
	ALen, BLen int64
}

// Result is the diff.
type Result struct {
	A, B evidence.BufferID
	// TLSH is the whole files' distance, -1 when unknown.
	TLSH     int
	Sections []Section
	// Rows are sorted by group, then changed, A only, B only, both, then
	// by text.
	Rows []Row
	// Count is the rows and sections by where they are.
	Count [NumWhere]int
	// Summary says what the two samples are to each other, in a few
	// lines.
	Summary []Fact
	// Notes say what a limit left out.
	Notes []string
}

// Run diffs a and b. A memory fault reading a truncated mapping is the
// returned error.
func Run(ctx context.Context, a, b Input) (*Result, error) {
	r := &Result{A: a.ID, B: b.ID, TLSH: -1}
	var runErr error
	err := buffer.Guard(func() { runErr = r.run(ctx, &a, &b) })
	if err == nil {
		err = runErr
	}
	if err != nil {
		return nil, err
	}
	return r, nil
}

func (r *Result) run(ctx context.Context, a, b *Input) error {
	ta, tb := a.TLSH, b.TLSH
	if ta == "" && len(a.Data) <= MaxTLSH {
		ta = similarity.TLSH(a.Data)
	}
	if tb == "" && len(b.Data) <= MaxTLSH {
		tb = similarity.TLSH(b.Data)
	}
	if d, ok := buffer.TLSHDistance(ta, tb); ok {
		r.TLSH = d
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	aligned := r.sections(ctx, a, b)
	if err := ctx.Err(); err != nil {
		return err
	}
	r.keys(a.Keys, b.Keys, aligned)
	r.resources(a, b)
	if err := r.strings(ctx, a, b); err != nil {
		return err
	}
	slices.SortStableFunc(r.Rows, func(x, y Row) int {
		return cmp.Or(cmp.Compare(x.Group, y.Group), cmp.Compare(whereOrder[x.Where], whereOrder[y.Where]), strings.Compare(x.Text, y.Text))
	})
	r.cap()
	for i := range r.Rows {
		r.Count[r.Rows[i].Where]++
	}
	for i := range r.Sections {
		r.Count[r.Sections[i].Where]++
	}
	r.summarize(a, b)
	return nil
}

// whereOrder lists what changed first and what both have last.
var whereOrder = [NumWhere]int{OnlyA: 1, OnlyB: 2, Both: 3, Changed: 0}

// cap cuts each group's rows on each side to MaxRows.
func (r *Result) cap() {
	var n [NumGroups][NumWhere]int
	cut := false
	r.Rows = slices.DeleteFunc(r.Rows, func(x Row) bool {
		n[x.Group][x.Where]++
		if n[x.Group][x.Where] > MaxRows {
			cut = true
			return true
		}
		return false
	})
	if cut {
		r.Notes = append(r.Notes, fmt.Sprintf("a group's rows are cut at %d a side", MaxRows))
	}
}

// --- sections ---

// sect is one section of one sample.
type sect struct {
	name string
	rng  obj.Range
	raw  []byte
	sum  string // sha256, hex
	tlsh string // "" until asked for; "-" for none
	used bool
	file *obj.File // the file, or the slice of a fat one, the section is of
	// managed: the file is a .NET assembly, whose code is IL and not
	// the machine's instructions.
	managed bool
	// models builds the file's function map when asked (nil for a slice
	// of a fat binary).
	models func() *code.Model
}

func (s *sect) digest() string {
	if s.tlsh == "" {
		s.tlsh = cmp.Or(similarity.TLSH(s.raw), "-")
	}
	return s.tlsh
}

// sectionsOf lists in's sections that have bytes in the file, and the
// feature path their sha256 is keyed under.
func sectionsOf(ctx context.Context, in *Input) (out []sect, path string, capped bool) {
	f := in.File
	if f == nil || f.Document() {
		return nil, "", false
	}
	path = "sb." + strings.TrimSuffix(f.Format, "-fat") + ".sections.sha256"
	_, _, managed := pe.Directory(in.Data, dirCLR)
	add := func(prefix string, of *obj.File) {
		var models func() *code.Model
		if of == f {
			models = modelOnce(ctx, in.Data, of)
		}
		for _, s := range of.Sections {
			raw, ok := obj.Bytes(in.Data, obj.U64(s.Offset), obj.U64(s.Size))
			if s.Size <= 0 || s.Offset < 0 || !ok {
				continue
			}
			if len(out) == MaxSections {
				capped = true
				return
			}
			name := s.Name
			if s.Segment != "" {
				name = s.Segment + "," + s.Name
			}
			sum := sha256.Sum256(raw)
			out = append(out, sect{name: prefix + name, rng: obj.Range{Offset: s.Offset, Length: s.Size}, raw: raw, sum: hex.EncodeToString(sum[:]), file: of, managed: managed, models: models})
		}
	}
	if f.Slices != nil {
		for _, sl := range f.Slices {
			add(sl.Arch+":", sl)
		}
	} else {
		add("", f)
	}
	return out, path, capped
}

// sections aligns the two samples' sections and diffs each pair. It
// reports whether there was anything to align.
func (r *Result) sections(ctx context.Context, a, b *Input) bool {
	sa, pa, ca := sectionsOf(ctx, a)
	sb, pb, cb := sectionsOf(ctx, b)
	if len(sa) == 0 && len(sb) == 0 {
		return false
	}
	if ca || cb {
		r.Notes = append(r.Notes, fmt.Sprintf("only the first %d sections of a sample are aligned", MaxSections))
	}
	key := func(path, sum string) string {
		k, err := evidence.FeatureKey(path, sum)
		if err != nil {
			return ""
		}
		return k.String()
	}
	pair := func(x, y *sect, by string) {
		x.used, y.used = true, true
		s := Section{Name: x.name, A: x.rng, B: y.rng, By: by, Dist: -1, KeyA: key(pa, x.sum), KeyB: key(pb, y.sum), Where: Both}
		if y.name != x.name {
			s.NameB = y.name
		}
		if x.sum != y.sum {
			s.Where = Changed
			if d, ok := buffer.TLSHDistance(x.digest(), y.digest()); ok {
				s.Dist = d
			}
			if ctx.Err() == nil {
				s.Ops, s.Capped = Bytes(x.raw, y.raw)
				s.Insts = classify(&s, x, y)
			}
			for i := range s.Ops {
				o := &s.Ops[i]
				o.AOff += x.rng.Offset
				o.BOff += y.rng.Offset
				s.BytesA += o.ALen
				s.BytesB += o.BLen
			}
		} else {
			s.Dist = 0
		}
		r.Sections = append(r.Sections, s)
	}
	// By name: the n-th section of a name with the n-th of that name.
	byName := map[string][]int{}
	for j := range sb {
		byName[sb[j].name] = append(byName[sb[j].name], j)
	}
	for i := range sa {
		if js := byName[sa[i].name]; len(js) > 0 {
			pair(&sa[i], &sb[js[0]], "name")
			byName[sa[i].name] = js[1:]
		}
	}
	// A renamed section with the same bytes.
	bySum := map[string][]int{}
	for j := range sb {
		if !sb[j].used {
			bySum[sb[j].sum] = append(bySum[sb[j].sum], j)
		}
	}
	for i := range sa {
		if js := bySum[sa[i].sum]; !sa[i].used && len(js) > 0 {
			pair(&sa[i], &sb[js[0]], "sha256")
			bySum[sa[i].sum] = js[1:]
		}
	}
	// A renamed section whose bytes changed: the nearest digest first.
	var la, lb []int
	for i := range sa {
		if !sa[i].used && len(la) < MaxLoose {
			la = append(la, i)
		}
	}
	for j := range sb {
		if !sb[j].used && len(lb) < MaxLoose {
			lb = append(lb, j)
		}
	}
	type cand struct{ d, i, j int }
	var cands []cand
	for _, i := range la {
		for _, j := range lb {
			if ctx.Err() != nil {
				break
			}
			if d, ok := buffer.TLSHDistance(sa[i].digest(), sb[j].digest()); ok && d <= NearTLSH {
				cands = append(cands, cand{d, i, j})
			}
		}
	}
	slices.SortFunc(cands, func(x, y cand) int {
		return cmp.Or(cmp.Compare(x.d, y.d), cmp.Compare(x.i, y.i), cmp.Compare(x.j, y.j))
	})
	for _, c := range cands {
		if !sa[c.i].used && !sb[c.j].used {
			pair(&sa[c.i], &sb[c.j], "tlsh")
		}
	}
	for i := range sa {
		if !sa[i].used {
			r.Sections = append(r.Sections, Section{Name: sa[i].name, Where: OnlyA, A: sa[i].rng, Dist: -1, KeyA: key(pa, sa[i].sum)})
		}
	}
	// In A's file order, then what only B has in B's.
	slices.SortStableFunc(r.Sections, func(x, y Section) int { return cmp.Compare(x.A.Offset, y.A.Offset) })
	for j := range sb {
		if !sb[j].used {
			r.Sections = append(r.Sections, Section{Name: sb[j].name, Where: OnlyB, B: sb[j].rng, Dist: -1, KeyB: key(pb, sb[j].sum)})
		}
	}
	return true
}

// --- evidence keys ---

// sectionHash reports a per-section hash path, which the aligned
// sections stand for.
func sectionHash(path string) bool {
	for _, s := range [...]string{".sections.sha256", ".sections.md5", ".sections.tlsh"} {
		if strings.HasSuffix(path, s) {
			return true
		}
	}
	return false
}

// featureGroup files a feature path under imports, exports, resources or
// the rest.
func featureGroup(path string) Group {
	switch {
	case strings.Contains(path, "import"):
		return GroupImport
	case strings.Contains(path, "export"):
		return GroupExport
	case strings.Contains(path, "resource"):
		return GroupResource
	}
	return GroupFeature
}

type parsed struct {
	key string
	k   evidence.Key
}

func parseKeys(keys []string) []parsed {
	keys = slices.Clone(keys)
	slices.Sort(keys)
	keys = slices.Compact(keys)
	out := make([]parsed, 0, len(keys))
	for _, s := range keys {
		k, err := evidence.ParseKey(s)
		if err != nil {
			continue
		}
		switch k.Kind {
		case evidence.KindYaraRule, evidence.KindCapaRule, evidence.KindFeature:
			out = append(out, parsed{s, k})
		}
	}
	return out
}

// keys diffs the two key sets: a feature path with one value on each
// side by value, everything else as a set.
func (r *Result) keys(ak, bk []string, aligned bool) {
	pa, pb := parseKeys(ak), parseKeys(bk)
	inB := make(map[string]bool, len(pb))
	for _, p := range pb {
		inB[p.key] = true
	}
	inA := make(map[string]bool, len(pa))
	// How many values each side has for a path, and the one it has.
	type one struct {
		n   int
		key string
		val string
	}
	va, vb := map[string]*one{}, map[string]*one{}
	count := func(m map[string]*one, p parsed) {
		if p.k.Kind != evidence.KindFeature {
			return
		}
		o := m[p.k.Path]
		if o == nil {
			o = &one{}
			m[p.k.Path] = o
		}
		o.n++
		o.key, o.val = p.key, p.k.Value
	}
	for _, p := range pa {
		inA[p.key] = true
		count(va, p)
	}
	for _, p := range pb {
		count(vb, p)
	}
	changed := map[string]bool{}
	for path, x := range va {
		if y := vb[path]; y != nil && x.n == 1 && y.n == 1 && x.key != y.key {
			changed[path] = true
			r.Rows = append(r.Rows, Row{Group: GroupValue, Where: Changed, Key: x.key, KeyB: y.key, Text: path, ValA: x.val, ValB: y.val, AOff: -1, BOff: -1})
		}
	}
	row := func(p parsed, w Where) {
		x := Row{Where: w, Key: p.key, AOff: -1, BOff: -1}
		switch p.k.Kind {
		case evidence.KindYaraRule:
			x.Group, x.Text = GroupRule, p.k.Ruleset+"/"+p.k.Name
		case evidence.KindCapaRule:
			x.Group, x.Text = GroupCapa, p.k.Name
		default:
			if changed[p.k.Path] || aligned && sectionHash(p.k.Path) {
				return
			}
			x.Group, x.Text = featureGroup(p.k.Path), p.k.Path+" = "+p.k.Value
		}
		r.Rows = append(r.Rows, x)
	}
	for _, p := range pa {
		if inB[p.key] {
			row(p, Both)
		} else {
			row(p, OnlyA)
		}
	}
	for _, p := range pb {
		if !inA[p.key] {
			row(p, OnlyB)
		}
	}
}

// --- resources ---

type resource struct {
	name string
	rng  obj.Range
	sum  string
	used bool
}

func resourcesOf(in *Input) []resource {
	if in.File == nil {
		return nil
	}
	var out []resource
	for _, g := range in.File.Regions {
		raw, ok := obj.Bytes(in.Data, obj.U64(g.Offset), obj.U64(g.Length))
		if g.Kind != "resource" || g.Length <= 0 || g.Offset < 0 || !ok || len(out) == MaxResources {
			continue
		}
		sum := sha256.Sum256(raw)
		out = append(out, resource{name: g.Name, rng: g.Range, sum: hex.EncodeToString(sum[:])})
	}
	return out
}

// resources diffs each resource's bytes: by name, then by content for
// one that moved to another name.
func (r *Result) resources(a, b *Input) {
	ra, rb := resourcesOf(a), resourcesOf(b)
	row := func(x, y *resource) {
		o := Row{Group: GroupResource, AOff: -1, BOff: -1}
		short := func(s string) string { return s[:12] + "…" }
		switch {
		case y == nil:
			o.Where, o.Text = OnlyA, "data "+x.name+"  sha256 "+short(x.sum)
		case x == nil:
			o.Where, o.Text = OnlyB, "data "+y.name+"  sha256 "+short(y.sum)
		case x.sum == y.sum:
			o.Where, o.Text = Both, "data "+x.name+"  sha256 "+short(x.sum)
			if y.name != x.name {
				o.Text += "  (" + y.name + " in B)"
			}
		default:
			o.Where, o.Text, o.ValA, o.ValB = Changed, "data "+x.name+"  sha256", short(x.sum), short(y.sum)
		}
		if x != nil {
			x.used = true
			o.AOff, o.ALen = x.rng.Offset, x.rng.Length
		}
		if y != nil {
			y.used = true
			o.BOff, o.BLen = y.rng.Offset, y.rng.Length
		}
		r.Rows = append(r.Rows, o)
	}
	for _, same := range []func(x, y *resource) bool{
		func(x, y *resource) bool { return x.name == y.name && x.sum == y.sum },
		func(x, y *resource) bool { return x.name == y.name },
		func(x, y *resource) bool { return x.sum == y.sum },
	} {
		for i := range ra {
			for j := range rb {
				if !ra[i].used && !rb[j].used && same(&ra[i], &rb[j]) {
					row(&ra[i], &rb[j])
				}
			}
		}
	}
	for i := range ra {
		if !ra[i].used {
			row(&ra[i], nil)
		}
	}
	for j := range rb {
		if !rb[j].used {
			row(nil, &rb[j])
		}
	}
}

// --- strings ---

type str struct {
	off, n      int64
	ascii, wide bool
}

func stringsOf(ctx context.Context, data []byte, file *obj.File) (map[string]*str, bool, error) {
	capped := len(data) > MaxScan
	if capped {
		data = data[:MaxScan]
	}
	out := map[string]*str{}
	opts := strx.Options{MinLen: MinString}
	bars := file.StringBars() // as the Strings view's (StrxVersion 6)
	opts.SkipWide, opts.NoWide, opts.WideNUL, opts.NoUTF8 = bars.SkipWide, bars.NoWide, bars.WideNUL, bars.NoUTF8
	err := strx.Extract(ctx, data, opts, func(b strx.Batch) error {
		for _, s := range b.Strings {
			if len(s.Value) > MaxString {
				continue
			}
			e := out[s.Value]
			if e == nil {
				e = &str{off: s.Offset, n: s.Len}
				out[s.Value] = e
			}
			if s.Kind == strx.Wide {
				e.wide = true
			} else {
				e.ascii = true
			}
		}
		return nil
	})
	return out, capped, err
}

// strings diffs the two samples' strings by their text; the same text
// as ASCII and as UTF-16LE is one string.
func (r *Result) strings(ctx context.Context, a, b *Input) error {
	sa, ca, err := stringsOf(ctx, a.Data, a.File)
	if err != nil {
		return err
	}
	sb, cb, err := stringsOf(ctx, b.Data, b.File)
	if err != nil {
		return err
	}
	if ca || cb {
		r.Notes = append(r.Notes, fmt.Sprintf("strings are read from the first %d MiB of a sample", MaxScan>>20))
	}
	enc := func(ascii, wide bool) string {
		switch {
		case ascii && wide:
			return "ascii, wide"
		case wide:
			return "wide"
		}
		return ""
	}
	for text, x := range sa {
		o := Row{Group: GroupString, Where: OnlyA, Text: text, AOff: x.off, ALen: x.n, BOff: -1, Enc: enc(x.ascii, x.wide)}
		if y := sb[text]; y != nil {
			o.Where, o.BOff, o.BLen = Both, y.off, y.n
			o.Enc = enc(x.ascii || y.ascii, x.wide || y.wide)
		}
		r.Rows = append(r.Rows, o)
	}
	for text, y := range sb {
		if sa[text] == nil {
			r.Rows = append(r.Rows, Row{Group: GroupString, Where: OnlyB, Text: text, AOff: -1, BOff: y.off, BLen: y.n, Enc: enc(y.ascii, y.wide)})
		}
	}
	return nil
}

// AllKeys lists every evidence key the result's rows and sections carry,
// for one prevalence query.
func (r *Result) AllKeys() []string {
	var out []string
	add := func(ks ...string) {
		for _, k := range ks {
			if k != "" {
				out = append(out, k)
			}
		}
	}
	for i := range r.Sections {
		add(r.Sections[i].KeyA, r.Sections[i].KeyB)
	}
	for i := range r.Rows {
		add(r.Rows[i].Key, r.Rows[i].KeyB)
	}
	slices.Sort(out)
	return slices.Compact(out)
}
