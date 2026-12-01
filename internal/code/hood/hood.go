// Package hood builds string neighborhoods: for each function, the strings,
// imports, data tables and data it references, from the function map and
// the xref index alone, with no decoding. Rank scores them against the
// goodware chaff verdicts and the YARA-X/capa hits; Constants
// finds the immediates a function's code holds, for the cart;
// Cohesion says whether a rule's items come from one function.
//
// Like the rest of the code model, a Set is per sample and in memory and
// never enters index.db. Build reads the file's bytes only to recover a
// string's exact text and to hash data tables, bounds-checked, and runs
// under buffer.Guard in the shell, so a truncated mapping is an error,
// not a fault.
package hood

import (
	"cmp"
	"fmt"
	"slices"
	"sort"
	"strings"
	"unicode/utf16"

	"staticbench/internal/code"
	"staticbench/internal/code/funcmap"
	"staticbench/internal/code/xref"
	"staticbench/internal/evidence"
	"staticbench/internal/format"
	"staticbench/internal/parsers/obj"
)

// Kind is what a neighborhood member is.
type Kind uint8

const (
	KString Kind = iota // a string the function references (or reaches through a string table)
	KImport             // an import the function calls or loads through its slot
	KTable              // a data table: region:table:<sha256>
	KData               // other data with nothing better to say
	KCode               // code: a function, a callback or a jump target outside the function
)

var kindNames = [...]string{"str", "import", "table", "data", "code"}

func (k Kind) String() string {
	if int(k) < len(kindNames) {
		return kindNames[k]
	}
	return "kind?"
}

// Work caps.
const (
	// MaxString is the most bytes of a string's text kept for its key and
	// the cart; longer strings are cut (and their key is the cut text's,
	// so they will not match strx's evidence: the shell falls back to an
	// offset lookup).
	MaxString = 1024
	// MaxSeedRange bounds a function known only by a seed (no map range):
	// it runs to the next start, the end of its section or this many
	// bytes, whichever comes first.
	MaxSeedRange = 64 << 10
	// MaxTableStrings is how many of a strings table's entries join the
	// neighborhood of each function that references the table.
	MaxTableStrings = 64
	// MaxTableHash bounds the bytes hashed for a table's region key; a
	// longer table is capped (its key covers the first MaxTableHash bytes).
	MaxTableHash = 1 << 20
)

// Obj is one thing neighborhoods reference, shared by every function that
// references it.
type Obj struct {
	Kind Kind
	VA   uint64
	Off  int64  // file offset of VA; -1 when it is not in the file
	Len  uint64 // bytes it covers (a string without its terminator)
	// Text is its label: the string as the xref index quotes it, the
	// import ("kernel32.dll!VirtualAlloc"), the table ("vtable[4]"), a
	// function label, or the address.
	Text string
	// Raw is a string's exact text (at most MaxString bytes), Wide whether
	// it is UTF-16LE.
	Raw  string
	Wide bool
	// Key is its evidence key: string:<sha1> for a string,
	// feature:pe.imports=<lib>!<fn> (PE), feature:elf.dynsym.name=<fn>
	// (ELF) or feature:macho.imports=<fn> (Mach-O) for an import,
	// region:table:<sha256> for a table; "" otherwise.
	Key string
	// Lib and Name are an import's DLL or dylib ("" on ELF) and function.
	Lib, Name string
	// Table is the index into xref.Index.Tables for a table, else -1.
	Table int
}

// Use is a function's reference to one object.
type Use struct {
	Obj   int32 // index into Set.Objs
	Refs  int32 // references from the function's bytes (0 for one reached through a table)
	Exact bool  // at least one is exact
	// Via is set on a string reached through a strings table the
	// function references, not referenced directly.
	Via bool
	// Call: an import reference that calls or jumps (not a load).
	Call bool
}

// Hood is one function's neighborhood.
type Hood struct {
	Func code.Func
	// Approx is set when the function's extent is not known (a seed with
	// no map range: it runs to the next start).
	Approx bool
	// Members are its objects, by kind, then VA.
	Members []Use
	// Counts by kind (a string reached through a table counts as a string).
	Strings, Imports, Tables, Data, Code int
	Refs                                 int // references from its bytes
	// Thunk is set for an import thunk or PLT stub: a short function whose
	// only member is one import it jumps through. Thunks are left out of
	// the ranking (their callers carry the import).
	Thunk bool
}

// Label is the function's label.
func (h *Hood) Label() string { return h.Func.Label() }

// Set is one sample's neighborhoods.
type Set struct {
	Arch  string
	Hoods []Hood // by Func.Start
	Objs  []Obj  // by VA, one per VA
	// TableKeys is each xref table's region:table:<sha256> key, by index
	// into xref.Index.Tables ("" for a table not in the file).
	TableKeys []string
	// Capped names the work caps hit.
	Capped []string

	byObj  [][]int32         // object → hoods using it
	byKey  map[string][]int  // object key → objects
	starts map[uint64]int    // function start → hood
	spans  []span            // hood ranges and chunks, by lo
	model  *code.Model       // FuncAt for hits in code
	objVA  []uint64          // Objs[i].VA, for ObjContaining
	space  func(uint64) bool // whether a VA is loaded (Constants)
}

type span struct {
	lo, hi uint64
	hood   int
}

// Build makes the neighborhood of every function the map knows: each
// range (with its chunks) from m.Funcs, and each seed with no range,
// extended to the next start. data is the file x and m were built from.
// It returns nil when there is no index or no map.
func Build(data []byte, f *obj.File, m *code.Model, x *xref.Index) *Set {
	if f == nil || m == nil || x == nil {
		return nil
	}
	b := &builder{data: data, f: f, m: m, x: x, objAt: map[uint64]int32{}, strs: map[uint64]int32{}}
	b.s = &Set{Arch: m.Arch, starts: map[uint64]int{}, byKey: map[string][]int{}, model: m}
	sp := f.Space()
	b.s.space = func(va uint64) bool { _, ok := sp.VAToOffset(va); return ok }
	b.tableKeys()
	b.ranges()
	for i := range b.s.Hoods {
		b.members(i)
	}
	b.finish()
	return b.s
}

type builder struct {
	data  []byte
	f     *obj.File
	m     *code.Model
	x     *xref.Index
	s     *Set
	objAt map[uint64]int32 // VA → object
	strs  map[uint64]int32 // table VA → its first string objects, cached by table
	rs    [][2]uint64
}

// tableKeys hashes each table's bytes into its region key.
func (b *builder) tableKeys() {
	b.s.TableKeys = make([]string, len(b.x.Tables))
	capped := false
	for i, t := range b.x.Tables {
		n := t.End - t.Start
		if n > MaxTableHash {
			n, capped = MaxTableHash, true
		}
		bs, ok := b.bytes(t.Offset, n)
		if !ok {
			continue
		}
		if k, err := evidence.RegionKey("table", bs); err == nil {
			b.s.TableKeys[i] = k.String()
		}
	}
	if capped {
		b.s.Capped = append(b.s.Capped, "table hash")
	}
}

// bytes is data[off:off+n], bounds-checked.
func (b *builder) bytes(off int64, n uint64) ([]byte, bool) {
	if off < 0 || off > int64(len(b.data)) || n > uint64(int64(len(b.data))-off) { //nolint:gosec // off <= len
		return nil, false
	}
	return b.data[off : off+int64(n)], true //nolint:gosec // checked above
}

// ranges makes one hood per map function, then one per seed outside every
// range, to the next start.
func (b *builder) ranges() {
	m := b.m
	hoods := make([]Hood, 0, len(m.Funcs)+len(m.Seeds)/4)
	for _, fn := range m.Funcs {
		if fn.End > fn.Start {
			hoods = append(hoods, Hood{Func: fn})
		}
	}
	// Starts, for the seeds' ends.
	starts := make([]uint64, 0, len(m.Funcs)+len(m.Seeds))
	for _, fn := range m.Funcs {
		starts = append(starts, fn.Start)
	}
	for _, sd := range m.Seeds {
		starts = append(starts, sd.VA)
	}
	slices.Sort(starts)
	starts = slices.Compact(starts)
	sp := b.f.Space()
	for _, sd := range m.Seeds {
		if sd.NotExec {
			continue
		}
		if _, ok := m.FuncAt(sd.VA); ok {
			continue
		}
		off, ok := sp.VAToOffset(sd.VA)
		if !ok {
			continue
		}
		sec, ok := funcmap.ExecSpan(b.f, off)
		if !ok {
			continue
		}
		end := sd.VA + uint64(sec.Offset+sec.Length-off) //nolint:gosec // off inside sec
		end = min(end, sd.VA+MaxSeedRange)
		if i := sort.Search(len(starts), func(i int) bool { return starts[i] > sd.VA }); i < len(starts) {
			end = min(end, starts[i])
		}
		if end <= sd.VA {
			continue
		}
		fn := code.Func{Start: sd.VA, End: end, Offset: off, Name: sd.Name, Source: sd.Source}
		hoods = append(hoods, Hood{Func: fn, Approx: true})
	}
	slices.SortFunc(hoods, func(a, c Hood) int { return cmp.Compare(a.Func.Start, c.Func.Start) })
	hoods = slices.CompactFunc(hoods, func(a, c Hood) bool { return a.Func.Start == c.Func.Start })
	b.s.Hoods = hoods
	for i, h := range hoods {
		b.s.starts[h.Func.Start] = i
		b.s.spans = append(b.s.spans, span{h.Func.Start, h.Func.End, i})
		for _, c := range h.Func.Chunks {
			b.s.spans = append(b.s.spans, span{c.Start, c.End, i})
		}
	}
	slices.SortFunc(b.s.spans, func(a, c span) int { return cmp.Compare(a.lo, c.lo) })
}

// members groups the references from hood i's bytes by the object they
// land on.
func (b *builder) members(i int) {
	h := &b.s.Hoods[i]
	b.rs = append(b.rs[:0], [2]uint64{h.Func.Start, h.Func.End})
	for _, c := range h.Func.Chunks {
		b.rs = append(b.rs, [2]uint64{c.Start, c.End})
	}
	refs := b.x.FromRanges(b.rs...)
	if len(refs) == 0 {
		return
	}
	at := map[int32]int{} // object → its Use
	var tables []int32
	use := func(o int32, r xref.Xref, via bool) {
		k, ok := at[o]
		if !ok {
			k = len(h.Members)
			at[o] = k
			h.Members = append(h.Members, Use{Obj: o, Via: via})
		}
		u := &h.Members[k]
		if !via {
			u.Via = false
			u.Refs++
			u.Exact = u.Exact || r.Conf == xref.Exact
			u.Call = u.Call || r.Op == xref.OpCall || r.Op == xref.OpJmp
		}
	}
	for _, r := range refs {
		if !r.InCode {
			continue
		}
		h.Refs++
		o, ok := b.obj(r.To)
		if !ok {
			continue
		}
		use(o, r, false)
		if ob := &b.s.Objs[o]; ob.Kind == KTable && ob.Table >= 0 && b.x.Tables[ob.Table].Label == "strings" {
			tables = append(tables, o)
		}
	}
	// A strings table's entries are the function's strings too.
	for _, t := range tables {
		tb := b.x.Tables[b.s.Objs[t].Table]
		n := 0
		for _, r := range b.x.From(tb.Start, tb.End) {
			if n == MaxTableStrings {
				b.capOnce("table strings")
				break
			}
			if o, ok := b.obj(r.To); ok && b.s.Objs[o].Kind == KString {
				use(o, r, true)
				n++
			}
		}
	}
	slices.SortFunc(h.Members, func(a, c Use) int {
		oa, oc := &b.s.Objs[a.Obj], &b.s.Objs[c.Obj]
		return cmp.Or(cmp.Compare(oa.Kind, oc.Kind), cmp.Compare(oa.VA, oc.VA))
	})
	for _, u := range h.Members {
		switch b.s.Objs[u.Obj].Kind {
		case KString:
			h.Strings++
		case KImport:
			h.Imports++
		case KTable:
			h.Tables++
		case KData:
			h.Data++
		case KCode:
			h.Code++
		}
	}
	h.Thunk = len(h.Members) == 1 && h.Imports == 1 && h.Members[0].Call && h.Func.End-h.Func.Start <= 16
}

func (b *builder) capOnce(what string) {
	if !slices.Contains(b.s.Capped, what) {
		b.s.Capped = append(b.s.Capped, what)
	}
}

// obj is the object a reference to va lands on, made once per VA: a
// string (a pointer into one is the string), an import slot, a table,
// code, or data.
func (b *builder) obj(va uint64) (int32, bool) {
	if o, ok := b.objAt[va]; ok {
		return o, o >= 0
	}
	xo, ok := b.x.ObjAt(va)
	if !ok || xo.Kind == xref.TData {
		if c, in := b.x.ObjContaining(va); in && c.Kind == xref.TString {
			if o, seen := b.objAt[c.VA]; seen {
				b.objAt[va] = o
				return o, o >= 0
			}
			xo, ok = c, true
		}
	}
	if !ok {
		b.objAt[va] = -1
		return -1, false
	}
	ob := Obj{VA: xo.VA, Off: -1, Len: xo.Len, Text: xo.Text, Table: -1}
	if off, in := b.f.Space().VAToOffset(xo.VA); in {
		ob.Off = off
	}
	switch xo.Kind {
	case xref.TString:
		ob.Kind, ob.Wide = KString, xo.Wide
		ob.Text = xo.Quoted()
		b.stringText(&ob)
	case xref.TSlot:
		ob.Kind = KImport
		ob.Lib, ob.Name = b.slotName(xo.VA, xo.Text)
		ob.Key = importKey(b.f.Format, ob.Lib, ob.Name)
	case xref.TTable:
		ob.Kind, ob.Table = KTable, xo.Table
		if xo.Table >= 0 && xo.Table < len(b.s.TableKeys) {
			ob.Key = b.s.TableKeys[xo.Table]
		}
	case xref.TCode:
		ob.Kind = KCode
	default:
		ob.Kind = KData
		ob.Text = fmt.Sprintf("%#x %s", xo.VA, xo.Kind)
	}
	o := int32(len(b.s.Objs)) //nolint:gosec // bounded by MaxRefs
	b.s.Objs = append(b.s.Objs, ob)
	b.objAt[va] = o
	b.objAt[xo.VA] = o
	return o, true
}

// stringText reads a string object's exact text and makes its key, the
// one the strings engine gives the same text.
func (b *builder) stringText(o *Obj) {
	n := o.Len
	term := uint64(1)
	if o.Wide {
		term = 2
	}
	if n >= term {
		n -= term
	}
	o.Len = n
	if n > MaxString*term {
		n = MaxString * term
	}
	raw, ok := b.bytes(o.Off, n)
	if !ok {
		return
	}
	if o.Wide {
		u := make([]uint16, len(raw)/2)
		for i := range u {
			u[i] = uint16(raw[2*i]) | uint16(raw[2*i+1])<<8
		}
		o.Raw = string(utf16.Decode(u))
		o.Key = evidence.StringValueKey(evidence.EncUTF16LE, o.Raw).String()
		return
	}
	o.Raw = string(raw)
	o.Key = evidence.StringValueKey(evidence.EncASCII, o.Raw).String()
}

// slotName is an import slot's DLL and function, from the map's slots
// (the xref text is "lib!fn" or "fn").
func (b *builder) slotName(va uint64, text string) (lib, name string) {
	i := sort.Search(len(b.m.Slots), func(i int) bool { return b.m.Slots[i].VA >= va })
	if i < len(b.m.Slots) && b.m.Slots[i].VA == va {
		return b.m.Slots[i].Lib, b.m.Slots[i].Name
	}
	if l, n, ok := strings.Cut(text, "!"); ok {
		return l, n
	}
	return "", text
}

// importKey is an import's feature key: pe.imports for PE (the DLL
// lowercased, as the key grammar normalizes it), elf.dynsym.name for ELF,
// macho.imports for Mach-O (its slots and stubs come from LC_DYSYMTAB).
// "" when the format has no module field for it.
func importKey(fmtName, lib, name string) string {
	if name == "" {
		return ""
	}
	var k evidence.Key
	var err error
	switch fmtName {
	case format.PE:
		if lib == "" {
			return ""
		}
		k, err = evidence.FeatureKey("pe.imports", evidence.NormalizeFeatureValue("pe.imports", lib+"!"+name))
	case format.ELF:
		k, err = evidence.FeatureKey("elf.dynsym.name", name)
	case format.MachO:
		k, err = evidence.FeatureKey("macho.imports", name)
	default:
		return ""
	}
	if err != nil {
		return ""
	}
	return k.String()
}

// finish builds the reverse indexes.
func (b *builder) finish() {
	s := b.s
	// Objects in VA order, remapping the uses.
	order := make([]int32, len(s.Objs))
	for i := range order {
		order[i] = int32(i) //nolint:gosec // bounded
	}
	slices.SortFunc(order, func(a, c int32) int { return cmp.Compare(s.Objs[a].VA, s.Objs[c].VA) })
	remap := make([]int32, len(s.Objs))
	objs := make([]Obj, len(s.Objs))
	for to, from := range order {
		remap[from] = int32(to) //nolint:gosec // bounded
		objs[to] = s.Objs[from]
	}
	s.Objs = objs
	s.byObj = make([][]int32, len(objs))
	s.objVA = make([]uint64, len(objs))
	for i, o := range objs {
		s.objVA[i] = o.VA
		if o.Key != "" {
			s.byKey[o.Key] = append(s.byKey[o.Key], i)
		}
	}
	for hi := range s.Hoods {
		h := &s.Hoods[hi]
		for k := range h.Members {
			h.Members[k].Obj = remap[h.Members[k].Obj]
			o := h.Members[k].Obj
			s.byObj[o] = append(s.byObj[o], int32(hi)) //nolint:gosec // bounded
		}
	}
}

// --- lookups ---

// Len is the number of neighborhoods.
func (s *Set) Len() int {
	if s == nil {
		return 0
	}
	return len(s.Hoods)
}

// At is the hood that starts at va.
func (s *Set) At(va uint64) (*Hood, bool) {
	if s == nil {
		return nil, false
	}
	i, ok := s.starts[va]
	if !ok {
		return nil, false
	}
	return &s.Hoods[i], true
}

// Containing is the hood whose range or chunk holds va; the one starting
// closest below va wins.
func (s *Set) Containing(va uint64) (int, bool) {
	if s == nil {
		return 0, false
	}
	i := sort.Search(len(s.spans), func(i int) bool { return s.spans[i].lo > va })
	for j := i - 1; j >= 0 && j >= i-64; j-- {
		if va < s.spans[j].hi {
			return s.spans[j].hood, true
		}
	}
	return 0, false
}

// ObjContaining is the object whose extent holds va.
func (s *Set) ObjContaining(va uint64) (int, bool) {
	if s == nil {
		return 0, false
	}
	i := sort.Search(len(s.objVA), func(i int) bool { return s.objVA[i] > va })
	for j := i - 1; j >= 0 && j >= i-8; j-- {
		if o := s.Objs[j]; va-o.VA < max(o.Len, 1) {
			return j, true
		}
	}
	return 0, false
}

// Users are the hoods that reference object o.
func (s *Set) Users(o int) []int32 {
	if s == nil || o < 0 || o >= len(s.byObj) {
		return nil
	}
	return s.byObj[o]
}

// ByKey are the objects with evidence key k.
func (s *Set) ByKey(k string) []int {
	if s == nil {
		return nil
	}
	return s.byKey[k]
}

// Summary is a one-line description: "1,204 neighborhoods, 3,977 objects".
func (s *Set) Summary() string {
	if s == nil {
		return "no neighborhoods"
	}
	n := 0
	for i := range s.Hoods {
		if len(s.Hoods[i].Members) > 0 {
			n++
		}
	}
	return fmt.Sprintf("%d of %d functions reference strings, imports or data (%d objects)", n, len(s.Hoods), len(s.Objs))
}

// TableEvidence is every data table as region Evidence
// (region:table:<sha256>, per sample and never indexed): its span,
// its label and entry count, whether every entry is relocated, and how
// many functions reference it.
func (s *Set) TableEvidence(id evidence.BufferID, x *xref.Index) []evidence.Evidence {
	if s == nil || x == nil {
		return nil
	}
	users := map[int]int{}
	for i, o := range s.Objs {
		if o.Kind == KTable {
			users[o.Table] = len(s.byObj[i])
		}
	}
	out := make([]evidence.Evidence, 0, len(x.Tables))
	seen := map[string]int{}
	for i, t := range x.Tables {
		if i >= len(s.TableKeys) || s.TableKeys[i] == "" {
			continue
		}
		k := s.TableKeys[i]
		sp := evidence.Span{BufferID: id, Offset: t.Offset, Length: int64(t.End - t.Start), Label: t.Name()} //nolint:gosec // in the file
		if j, dup := seen[k]; dup {                                                                          // the same bytes twice: one key, two spans
			out[j].Spans = append(out[j].Spans, sp)
			continue
		}
		key, err := evidence.ParseKey(k)
		if err != nil {
			continue
		}
		e := evidence.New(key, "xrefs", t.Name())
		e.Spans = []evidence.Span{sp}
		e.Meta = map[string]string{
			"table":   t.Label,
			"entries": fmt.Sprint(t.Entries),
			"va":      fmt.Sprintf("%#x", t.Start),
			"exact":   fmt.Sprint(t.Exact),
		}
		if n := users[i]; n > 0 {
			e.Meta["functions"] = fmt.Sprint(n)
		}
		seen[k] = len(out)
		out = append(out, e)
	}
	return out
}
