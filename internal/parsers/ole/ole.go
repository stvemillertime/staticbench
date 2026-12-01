// Package ole parses OLE compound files ([MS-CFB]: legacy Office
// documents, MSI packages, Outlook messages) into the document model of
// internal/parsers/obj: the storage tree with every stream located in the
// file, and the sb.ole.* features.
//
// It reads the header, the allocation tables and the directory, and the
// first megabytes of the few streams it interprets (the property sets,
// the VBA project's dir stream, an Ole10Native header). Nothing is
// executed and nothing is written. Every offset it reports is a file
// offset inside the buffer; a hostile file costs time linear in its size.
package ole

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"golang.org/x/text/encoding"
	"golang.org/x/text/encoding/charmap"
	"golang.org/x/text/encoding/japanese"
	"golang.org/x/text/encoding/korean"
	"golang.org/x/text/encoding/simplifiedchinese"
	"golang.org/x/text/encoding/traditionalchinese"

	"staticbench/internal/buffer"
	"staticbench/internal/derive/transform"
	"staticbench/internal/evidence"
	"staticbench/internal/format"
	"staticbench/internal/parsers/obj"
)

const (
	maxRegSect = 0xfffffffa // the highest regular sector number
	endOfChain = 0xfffffffe
	noStream   = 0xffffffff

	dirEntry   = 128
	miniSector = 64
	miniCutoff = 4096

	typeStorage = 1
	typeStream  = 2
	typeRoot    = 5

	// maxRead bounds how much of one stream is assembled for reading.
	maxRead = 1 << 20
	// maxDir bounds how much of a VBA dir stream is decompressed (each
	// 5 bytes of LZNT1 can decode to 4096).
	maxDir = 32 << 10
	// maxText bounds a string value taken from a stream.
	maxText = 512
)

var le = binary.LittleEndian

// Parse parses data as a compound file. It returns a nil File only when
// the header is unreadable; otherwise err (wrapping obj.ErrMalformed)
// lists the anomalies of a File that is still useful for display. A
// fault while reading a truncated mapping is a *buffer.FaultError.
func Parse(data []byte) (*obj.File, error) { return ParseCtx(context.Background(), data) }

// ParseCtx is Parse that stops when ctx ends: the File
// holds what was read by then and is marked Capped "deadline".
func ParseCtx(ctx context.Context, data []byte) (*obj.File, error) {
	var f *obj.File
	gerr := buffer.Guard(func() { f = parse(data, obj.Stop(ctx)); f.Finish() })
	if gerr != nil {
		return nil, gerr
	}
	if f.Format == "" {
		return nil, &obj.MalformedError{Format: format.OLE, Anomalies: f.Anomalies}
	}
	return f, f.Err()
}

// run is a piece of a stream: n bytes at stream position pos, in the
// file at off.
type run struct{ pos, off, n int64 }

type entry struct {
	name               string
	typ                byte
	left, right, child uint32
	clsid              [16]byte
	start              uint32
	size               int64
	at                 int64 // file offset of the directory entry, or -1
	runs               []run
	mini, broken       bool
	path               string
	seen               bool
	kids               []int
	// what the interpreters add to the row
	note, recipe string
}

type parser struct {
	f        *obj.File
	d        []byte
	size, ss int64
	per      int64    // FAT entries per sector
	fat      []uint32 // the FAT's sector numbers, in order
	nsec     int64
	steps    int64 // chain steps left: bounds overlapping chains
	cut      bool  // a sector cut short by the end of the file was reported
	miniFAT  []run
	miniData []run
	entries  []entry
	// intact is false when the directory, the mini stream or the mini
	// FAT is not all there: olestream, which reads them anew, might then
	// not find a stream where the parser did.
	intact bool
}

func parse(data []byte, stop func() bool) *obj.File {
	f := obj.NewFileStop(int64(len(data)), stop)
	ss, ok := format.OLEHeader(data)
	if !ok {
		f.Anomaly("bad-header", 0, "not a compound file header")
		return f
	}
	p := &parser{f: f, d: data, size: int64(len(data)), ss: ss, per: ss / 4, intact: true}
	p.nsec = (p.size + ss - 1) / ss
	p.steps = 4*p.nsec + 1<<16
	f.Format, f.Endian = format.OLE, "le"
	major := le.Uint16(data[0x1a:])
	f.Title = fmt.Sprintf("OLE compound file v%d", major)
	f.Add("sb.ole.version", strconv.Itoa(int(major)), "", obj.L(0x1a, 2, "major version"))
	if major == 3 && ss != 512 || major == 4 && ss != 4096 || major != 3 && major != 4 {
		f.Anomaly("version-sector-mismatch", 0x1a, "version %d with %d-byte sectors", major, ss)
	}
	if le.Uint16(data[0x20:]) != 6 {
		f.Anomaly("mini-sector-size", 0x20, "mini sector shift %d, not 6", le.Uint16(data[0x20:]))
	}
	if c := le.Uint32(data[0x38:]); c != miniCutoff {
		f.Anomaly("mini-cutoff", 0x38, "mini stream cutoff %d, not 4096", c)
	}
	p.readFAT()
	p.readDirectory()
	if len(p.entries) > 0 {
		p.locate()
		p.tree()
		p.interpret()
	}
	hdr := obj.Part{Label: "header", Detail: fmt.Sprintf("%d-byte sectors, %s", ss, plural(len(p.fat), "FAT sector")),
		Range: obj.Range{Offset: 0, Length: min(512, p.size)}, Path: "sb.ole.version", Value: strconv.Itoa(int(major))}
	f.Parts = append(f.Parts, hdr)
	if len(p.entries) > 0 {
		budget := obj.MaxParts
		f.Parts = append(f.Parts, p.part(0, 0, &budget))
		var orphans []obj.Part
		for i := range p.entries {
			if e := &p.entries[i]; !e.seen && (e.typ == typeStorage || e.typ == typeStream) && budget > 0 {
				e.path = "(unreferenced)/" + e.name
				orphans = append(orphans, p.part(i, 1, &budget))
			}
		}
		if len(orphans) > 0 {
			f.Parts = append(f.Parts, obj.Part{Label: fmt.Sprintf("unreferenced entries (%d)", len(orphans)),
				Detail: "in the directory, in no storage", Children: orphans})
			f.Add("sb.ole.unreferenced_entries", strconv.Itoa(len(orphans)), "")
		}
	}
	if end, ok := format.OLELen(data); ok && end < p.size {
		n := p.size - end
		f.AddRegion("overlay", "overlay", end, n)
		f.Add("sb.ole.overlay.offset", strconv.FormatInt(end, 10), "", obj.L(end, n, "overlay"))
		f.Add("sb.ole.overlay.size", strconv.FormatInt(n, 10), "", obj.L(end, n, "overlay"))
		f.Parts = append(f.Parts, obj.Part{Label: "overlay", Detail: size(n), Range: obj.Range{Offset: end, Length: n}})
	}
	f.AddAnomalyFeatures("sb.ole.anomaly", 0, p.size)
	return f
}

// sectorOff is the file offset of sector n, when it starts in the file.
func (p *parser) sectorOff(n uint32) (int64, bool) {
	off := (int64(n) + 1) * p.ss
	return off, n <= maxRegSect && off < p.size
}

// readFAT lists the FAT's sectors: 109 in the header, the rest in the
// DIFAT chain.
func (p *parser) readFAT() {
	want := int64(le.Uint32(p.d[0x2c:]))
	add := func(sec uint32, at int64) bool {
		if int64(len(p.fat)) >= min(want, p.nsec) {
			return false
		}
		if off, ok := p.sectorOff(sec); !ok || off+p.ss > p.size {
			p.f.Anomaly("fat-sector-past-eof", at, "FAT sector %d is not in the file", sec)
			return false
		}
		p.fat = append(p.fat, sec)
		return true
	}
	for k := int64(0); k < 109; k++ {
		sec := le.Uint32(p.d[0x4c+4*k:])
		if sec > maxRegSect || !add(sec, 0x4c+4*k) {
			break
		}
	}
	dif := le.Uint32(p.d[0x44:])
	for hops := int64(0); dif <= maxRegSect && int64(len(p.fat)) < want; hops++ {
		if p.f.Tick() { // the interrupt
			break
		}
		off, ok := p.sectorOff(dif)
		if !ok || off+p.ss > p.size || hops > p.nsec {
			p.f.Anomaly("difat-chain-broken", 0x44, "DIFAT sector %d is not in the file, or the chain loops", dif)
			return
		}
		for k := int64(0); k < p.per-1; k++ {
			sec := le.Uint32(p.d[off+4*k:])
			if sec > maxRegSect {
				continue
			}
			if !add(sec, off+4*k) {
				return
			}
		}
		dif = le.Uint32(p.d[off+p.ss-4:])
	}
}

// next is the FAT entry of sector n.
func (p *parser) next(n uint32) (uint32, bool) {
	i := int64(n) / p.per
	if i >= int64(len(p.fat)) {
		return 0, false
	}
	return le.Uint32(p.d[(int64(p.fat[i])+1)*p.ss+int64(n)%p.per*4:]), true
}

func appendRun(runs []run, off, n int64) []run {
	if k := len(runs) - 1; k >= 0 && runs[k].off+runs[k].n == off {
		runs[k].n += n
		return runs
	}
	pos := int64(0)
	if k := len(runs) - 1; k >= 0 {
		pos = runs[k].pos + runs[k].n
	}
	return append(runs, run{pos: pos, off: off, n: n})
}

func total(runs []run) int64 {
	if len(runs) == 0 {
		return 0
	}
	return runs[len(runs)-1].pos + runs[len(runs)-1].n
}

// chain follows the FAT from start. want is the stream's size, or -1 to
// follow to the end mark. ok is false when the chain leaves the file,
// loops, or ends before want bytes.
func (p *parser) chain(start uint32, want int64) (runs []run, ok bool) {
	n, left := start, want
	for n <= maxRegSect {
		if want >= 0 && left <= 0 {
			return runs, true
		}
		if p.steps--; p.steps < 0 {
			return runs, false
		}
		off, in := p.sectorOff(n)
		if !in {
			return runs, false
		}
		ln := min(p.ss, p.size-off)
		if ln < p.ss && !p.cut {
			p.cut = true
			p.f.Anomaly("truncated-sector", off, "sector %d is cut short by the end of the file", n)
		}
		if want >= 0 {
			ln = min(ln, left)
			left -= ln
		}
		runs = appendRun(runs, off, ln)
		nx, in := p.next(n)
		if !in {
			return runs, want >= 0 && left <= 0
		}
		n = nx
	}
	return runs, n == endOfChain && (want < 0 || left <= 0)
}

// at maps [pos, pos+n) of a stream to the file, when one run holds it.
func at(runs []run, pos, n int64) (int64, bool) {
	i := sort.Search(len(runs), func(i int) bool { return runs[i].pos+runs[i].n > pos })
	if i == len(runs) || pos < runs[i].pos || pos+n > runs[i].pos+runs[i].n {
		return 0, false
	}
	return runs[i].off + pos - runs[i].pos, true
}

// read assembles up to limit bytes of a stream.
func (p *parser) read(runs []run, limit int64) []byte {
	n := min(total(runs), limit)
	out := make([]byte, 0, n)
	for _, r := range runs {
		if int64(len(out)) >= n {
			break
		}
		out = append(out, p.d[r.off:r.off+min(r.n, n-int64(len(out)))]...)
	}
	return out
}

func (p *parser) readDirectory() {
	runs, ok := p.chain(le.Uint32(p.d[0x30:]), -1)
	if !ok {
		p.f.Anomaly("dir-chain-broken", 0x30, "the directory's sector chain leaves the file or loops")
		p.intact = false
	}
	n := total(runs) / dirEntry
	if n > obj.MaxParts {
		n = obj.MaxParts
		p.f.Capped = append(p.f.Capped, "sb.ole.streams.name")
	}
	p.entries = make([]entry, 0, n)
	for i := int64(0); i < n; i++ {
		if p.f.Tick() { // the interrupt
			break
		}
		off, ok := at(runs, i*dirEntry, dirEntry)
		if !ok {
			p.entries = append(p.entries, entry{at: -1})
			continue
		}
		b := p.d[off : off+dirEntry]
		e := entry{at: off, typ: b[0x42], left: le.Uint32(b[0x44:]), right: le.Uint32(b[0x48:]), child: le.Uint32(b[0x4c:]),
			start: le.Uint32(b[0x74:]), size: obj.I64(le.Uint64(b[0x78:]))}
		copy(e.clsid[:], b[0x50:0x60])
		if p.ss == 512 { // version 3 writers may leave garbage in the high half
			e.size = int64(le.Uint32(b[0x78:]))
		}
		nl := int(le.Uint16(b[0x40:]))
		if nl < 2 || nl > 64 || nl%2 != 0 {
			if e.typ != 0 { // an unused entry's fields mean nothing
				p.f.Anomaly("dir-name-length", off+0x40, "entry %d has a name of %d bytes", i, nl)
			}
			nl = min(max(nl&^1, 2), 64)
		}
		if nl >= 2 {
			e.name = strings.TrimRight(obj.UTF16(b[:nl-2]), "\x00")
		}
		if i == 0 && e.typ != typeRoot {
			p.f.Anomaly("no-root-entry", off+0x42, "the first directory entry has type %d", e.typ)
		}
		p.entries = append(p.entries, e)
	}
}

// locate maps every stream to the file: the mini stream and its table
// first, then each entry by its size.
func (p *parser) locate() {
	root := &p.entries[0]
	if root.start <= maxRegSect {
		var ok bool
		if p.miniData, ok = p.chain(root.start, root.size); !ok {
			p.f.Anomaly("mini-stream-broken", root.at, "the mini stream's chain leaves the file, loops or is short")
			p.intact = false
		}
		if p.miniFAT, ok = p.chain(le.Uint32(p.d[0x3c:]), -1); !ok {
			p.f.Anomaly("minifat-chain-broken", 0x3c, "the mini FAT's chain leaves the file or loops")
			p.intact = false
		}
	}
	root.runs = p.miniData
	for i := 1; i < len(p.entries); i++ {
		e := &p.entries[i]
		if e.typ != typeStream || e.size == 0 {
			continue
		}
		var ok bool
		if e.size < miniCutoff {
			e.mini = true
			e.runs, ok = p.miniChain(e.start, e.size)
		} else {
			e.runs, ok = p.chain(e.start, e.size)
		}
		if !ok {
			e.broken = true
			p.f.Anomaly("stream-chain-broken", e.at, "stream %q: %d of %d bytes are in the file", e.name, total(e.runs), e.size)
		}
	}
}

func (p *parser) miniChain(start uint32, want int64) (runs []run, ok bool) {
	n, left := start, want
	for hops := 0; n <= maxRegSect && left > 0; hops++ {
		if hops > miniCutoff/miniSector {
			return runs, false
		}
		ln := min(miniSector, left)
		off, in := at(p.miniData, int64(n)*miniSector, ln)
		if !in {
			return runs, false
		}
		runs = appendRun(runs, off, ln)
		left -= ln
		tab, in := at(p.miniFAT, int64(n)*4, 4)
		if !in {
			return runs, left <= 0
		}
		n = le.Uint32(p.d[tab:])
	}
	return runs, left <= 0
}

// tree walks the storages from the root, in directory order, and names
// every entry by its path.
func (p *parser) tree() {
	p.entries[0].seen = true
	type item struct{ idx, depth int }
	work := []item{{0, 0}}
	for len(work) > 0 {
		if p.f.Tick() { // the interrupt
			break
		}
		it := work[len(work)-1]
		work = work[:len(work)-1]
		e := &p.entries[it.idx]
		if e.typ != typeStorage && e.typ != typeRoot {
			continue
		}
		if it.depth >= obj.MaxPartDepth-2 {
			p.f.Anomaly("dir-too-deep", e.at, "storages nested deeper than %d", obj.MaxPartDepth-2)
			continue
		}
		e.kids = p.siblings(e.child, e.at)
		for _, k := range e.kids {
			c := &p.entries[k]
			c.path = c.name
			if it.idx != 0 {
				c.path = e.path + "/" + c.name
			}
			work = append(work, item{k, it.depth + 1})
		}
	}
}

// siblings is the in-order walk of one storage's red-black tree.
func (p *parser) siblings(first uint32, at int64) []int {
	var out []int
	var stack []uint32
	cur := first
	for {
		for cur != noStream {
			if p.f.Tick() { // the interrupt
				break
			}
			if int64(cur) >= int64(len(p.entries)) || p.entries[cur].typ == 0 {
				p.f.Anomaly("dir-bad-reference", at, "a storage names entry %d, which is not in the directory", cur)
				break
			}
			if p.entries[cur].seen {
				p.f.Anomaly("dir-cycle", p.entries[cur].at, "entry %d is reached twice", cur)
				break
			}
			p.entries[cur].seen = true
			stack = append(stack, cur)
			cur = p.entries[cur].left
		}
		if len(stack) == 0 {
			return out
		}
		cur = stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		out = append(out, int(cur))
		cur = p.entries[cur].right
	}
}

// part is entry i as a Structure row, with its storage's children.
func (p *parser) part(i, depth int, budget *int) obj.Part {
	e := &p.entries[i]
	*budget--
	pt := obj.Part{Label: visible(e.name), Anomaly: e.broken}
	if e.at >= 0 {
		pt.Range = obj.Range{Offset: e.at, Length: dirEntry}
	}
	switch e.typ {
	case typeRoot, typeStorage:
		pt.Detail = "storage"
		if e.typ == typeRoot {
			pt.Detail, pt.Open = "root storage", true
		}
		if e.clsid != [16]byte{} {
			pt.Detail += " · " + guid(e.clsid[:])
		}
		if e.typ == typeStorage {
			pt.Path, pt.Value = "sb.ole.storages.name", visible(e.path)
		}
		pt.Open = pt.Open || depth < 2
		for _, k := range e.kids {
			if *budget <= 0 || depth+1 >= obj.MaxPartDepth {
				break
			}
			pt.Children = append(pt.Children, p.part(k, depth+1, budget))
		}
	default:
		pt.Path, pt.Value = "sb.ole.streams.name", visible(e.path)
		pt.Detail = size(e.size)
		if e.mini {
			pt.Detail += " · mini"
		}
		if len(e.runs) > 0 {
			pt.Range = obj.Range{Offset: e.runs[0].off, Length: e.runs[0].n}
			if len(e.runs) > 1 {
				pt.Detail += fmt.Sprintf(" · %d fragments, the first shown", len(e.runs))
				if e.recipe == "" && !e.broken && p.intact {
					e.recipe = p.wholeRecipe(i, "")
					pt.Detail += " (X opens it whole)"
				}
			}
		}
		if e.note != "" {
			pt.Detail += " · " + e.note
		}
		pt.Recipe = e.recipe
	}
	return pt
}

// wholeRecipe is the recipe that reads all of entry i's stream, in
// however many pieces the file holds it, then tail.
func (p *parser) wholeRecipe(i int, tail string) string {
	return obj.Recipe(0, p.size, strings.TrimSuffix(fmt.Sprintf("olestream(entry=%d) | %s", i, tail), " | "))
}

// interpret emits the features: names, class IDs, the document kind,
// the property sets, the VBA project, MSI tables and Ole10Native.
func (p *parser) interpret() {
	f := p.f
	root := &p.entries[0]
	if root.clsid != [16]byte{} {
		f.Add("sb.ole.root_clsid", guid(root.clsid[:]), "", obj.L(root.at+0x50, 16, "CLSID"))
	}
	names := map[string]bool{}
	streams, capped := 0, false
	msi := root.clsid == msiCLSID || root.clsid == mspCLSID || root.clsid == mstCLSID
	for i := 1; i < len(p.entries); i++ {
		if p.f.Tick() { // the interrupt
			break
		}
		e := &p.entries[i]
		if !e.seen {
			continue
		}
		if name, table, ok := msiName(e.name); ok && e.typ == typeStream {
			msi = msi || table
			e.note = "MSI " + visible(name)
			if table {
				e.note = "MSI table " + visible(name)
				f.Add("sb.ole.msi.tables", visible(name), "", p.spans(e)...)
			} else {
				f.Add("sb.ole.msi.streams", visible(name), "", p.spans(e)...)
			}
		}
		switch e.typ {
		case typeStorage:
			f.Add("sb.ole.storages.name", visible(e.path), "", obj.L(e.at, dirEntry, "entry"))
			if e.clsid != [16]byte{} {
				f.Add("sb.ole.clsid", guid(e.clsid[:]), "", obj.L(e.at+0x50, 16, "CLSID"))
			}
		case typeStream:
			if streams++; streams > obj.MaxFeatures {
				capped = true
				continue
			}
			names[strings.ToLower(e.path)] = true
			f.Add("sb.ole.streams.name", visible(e.path), "", p.spans(e)...)
			switch strings.ToLower(e.name) {
			case "\x05summaryinformation":
				p.properties(e, summaryProps, "sb.ole.summary.")
			case "\x05documentsummaryinformation":
				p.properties(e, docSummaryProps, "sb.ole.doc_summary.")
			case "\x01ole10native":
				p.native(i, e)
			}
		}
	}
	if capped {
		f.Capped = append(f.Capped, "sb.ole.streams.name")
	}
	kind := ""
	for _, k := range kinds {
		if names[k.stream] {
			kind = k.kind
			break
		}
	}
	if msi {
		kind = "msi"
	}
	if kind != "" {
		f.Add("sb.ole.kind", kind, "", obj.L(root.at, dirEntry, "root entry"))
		f.Title += " · " + kind
	}
	p.vba()
}

var kinds = []struct{ stream, kind string }{
	{"worddocument", "word"}, {"workbook", "excel"}, {"book", "excel"}, {"powerpoint document", "powerpoint"},
	{"visiodocument", "visio"}, {"__properties_version1.0", "outlook-msg"}, {"encryptedpackage", "encrypted-ooxml"},
	{"\x01ole10native", "ole10native"}, {"equation native", "equation"},
}

// spans locates an entry: its directory entry and its first bytes.
func (p *parser) spans(e *entry) []obj.Loc {
	out := []obj.Loc{obj.L(e.at, dirEntry, "entry")}
	if len(e.runs) > 0 {
		out = append(out, obj.L(e.runs[0].off, e.runs[0].n, "data"))
	}
	return out
}

// loc is a labelled span of a stream range, when one run holds it; else
// the stream's first run.
func (p *parser) loc(e *entry, pos, n int64, label string) obj.Loc {
	if off, ok := at(e.runs, pos, n); ok {
		return obj.L(off, n, label)
	}
	if len(e.runs) > 0 {
		return obj.L(e.runs[0].off, e.runs[0].n, label)
	}
	return obj.L(e.at, dirEntry, label)
}

// --- property sets ([MS-OLEPS]) ---

var summaryProps = map[uint32]string{2: "title", 3: "subject", 4: "author", 5: "keywords", 6: "comments", 7: "template",
	8: "last_saved_by", 9: "revision", 12: "created", 13: "last_saved", 18: "application"}

var docSummaryProps = map[uint32]string{2: "category", 14: "manager", 15: "company"}

func (p *parser) properties(e *entry, names map[uint32]string, prefix string) {
	b := p.read(e.runs, maxRead)
	if len(b) < 48 || le.Uint16(b) != 0xfffe {
		return
	}
	set := int64(le.Uint32(b[44:]))
	if set < 48 || set+8 > int64(len(b)) {
		return
	}
	count := int64(le.Uint32(b[set+4:]))
	for k := int64(0); k < min(count, 256); k++ {
		ent := set + 8 + 8*k
		if ent+8 > int64(len(b)) {
			return
		}
		name, ok := names[le.Uint32(b[ent:])]
		at := set + int64(le.Uint32(b[ent+4:]))
		if !ok || at+8 > int64(len(b)) {
			continue
		}
		var val string
		start, vlen := at+8, int64(0)
		switch le.Uint32(b[at:]) & 0xffff {
		case 0x1e: // VT_LPSTR
			n := int64(le.Uint32(b[at+4:]))
			if n > int64(len(b))-at-8 {
				continue
			}
			val, vlen = text(b[at+8:at+8+n]), n
		case 0x1f: // VT_LPWSTR
			n := 2 * int64(le.Uint32(b[at+4:]))
			if n > int64(len(b))-at-8 {
				continue
			}
			val, vlen = clip(strings.TrimRight(obj.UTF16(b[at+8:at+8+n]), "\x00")), n
		case 0x40: // VT_FILETIME
			if at+12 > int64(len(b)) {
				continue
			}
			ft := le.Uint64(b[at+4:])
			// To the FILETIME's 100 ns, in the one form a sample's times
			// are drawn (RFC 3339 to the second before).
			t, ok := evidence.Filetime(ft)
			if !ok {
				continue
			}
			val = evidence.StampTime(t)
			start, vlen = at+4, 8
		default:
			continue
		}
		if val == "" {
			continue
		}
		p.f.Add(prefix+name, val, "", p.loc(e, start, vlen, name))
	}
}

// --- VBA ([MS-OVBA]) ---

// vba reads each VBA project's dir stream: the project name, and each
// module's name, stream and source offset. A module's stream gets a
// recipe that opens its source: MS-OVBA compression is LZNT1 behind a
// one-byte signature.
func (p *parser) vba() {
	lz, ok := transform.Lookup("lznt1")
	for i := range p.entries {
		st := &p.entries[i]
		if !st.seen || st.typ != typeStorage || !strings.EqualFold(st.name, "VBA") {
			continue
		}
		var dir *entry
		for _, k := range st.kids {
			if strings.EqualFold(p.entries[k].name, "dir") && p.entries[k].typ == typeStream {
				dir = &p.entries[k]
			}
		}
		if dir == nil {
			continue
		}
		p.f.Add("sb.ole.has_macros", "true", "", p.spans(dir)...)
		dir.note = "VBA project directory"
		// A dir stream is a few kilobytes; reading no more bounds what
		// a hostile one can make the decompressor allocate.
		raw := p.read(dir.runs, maxDir)
		if !ok || len(raw) < 2 || raw[0] != 1 {
			continue
		}
		b, err := lz.Fn(raw[1:], nil)
		if err != nil {
			p.f.Anomaly("vba-dir-unreadable", dir.at, "the VBA dir stream does not decompress: %v", err)
			continue
		}
		p.vbaDir(st, dir, b)
	}
}

// vbaDir reads the records of a decompressed dir stream. A module's
// name and its stream's name come twice: in the project's code page
// (MODULENAME, MODULESTREAMNAME) and in UTF-16 (MODULENAMEUNICODE, the
// stream name's Unicode half). The UTF-16 one is the name; the code-page
// one is read through PROJECTCODEPAGE when it is all there is.
func (p *parser) vbaDir(st, dir *entry, b []byte) {
	cp := uint16(1252)
	var name, nameU, stream, streamU []byte
	offset := int64(-1)
	flush := func() {
		defer func() { name, nameU, stream, streamU, offset = nil, nil, nil, nil, -1 }()
		names := []string{unicodeName(streamU), mbcs(cp, stream), unicodeName(nameU), mbcs(cp, name)}
		label := cmpOr(cmpOr(names[2], names[3]), cmpOr(names[0], names[1]))
		if label == "" {
			return
		}
		mod := -1
		for _, want := range names {
			for _, k := range st.kids {
				if c := &p.entries[k]; mod < 0 && want != "" && c.typ == typeStream && strings.EqualFold(visible(c.name), want) {
					mod = k
				}
			}
		}
		if mod < 0 {
			p.f.Add("sb.ole.vba.modules.name", label, "", p.spans(dir)...)
			return
		}
		m := &p.entries[mod]
		p.f.Add("sb.ole.vba.modules.name", label, "", p.spans(m)...)
		m.note = "VBA module " + label
		if offset < 0 || offset >= m.size || m.broken {
			return
		}
		switch {
		case len(m.runs) == 1:
			m.recipe = obj.Recipe(m.runs[0].off+offset, m.size-offset, "skip(1) | lznt1")
		case len(m.runs) > 1 && p.intact: // in pieces: the whole stream, then the source in it
			m.recipe = p.wholeRecipe(mod, fmt.Sprintf("skip(%d) | lznt1", offset+1))
		default:
			return
		}
		m.note += fmt.Sprintf(", source at +%#x (X opens it)", offset)
	}
	for i, modules := 0, 0; i+6 <= len(b) && modules <= obj.MaxParts; {
		id, n := le.Uint16(b[i:]), int64(le.Uint32(b[i+2:]))
		i += 6
		if id == 0x0009 { // PROJECTVERSION: its size field says 4, six bytes follow
			n = 6
		}
		if n > int64(len(b)-i) {
			break
		}
		data := b[i : i+int(n)]
		i += int(n)
		switch id {
		case 0x0003: // PROJECTCODEPAGE
			if len(data) >= 2 {
				cp = le.Uint16(data)
			}
		case 0x0004: // PROJECTNAME
			if v := mbcs(cp, data); v != "" {
				p.f.Add("sb.ole.vba.project_name", v, "", p.spans(dir)...)
			}
		case 0x0019: // MODULENAME
			flush()
			modules++
			name = data
		case 0x0047: // MODULENAMEUNICODE
			nameU = data
		case 0x001a: // MODULESTREAMNAME
			stream = data
		case 0x0032: // its Unicode half
			streamU = data
		case 0x0031: // MODULEOFFSET
			if len(data) >= 4 {
				offset = int64(le.Uint32(data))
			}
		case 0x002b: // the module's terminator
			flush()
		}
	}
	flush()
}

// unicodeName is a UTF-16LE record as a value.
func unicodeName(b []byte) string {
	if len(b) > 2*maxText {
		b = b[:2*maxText]
	}
	return clip(strings.TrimRight(obj.UTF16(b), "\x00"))
}

// mbcs is a string in code page cp as a value. ASCII reads as itself; a
// code page Windows writes VBA projects in is decoded; anything else
// reads as text does.
func mbcs(cp uint16, b []byte) string {
	b = bytes.TrimRight(b, "\x00")
	if len(b) > maxText {
		b = b[:maxText]
	}
	ascii := true
	for _, c := range b {
		ascii = ascii && c < 0x80
	}
	if enc := codePage(cp); !ascii && enc != nil {
		if s, err := enc.NewDecoder().Bytes(b); err == nil && utf8.Valid(s) {
			return clip(string(s))
		}
	}
	return text(b)
}

// codePage is the decoder of a Windows code page, or nil (65001 and
// unknown pages read as text does: UTF-8, else Latin-1).
func codePage(cp uint16) encoding.Encoding {
	switch cp {
	case 874:
		return charmap.Windows874
	case 932:
		return japanese.ShiftJIS
	case 936:
		return simplifiedchinese.GBK
	case 949:
		return korean.EUCKR
	case 950:
		return traditionalchinese.Big5
	case 1250:
		return charmap.Windows1250
	case 1251:
		return charmap.Windows1251
	case 1252:
		return charmap.Windows1252
	case 1253:
		return charmap.Windows1253
	case 1254:
		return charmap.Windows1254
	case 1255:
		return charmap.Windows1255
	case 1256:
		return charmap.Windows1256
	case 1257:
		return charmap.Windows1257
	case 1258:
		return charmap.Windows1258
	case 10000:
		return charmap.Macintosh
	}
	return nil
}

// --- Ole10Native ---

// native reads an Ole10Native stream: a packaged file with the name and
// the paths it was embedded from.
func (p *parser) native(i int, e *entry) {
	b := p.read(e.runs, maxRead)
	n, ok := Native(b)
	if !ok {
		return
	}
	add := func(path, v string, pos, ln int64) {
		if v != "" {
			p.f.Add(path, v, "", p.loc(e, pos, ln, "Ole10Native"))
		}
	}
	add("sb.ole.native.label", n.Label, n.LabelAt, int64(len(n.Label)))
	add("sb.ole.native.source_path", n.Path, n.PathAt, int64(len(n.Path)))
	add("sb.ole.native.temp_path", n.Temp, n.TempAt, int64(len(n.Temp)))
	e.note = "package " + visible(n.Label)
	if n.DataLen <= 0 {
		return
	}
	if off, in := at(e.runs, n.DataAt, n.DataLen); in {
		e.recipe = obj.Recipe(off, n.DataLen, "")
		e.note += " (X opens the file in it)"
	} else if !e.broken && p.intact && total(e.runs) <= maxRead { // in pieces, and all of it read
		e.recipe = p.wholeRecipe(i, fmt.Sprintf("skip(%d) | take(%d)", n.DataAt, n.DataLen))
		e.note += " (X opens the file in it)"
	}
}

// NativePackage is the header of an Ole10Native stream or an OLE 1.0
// Package object's native data.
type NativePackage struct {
	Label, Path, Temp       string
	LabelAt, PathAt, TempAt int64
	DataAt, DataLen         int64
}

// Native reads b as Ole10Native data: a 4-byte size, a 2-byte type, the
// label, the source path, 8 bytes, the temporary path, and the file.
func Native(b []byte) (NativePackage, bool) {
	var n NativePackage
	if len(b) < 16 {
		return n, false
	}
	i := int64(6)
	str := func() (string, int64, bool) {
		j := bytes.IndexByte(b[i:min(int64(len(b)), i+maxText)], 0)
		if j < 0 {
			return "", 0, false
		}
		s, at := string(b[i:i+int64(j)]), i
		i += int64(j) + 1
		return s, at, utf8.ValidString(s) || len(s) > 0
	}
	var ok bool
	if n.Label, n.LabelAt, ok = str(); !ok {
		return n, false
	}
	if n.Path, n.PathAt, ok = str(); !ok {
		return n, false
	}
	if i+8 > int64(len(b)) {
		return n, false
	}
	i += 4                        // two reserved words
	tl := int64(le.Uint32(b[i:])) // the temporary path's length, with its NUL
	if i += 4; tl > maxText || i+tl+4 > int64(len(b)) {
		return n, false
	}
	n.Temp, n.TempAt = strings.TrimRight(string(b[i:i+tl]), "\x00"), i
	i += tl
	n.DataLen = int64(le.Uint32(b[i:]))
	n.DataAt = i + 4
	if n.DataLen > int64(len(b))-n.DataAt {
		n.DataLen = int64(len(b)) - n.DataAt
	}
	n.Label, n.Path, n.Temp = text([]byte(n.Label)), text([]byte(n.Path)), text([]byte(n.Temp))
	return n, n.Label != "" || n.Path != ""
}

// --- MSI ---

var (
	msiCLSID = [16]byte{0x84, 0x10, 0x0c, 0x00, 0, 0, 0, 0, 0xc0, 0, 0, 0, 0, 0, 0, 0x46}
	mspCLSID = [16]byte{0x86, 0x10, 0x0c, 0x00, 0, 0, 0, 0, 0xc0, 0, 0, 0, 0, 0, 0, 0x46}
	mstCLSID = [16]byte{0x82, 0x10, 0x0c, 0x00, 0, 0, 0, 0, 0xc0, 0, 0, 0, 0, 0, 0, 0x46}
)

const msiAlphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz._"

// msiName decodes a stream name as Windows Installer packs it: two
// characters in each code unit from U+3800, one from U+4800, and a
// leading U+4840 for a table.
func msiName(s string) (name string, table, ok bool) {
	var b strings.Builder
	for i, r := range s {
		switch {
		case r == 0x4840 && i == 0:
			table = true
		case r >= 0x3800 && r < 0x4800:
			c := r - 0x3800
			b.WriteByte(msiAlphabet[c&0x3f])
			b.WriteByte(msiAlphabet[c>>6&0x3f])
			ok = true
		case r >= 0x4800 && r < 0x4840:
			b.WriteByte(msiAlphabet[r-0x4800])
			ok = true
		default:
			b.WriteRune(r)
		}
	}
	return b.String(), table, ok || table
}

// --- text ---

func guid(b []byte) string {
	return fmt.Sprintf("%08X-%04X-%04X-%X-%X", le.Uint32(b), le.Uint16(b[4:]), le.Uint16(b[6:]), b[8:10], b[10:16])
}

// visible spells control characters as \xNN, so "\x05SummaryInformation"
// reads and compares as text.
func visible(s string) string {
	if strings.IndexFunc(s, func(r rune) bool { return r < 0x20 || r == 0x7f }) < 0 {
		return s
	}
	var b strings.Builder
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			fmt.Fprintf(&b, `\x%02x`, r)
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

// text is a code-page string as a value: NULs trimmed, bytes that are
// not UTF-8 read as Latin-1, control characters spelled out, clipped.
func text(b []byte) string {
	b = bytes.TrimRight(b, "\x00")
	if len(b) > maxText {
		b = b[:maxText]
	}
	s := string(b)
	if !utf8.Valid(b) {
		r := make([]rune, len(b))
		for i, c := range b {
			r[i] = rune(c)
		}
		s = string(r)
	}
	return visible(strings.TrimSpace(s))
}

func clip(s string) string {
	if r := []rune(s); len(r) > maxText {
		s = string(r[:maxText])
	}
	return visible(strings.TrimSpace(s))
}

func cmpOr(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

func plural(n int, word string) string {
	if n == 1 {
		return "1 " + word
	}
	return fmt.Sprintf("%d %ss", n, word)
}

func size(n int64) string {
	switch {
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MB", float64(n)/(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%d KB", n>>10)
	}
	return fmt.Sprintf("%d B", n)
}
