// Package gopclntab reads the Go runtime's pclntab:
// the function table every
// Go binary carries, stripped or not, with each function's entry PC and
// name. A stripped Go binary (-ldflags=-s -w, or garble without -tiny)
// loses its symbol table but keeps the pclntab, because the runtime needs
// it for stack traces and the garbage collector.
//
// Four layouts are read, keyed by the header magic:
//
//	go1.2  0xfffffffb  Go 1.2–1.15
//	go1.16 0xfffffffa  Go 1.16–1.17
//	go1.18 0xfffffff0  Go 1.18–1.19
//	go1.20 0xfffffff1  Go 1.20 and later
//
// Parse reads a table from its header; Find locates it in a PE, ELF or
// Mach-O parse, through its section (.gopclntab, __gopclntab) or, when
// the section is gone or never existed (PE), by scanning for the magic and
// keeping the candidate whose functab checks out. Nothing here trusts the
// file: every read is bounds-checked, entries that do not make sense are
// anomalies, and every loop has a work cap.
package gopclntab

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
)

// Magics, as the header's first four bytes in the file's byte order.
const (
	Magic12  = 0xfffffffb
	Magic116 = 0xfffffffa
	Magic118 = 0xfffffff0
	Magic120 = 0xfffffff1
)

// Work caps.
const (
	MaxFuncs     = 1 << 20 // functab entries
	MaxName      = 4096    // bytes of one function name
	maxAnomalies = 64
)

// Version is a pclntab layout.
type Version uint8

const (
	VerUnknown Version = iota
	Ver12
	Ver116
	Ver118
	Ver120
)

func (v Version) String() string {
	switch v {
	case Ver12:
		return "go1.2"
	case Ver116:
		return "go1.16"
	case Ver118:
		return "go1.18"
	case Ver120:
		return "go1.20"
	}
	return "go?"
}

// VersionOf is the layout a magic names.
func VersionOf(magic uint32) Version {
	switch magic {
	case Magic12:
		return Ver12
	case Magic116:
		return Ver116
	case Magic118:
		return Ver118
	case Magic120:
		return Ver120
	}
	return VerUnknown
}

// Func is one functab entry: [Entry, End) and the function's name.
type Func struct {
	Entry, End uint64
	Name       string
}

// Anomaly is something malformed in the table, by offset from its start.
type Anomaly struct {
	Code   string
	Detail string
	Off    int64
}

// Table is a parsed pclntab.
type Table struct {
	Version Version
	Order   binary.ByteOrder
	Quantum byte // the PC quantum: 1 on x86, 4 on ARM64 and most RISC
	PtrSize int
	// TextStart is the base Go 1.18+ entry offsets are added to: the
	// header's value, or the text start the caller gave when the header's
	// is not usable (an unrelocated PIE). 0 for go1.2 and go1.16, whose
	// entries are absolute PCs.
	TextStart uint64
	// HeaderText is the header's own runtime.text (Go 1.18+), before any
	// fallback.
	HeaderText uint64
	// Funcs are in functab order (ascending Entry). An entry that does
	// not check out is skipped as an anomaly.
	Funcs     []Func
	NFunc     int // functab entries the header states
	Anomalies []Anomaly
	Capped    bool
	nanom     int
}

// ErrNotPclntab is returned when data does not start with a pclntab
// header (bad magic, quantum or pointer size, or a header too short).
var ErrNotPclntab = errors.New("gopclntab: not a pclntab header")

// ErrBadFunctab is returned when the header parses but the function table
// does not check out: offsets out of the table, entries not ascending, or
// _func records whose entry is not the functab's.
var ErrBadFunctab = errors.New("gopclntab: function table does not check out")

// Header reads only the fixed part of a header at data: the layout, byte
// order, quantum and pointer size. It is the cheap test a magic scan runs
// on every candidate.
func Header(data []byte) (Version, binary.ByteOrder, byte, int, bool) {
	if len(data) < 8 || data[4] != 0 || data[5] != 0 {
		return VerUnknown, nil, 0, 0, false
	}
	q, p := data[6], data[7]
	if (q != 1 && q != 2 && q != 4) || (p != 4 && p != 8) {
		return VerUnknown, nil, 0, 0, false
	}
	// The magics read differently in the other byte order (none of them
	// is a byte palindrome), so the magic says the byte order.
	if v := VersionOf(binary.LittleEndian.Uint32(data)); v != VerUnknown {
		return v, binary.LittleEndian, q, int(p), true
	}
	if v := VersionOf(binary.BigEndian.Uint32(data)); v != VerUnknown {
		return v, binary.BigEndian, q, int(p), true
	}
	return VerUnknown, nil, 0, 0, false
}

// Options tune Parse.
type Options struct {
	// TextStart, when non-zero, replaces a Go 1.18+ header's runtime.text
	// when Usable rejects it: in a PIE the header's value can be the
	// unrelocated link-time address (or 0), while the .text section's
	// address is where the code is.
	TextStart uint64
	// Entry is the file's entry point. With no usable text start (a
	// stripped PIE with no section headers), the entry is the
	// _rt0_<arch>_<os> function, so text start = Entry − its entry
	// offset.
	Entry uint64
	// Usable says whether a function entry is plausible (it maps to
	// executable bytes of this file). Nil accepts every entry. Parse uses
	// it to choose between the header's text start and TextStart, and
	// skips entries it rejects.
	Usable func(va uint64) bool
	// Check is the number of leading functab entries that must check out
	// (ascending, in the table, the _func entry equal to the functab's)
	// for Parse to accept the table at all; 0 means 16. A magic scan
	// relies on it to reject a stray magic.
	Check int
}

// Parse reads the pclntab whose header starts data[0]. data may run past
// the table's end (the rest of its section or mapping); the table's own
// offsets bound what is read.
func Parse(data []byte, o Options) (*Table, error) {
	v, order, q, p, ok := Header(data)
	if !ok {
		return nil, ErrNotPclntab
	}
	t := &Table{Version: v, Order: order, Quantum: q, PtrSize: p}
	r := reader{data: data, order: order, ptr: p}
	word := func(i int) (uint64, bool) { return r.uptr(8 + i*p) }

	var functab, funcdata, nametab int64
	var nfunc uint64
	switch v {
	case Ver12:
		n, ok := word(0)
		if !ok {
			return nil, ErrNotPclntab
		}
		nfunc, functab, funcdata, nametab = n, int64(8+p), 0, 0
	case Ver116:
		n, ok1 := word(0)
		names, ok2 := word(2)
		pcln, ok3 := word(6)
		if !ok1 || !ok2 || !ok3 {
			return nil, ErrNotPclntab
		}
		nfunc, functab, funcdata, nametab = n, int64(pcln), int64(pcln), int64(names) //nolint:gosec // bounds-checked below
	case Ver118, Ver120:
		n, ok1 := word(0)
		text, ok2 := word(2)
		names, ok3 := word(3)
		pcln, ok4 := word(7)
		if !ok1 || !ok2 || !ok3 || !ok4 {
			return nil, ErrNotPclntab
		}
		nfunc, functab, funcdata, nametab = n, int64(pcln), int64(pcln), int64(names) //nolint:gosec // bounds-checked below
		t.HeaderText, t.TextStart = text, text
	}
	if nfunc == 0 || nfunc > uint64(len(data)) {
		return nil, fmt.Errorf("%w: %d functions", ErrBadFunctab, nfunc)
	}
	if functab < 0 || functab >= int64(len(data)) || nametab < 0 || nametab >= int64(len(data)) || funcdata < 0 || funcdata >= int64(len(data)) {
		return nil, fmt.Errorf("%w: header offsets out of the table", ErrBadFunctab)
	}
	t.NFunc = int(nfunc) //nolint:gosec // nfunc <= len(data)
	n := t.NFunc
	if n > MaxFuncs {
		n, t.Capped = MaxFuncs, true
	}
	ft := functabReader{r: r, at: functab, wide: v >= Ver118, funcdata: funcdata}
	if !ft.fits(n) {
		return nil, fmt.Errorf("%w: functab of %d entries runs past the table", ErrBadFunctab, t.NFunc)
	}

	// Go 1.18+: entries are offsets from runtime.text. The toolchain
	// leaves the header's copy 0 in the file (the runtime fills it from
	// moduledata; seen on go1.27 for ELF, PE and Mach-O, PIE or not), and
	// an old PIE may hold its link-time address, so the caller's text
	// section comes first, then the entry point's _rt0 function, then the
	// header's value. A non-zero header value that lands on code is kept.
	if v >= Ver118 {
		t.TextStart = t.pickText(r, ft, n, nametab, o)
	}
	base := uint64(0)
	if v >= Ver118 {
		base = t.TextStart
	}

	check := o.Check
	if check <= 0 {
		check = 16
	}
	check = min(check, n)
	if err := ft.verify(check, n); err != nil {
		return nil, err
	}

	t.Funcs = make([]Func, 0, n)
	prev := uint64(0)
	for i := 0; i < n; i++ {
		e, fo, ok := ft.entry(i)
		if !ok {
			t.anomaly("pclntab-functab-truncated", ft.pos(i), "entry %d", i)
			break
		}
		next, _, ok := ft.entry(i + 1) // entry n is the end PC
		if !ok {
			t.anomaly("pclntab-functab-truncated", ft.pos(i+1), "end of entry %d", i)
			break
		}
		if i > 0 && e < prev {
			t.anomaly("pclntab-functab-unsorted", ft.pos(i), "entry %d at %#x after %#x", i, e, prev)
			continue
		}
		prev = e
		if next <= e {
			// Two entries at one PC happen only in a damaged table; the
			// second one carries the range.
			if next < e {
				t.anomaly("pclntab-func-range-invalid", ft.pos(i), "entry %d %#x-%#x", i, e, next)
			}
			continue
		}
		fe, ok := ft.funcEntry(fo)
		if !ok || fe != e {
			t.anomaly("pclntab-func-entry-mismatch", ft.pos(i), "entry %d: functab %#x, _func %#x", i, e, fe)
			continue
		}
		start, end := base+e, base+next
		if start < base || end <= start { // the base pushed the range past 2^64
			t.anomaly("pclntab-func-range-invalid", ft.pos(i), "entry %d %#x+%#x wraps", i, base, e)
			continue
		}
		if o.Usable != nil && !o.Usable(start) {
			t.anomaly("pclntab-func-not-in-code", ft.pos(i), "entry %d at %#x", i, start)
			continue
		}
		t.Funcs = append(t.Funcs, Func{Entry: start, End: end, Name: t.name(r, nametab, ft, fo, i)})
	}
	return t, nil
}

// name reads a function's name: the _func's nameoff into the name table
// (the whole pclntab for go1.2).
func (t *Table) name(r reader, nametab int64, ft functabReader, fo int64, i int) string {
	at := funcdataAt(ft, fo)
	if at < 0 {
		return ""
	}
	nameoff, ok := r.u32(int(at) + ft.entrySize())
	if !ok {
		t.anomaly("pclntab-func-truncated", at, "entry %d", i)
		return ""
	}
	off := nametab + int64(int32(nameoff)) //nolint:gosec // a signed offset, as the runtime reads it
	if off < 0 || off >= int64(len(r.data)) {
		t.anomaly("pclntab-name-out-of-table", at, "entry %d: name at %#x", i, off)
		return ""
	}
	b := r.data[off:]
	if len(b) > MaxName {
		b = b[:MaxName]
	}
	end := bytes.IndexByte(b, 0)
	if end < 0 {
		t.anomaly("pclntab-name-unterminated", off, "entry %d", i)
		end = len(b)
	}
	return string(b[:end])
}

func (t *Table) anomaly(code string, off int64, format string, args ...any) {
	t.nanom++
	switch {
	case t.nanom < maxAnomalies:
		t.Anomalies = append(t.Anomalies, Anomaly{Code: code, Detail: fmt.Sprintf(format, args...), Off: off})
	case t.nanom == maxAnomalies:
		t.Anomalies = append(t.Anomalies, Anomaly{Code: "pclntab-anomalies-capped", Detail: fmt.Sprintf("more than %d", maxAnomalies), Off: -1})
	}
}

// pickText chooses a Go 1.18+ table's text start (see Parse).
func (t *Table) pickText(r reader, ft functabReader, n int, nametab int64, o Options) uint64 {
	h := t.HeaderText
	usable := func(base uint64) bool { return o.Usable == nil || sampleUsable(ft, n, base, o.Usable) }
	if h != 0 && usable(h) {
		return h
	}
	if o.TextStart != 0 && usable(o.TextStart) {
		if h != 0 {
			t.anomaly("pclntab-text-start-unrelocated", -1, "header runtime.text %#x, using the text section's %#x", h, o.TextStart)
		}
		return o.TextStart
	}
	if base, ok := inferText(r, ft, n, nametab, o.Entry); ok && usable(base) {
		t.anomaly("pclntab-text-start-inferred", -1, "no text section; %#x from the entry point's _rt0 function", base)
		return base
	}
	return h
}

// inferText finds the _rt0_<arch>_<os> function, the one a Go
// executable's entry point is, and returns entry − its entry offset. Up
// to 64 Ki entries are searched; the runtime's are near the end.
func inferText(r reader, ft functabReader, n int, nametab int64, entry uint64) (uint64, bool) {
	if entry == 0 {
		return 0, false
	}
	var scratch Table
	for i := n - 1; i >= 0 && i >= n-(1<<16); i-- {
		e, fo, ok := ft.entry(i)
		if !ok || e > entry {
			continue
		}
		name := scratch.name(r, nametab, ft, fo, i)
		rest, ok := strings.CutPrefix(name, "_rt0_")
		if !ok || strings.Count(rest, "_") != 1 {
			continue
		}
		return entry - e, true
	}
	return 0, false
}

// sampleUsable reports whether most of up to 32 entries spread over the
// table land on usable code with base added.
func sampleUsable(ft functabReader, n int, base uint64, usable func(uint64) bool) bool {
	k := min(n, 32)
	good := 0
	for j := range k {
		i := j * n / k
		if e, _, ok := ft.entry(i); ok && usable(base+e) {
			good++
		}
	}
	return good*4 >= k*3
}

type reader struct {
	data  []byte
	order binary.ByteOrder
	ptr   int
}

func (r reader) u32(at int) (uint32, bool) {
	if at < 0 || at > len(r.data)-4 {
		return 0, false
	}
	return r.order.Uint32(r.data[at:]), true
}

func (r reader) uptr(at int) (uint64, bool) {
	if r.ptr == 4 {
		v, ok := r.u32(at)
		return uint64(v), ok
	}
	if at < 0 || at > len(r.data)-8 {
		return 0, false
	}
	return r.order.Uint64(r.data[at:]), true
}

// functabReader reads functab entries: (entry, funcoff) pairs of uintptr
// before Go 1.18, of uint32 after, then one more entry (the end PC).
type functabReader struct {
	r        reader
	at       int64 // start of the functab in the table
	wide     bool  // Go 1.18+: uint32 fields (wide in the sense of "new")
	funcdata int64 // where funcoffs are measured from
}

func (ft functabReader) field() int {
	if ft.wide {
		return 4
	}
	return ft.r.ptr
}

// entrySize is the size of a _func's first field (entry or entryoff).
func (ft functabReader) entrySize() int { return ft.field() }

func (ft functabReader) pos(i int) int64 { return ft.at + int64(2*i*ft.field()) }

func (ft functabReader) fits(n int) bool {
	need := int64(2*n+1) * int64(ft.field())
	return ft.at+need <= int64(len(ft.r.data))
}

func (ft functabReader) read(at int64) (uint64, bool) {
	if at < 0 || at > int64(len(ft.r.data)) {
		return 0, false
	}
	if ft.wide {
		v, ok := ft.r.u32(int(at))
		return uint64(v), ok
	}
	return ft.r.uptr(int(at))
}

// entry is functab entry i: its PC (or entry offset) and funcoff. Entry n
// (one past the last) has the end PC and no funcoff.
func (ft functabReader) entry(i int) (pc uint64, funcoff int64, ok bool) {
	at := ft.pos(i)
	pc, ok = ft.read(at)
	if !ok {
		return 0, 0, false
	}
	fo, ok2 := ft.read(at + int64(ft.field()))
	if !ok2 {
		return pc, -1, true // the end entry has no funcoff
	}
	if fo > uint64(len(ft.r.data)) {
		return pc, -1, true
	}
	return pc, int64(fo), true //nolint:gosec // fo <= len(data)
}

func funcdataAt(ft functabReader, fo int64) int64 {
	if fo < 0 {
		return -1
	}
	at := ft.funcdata + fo
	if at < 0 || at >= int64(len(ft.r.data)) {
		return -1
	}
	return at
}

// funcEntry is the entry (or entryoff) the _func at funcoff fo records.
func (ft functabReader) funcEntry(fo int64) (uint64, bool) {
	at := funcdataAt(ft, fo)
	if at < 0 {
		return 0, false
	}
	return ft.read(at)
}

// verify checks the first k entries and the last one: ascending, and each
// _func's entry equal to its functab entry.
func (ft functabReader) verify(k, n int) error {
	idx := make([]int, 0, k+1)
	for i := range k {
		idx = append(idx, i)
	}
	if n-1 >= k {
		idx = append(idx, n-1)
	}
	prev := uint64(0)
	for j, i := range idx {
		e, fo, ok := ft.entry(i)
		if !ok {
			return fmt.Errorf("%w: entry %d unreadable", ErrBadFunctab, i)
		}
		if j > 0 && e < prev {
			return fmt.Errorf("%w: entry %d not ascending", ErrBadFunctab, i)
		}
		prev = e
		fe, ok := ft.funcEntry(fo)
		if !ok || fe != e {
			return fmt.Errorf("%w: entry %d: _func entry %#x, functab %#x", ErrBadFunctab, i, fe, e)
		}
	}
	end, _, ok := ft.entry(n)
	if !ok || end < prev {
		return fmt.Errorf("%w: end PC %#x before the last entry %#x", ErrBadFunctab, end, prev)
	}
	return nil
}
