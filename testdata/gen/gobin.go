package gen

import (
	"encoding/binary"
	"fmt"
)

// GoVersion is a Go pclntab layout.
type GoVersion int

const (
	Go12  GoVersion = 12  // magic 0xfffffffb, Go 1.2–1.15
	Go116 GoVersion = 116 // magic 0xfffffffa, Go 1.16–1.17
	Go118 GoVersion = 118 // magic 0xfffffff0, Go 1.18–1.19
	Go120 GoVersion = 120 // magic 0xfffffff1, Go 1.20+
)

func (v GoVersion) magic() uint32 {
	switch v {
	case Go12:
		return 0xfffffffb
	case Go116:
		return 0xfffffffa
	case Go118:
		return 0xfffffff0
	}
	return 0xfffffff1
}

// GoFunc is one function of a synthetic Go pclntab, as a .text offset and
// size. The functab gives each function the range up to the next one's
// entry (the last ends at Off+Size), as the Go linker's does.
type GoFunc struct {
	Name      string
	Off, Size uint32
}

// GoTable describes a pclntab for Pclntab.
type GoTable struct {
	Version GoVersion
	PtrSize int // 4 or 8
	Order   binary.ByteOrder
	Quantum byte   // 1 (x86), 4 (ARM64); 0 means 1
	TextVA  uint64 // runtime.text: where GoFunc offsets are measured from
	// HeaderText overrides the Go 1.18+ header's runtime.text (an
	// unrelocated PIE writes 0 or its link-time address); nil writes
	// TextVA.
	HeaderText *uint64
	Funcs      []GoFunc
}

// Pclntab builds the bytes of a Go runtime pclntab in v's layout: header,
// function name table, a token cu/file/pc table, the functab and one
// _func record per function. Only what a function-table reader uses is
// real; the pc-value tables are a few zero bytes.
func Pclntab(t GoTable) []byte {
	p := t.PtrSize
	if p != 4 {
		p = 8
	}
	o := t.Order
	if o == nil {
		o = binary.LittleEndian
	}
	q := t.Quantum
	if q == 0 {
		q = 1
	}
	putPtr := func(b []byte, v uint64) {
		if p == 4 {
			o.PutUint32(b, uint32(v)) //nolint:gosec // a 32-bit table
		} else {
			o.PutUint64(b, v)
		}
	}
	n := len(t.Funcs)
	wide := t.Version >= Go118
	field := p
	if wide {
		field = 4
	}
	entry := func(f GoFunc) uint64 {
		if wide {
			return uint64(f.Off)
		}
		return t.TextVA + uint64(f.Off)
	}
	end := uint64(0)
	if n > 0 {
		last := t.Funcs[n-1]
		end = entry(last) + uint64(last.Size)
	}
	funcSize := field + 9*4 // entry, then nameoff and eight more uint32 fields

	var names []byte
	nameOff := make([]int, n)
	for i, f := range t.Funcs {
		nameOff[i] = len(names)
		names = append(names, f.Name...)
		names = append(names, 0)
	}

	if t.Version == Go12 {
		// One table: header, nfunc, functab, filetab offset, _funcs,
		// names (nameoff is from the table start), filetab.
		ftab := 8 + p
		fileoffAt := ftab + (2*n+1)*p
		funcs := alignUp(fileoffAt+4, p)
		namesAt := funcs + n*funcSize
		filetab := alignUp(namesAt+len(names), 4)
		b := make([]byte, filetab+8)
		o.PutUint32(b, t.Version.magic())
		b[6], b[7] = q, byte(p)
		putPtr(b[8:], uint64(n))
		for i, f := range t.Funcs {
			putPtr(b[ftab+2*i*p:], entry(f))
			putPtr(b[ftab+(2*i+1)*p:], uint64(funcs+i*funcSize))
			fb := b[funcs+i*funcSize:]
			putPtr(fb, entry(f))
			o.PutUint32(fb[p:], uint32(namesAt+nameOff[i])) //nolint:gosec // small
		}
		putPtr(b[ftab+2*n*p:], end)
		o.PutUint32(b[fileoffAt:], uint32(filetab)) //nolint:gosec // small
		copy(b[namesAt:], names)
		o.PutUint32(b[filetab:], 1)
		return b
	}

	// Go 1.16+: header words, then funcnametab, cutab, filetab, pctab and
	// the pclntab proper (functab, then _funcs; funcoff is from the
	// functab's start).
	words := 7
	if wide {
		words = 8
	}
	hdr := 8 + words*p
	namesAt := hdr
	cuAt := alignUp(namesAt+len(names), 4)
	fileAt := cuAt + 4
	pcAt := fileAt + 4
	pclnAt := alignUp(pcAt+8, p)
	ftabSize := (2*n + 1) * field
	funcs := alignUp(ftabSize, 4)
	b := make([]byte, pclnAt+funcs+n*funcSize)
	o.PutUint32(b, t.Version.magic())
	b[6], b[7] = q, byte(p)
	w := func(i int, v uint64) { putPtr(b[8+i*p:], v) }
	w(0, uint64(n))
	w(1, 1) // nfiles
	k := 2
	if wide {
		text := t.TextVA
		if t.HeaderText != nil {
			text = *t.HeaderText
		}
		w(2, text)
		k = 3
	}
	w(k, uint64(namesAt))
	w(k+1, uint64(cuAt))
	w(k+2, uint64(fileAt))
	w(k+3, uint64(pcAt))
	w(k+4, uint64(pclnAt))
	copy(b[namesAt:], names)
	put := func(at int, v uint64) {
		if wide {
			o.PutUint32(b[at:], uint32(v)) //nolint:gosec // entry offsets are 32-bit from 1.18
		} else {
			putPtr(b[at:], v)
		}
	}
	for i, f := range t.Funcs {
		put(pclnAt+2*i*field, entry(f))
		fo := funcs + i*funcSize
		put(pclnAt+(2*i+1)*field, uint64(fo))
		put(pclnAt+fo, entry(f))
		o.PutUint32(b[pclnAt+fo+field:], uint32(nameOff[i])) //nolint:gosec // small
	}
	put(pclnAt+2*n*field, end)
	return b
}

// GoSpec describes a synthetic Go binary for GoBinary.
type GoSpec struct {
	Version GoVersion
	Funcs   []GoFunc
	// Section holds the table: ".gopclntab" (ELF; "__gopclntab" on
	// Mach-O) as an unstripped toolchain writes it, or a generic one
	// (".rdata", ".rodata", ".data.rel.ro") so only a magic scan finds it.
	Section string
	// Pad bytes come before the table in its section, Decoy puts a stray
	// pclntab magic and header in them (a magic scan must reject it).
	Pad   int
	Decoy bool
	// TextSize is the .text size (default: enough for Funcs).
	TextSize int
	// Quantum is the pc quantum (default 1; 4 for ARM64).
	Quantum byte
	// HeaderText overrides the 1.18+ header's runtime.text.
	HeaderText *uint64
}

// GoInfo says where GoBinary put things.
type GoInfo struct {
	TextVA   uint64 // .text start (runtime.text)
	TableOff int64  // file offset of the pclntab header
	TableVA  uint64
}

// GoBinary builds an inert Go-like binary with build (PE, ELF or MachO)
// and opts: a .text of int3 filler and a pclntab naming spec.Funcs in
// spec.Section. It builds twice, once to learn where .text lands and once
// with the table (the layout depends only on section sizes). Nothing in
// it runs.
func GoBinary(build func(...Option) []byte, spec GoSpec, opts ...Option) ([]byte, GoInfo) {
	textSize := spec.TextSize
	for _, f := range spec.Funcs {
		textSize = max(textSize, int(f.Off+f.Size))
	}
	textSize = max(textSize, 16)
	text := Section(".text", Code(textSize, 0x60))
	tab := func(textVA uint64, ptr int) []byte {
		t := Pclntab(GoTable{Version: spec.Version, PtrSize: ptr, TextVA: textVA, Quantum: spec.Quantum, HeaderText: spec.HeaderText, Funcs: spec.Funcs})
		sec := make([]byte, spec.Pad, spec.Pad+len(t))
		if spec.Decoy && spec.Pad >= 64 {
			// A header with a plausible magic, quantum and pointer size
			// whose functab does not check out.
			d := Pclntab(GoTable{Version: spec.Version, PtrSize: ptr, TextVA: textVA + 0x10000000, Funcs: []GoFunc{{Name: "decoy", Off: 0, Size: 16}}})
			copy(sec[8:], d[:min(len(d), spec.Pad-8)])
		}
		return append(sec, t...)
	}
	var lay Layout
	first := build(append(append([]Option{text}, opts...), Section(spec.Section, tab(0, 8)), Record(&lay))...)
	base, ptr := imageBase(first)
	ts, ok := lay.Section(".text")
	if !ok {
		ts, ok = lay.Section("__text")
	}
	if !ok {
		panic("gen.GoBinary: no .text in the layout")
	}
	textVA := ts.Addr + base
	if ptr != 8 {
		// 32-bit tables are smaller; build the first pass again at the
		// right size so the layout holds.
		first = build(append(append([]Option{text}, opts...), Section(spec.Section, tab(0, ptr)), Record(&lay))...)
		ts, _ = lay.Section(ts.Name)
		textVA = ts.Addr + base
	}
	data := build(append(append([]Option{text}, opts...), Section(spec.Section, tab(textVA, ptr)), Record(&lay))...)
	if len(data) != len(first) {
		panic(fmt.Sprintf("gen.GoBinary: layout moved (%d → %d bytes)", len(first), len(data)))
	}
	name := spec.Section
	if _, ok := lay.Section(name); !ok {
		name = machoName(name)
	}
	if _, ok := lay.Section(name); !ok && len(name) > 8 {
		name = spec.Section[:8] // PE names are cut at 8 bytes
	}
	ps, ok := lay.Section(name)
	if !ok {
		panic("gen.GoBinary: no table section " + spec.Section)
	}
	return data, GoInfo{TextVA: textVA, TableOff: ps.Offset + int64(spec.Pad), TableVA: ps.Addr + base + uint64(spec.Pad)}
}

// imageBase is a PE's image base (layout addresses are RVAs there) and
// the pointer size of a PE, ELF or Mach-O image gen built.
func imageBase(b []byte) (base uint64, ptr int) {
	le := binary.LittleEndian
	switch {
	case len(b) > 0x40 && b[0] == 'M' && b[1] == 'Z':
		opt := int(le.Uint32(b[0x3c:])) + 24
		if le.Uint16(b[opt:]) == 0x20b {
			return le.Uint64(b[opt+24:]), 8
		}
		return uint64(le.Uint32(b[opt+28:])), 4
	case len(b) > 4 && string(b[:4]) == "\x7fELF":
		if b[4] == 1 {
			return 0, 4
		}
		return 0, 8
	}
	return 0, 8
}
