// Package funcmap builds a sample's function map and seed list
// from its native parse:
//
//   - PE x64 .pdata: RUNTIME_FUNCTION ranges, chained unwind info followed
//     to the primary function, exception handlers as seeds.
//   - ELF .eh_frame FDE ranges (through PT_GNU_EH_FRAME when the section
//     headers are gone), sized STT_FUNC symbols, PLT stubs named from
//     their JUMP_SLOT relocations, and GOT slots.
//   - One seed list: the entry point, exports, PE TLS callbacks, and every
//     function start the maps found.
//
// Like the native parsers, nothing here trusts the file: every table read
// is bounds-checked, malformed entries become anomalies and are skipped,
// and every loop has a work cap. A fault reading a truncated mapping is
// returned as a *buffer.FaultError.
package funcmap

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"staticbench/internal/deadline"

	"staticbench/internal/addr"
	"staticbench/internal/buffer"
	"staticbench/internal/code"
	"staticbench/internal/format"
	"staticbench/internal/parsers/obj"
)

// Work caps. Each is far above what a linker writes for a 100 MB image.
const (
	MaxFuncs     = 1 << 20 // functions from all sources together
	MaxSeeds     = 1 << 20
	maxPdata     = 1 << 20 // RUNTIME_FUNCTION entries
	maxChain     = 32      // chained unwind infos followed from one entry
	maxTLS       = 1024    // TLS callbacks
	maxFDEs      = 1 << 20 // .eh_frame records
	maxRelocs    = 1 << 20 // dynamic relocations, all tables together
	maxPLTStubs  = 1 << 16 // per PLT section
	maxFuncSize  = 64 << 20
	maxAnomalies = 256
	maxEHFrame   = 64 << 20 // bytes of .eh_frame found through .eh_frame_hdr
)

// ErrNoParse is returned for a nil File.
var ErrNoParse = errors.New("funcmap: no native parse")

// ErrFat is returned for a fat Mach-O: each slice has its own address
// space, and the function view builds a map per slice.
var ErrFat = errors.New("funcmap: fat binary, build a map per slice")

// Build builds f's code model from data, the bytes f was parsed from.
// When ctx ends first it returns ctx's error and no model.
func Build(ctx context.Context, data []byte, f *obj.File) (*code.Model, error) {
	if f == nil {
		return nil, ErrNoParse
	}
	if f.Slices != nil {
		return nil, ErrFat
	}
	b := &builder{data: data, f: f, sp: f.Space(), m: &code.Model{Arch: f.Arch}, tk: deadline.New(ctx)}
	if gerr := buffer.Guard(b.build); gerr != nil {
		return nil, gerr
	}
	if b.tk.Now() {
		return nil, b.tk.Err()
	}
	return b.m, nil
}

type rawFunc struct {
	start, end uint64
	name       string
	src        code.Source
	chunks     []code.Chunk
}

type builder struct {
	data  []byte
	f     *obj.File
	sp    *addr.Space
	m     *code.Model
	funcs []rawFunc
	seeds []code.Seed
	nanom int
	// chunks of a primary function found before (or without) its own
	// .pdata entry, keyed by the primary's start.
	chunks map[uint64][]code.Chunk
	tk     *deadline.Ticker
}

func (b *builder) build() {
	b.generic()
	b.gopclntab()
	if b.tk.Now() {
		return
	}
	switch b.f.Format {
	case format.PE:
		if b.f.Arch == "x86_64" {
			b.pdata()
		}
		b.tls()
	case format.ELF:
		if len(b.f.Mappings) > 0 { // ET_REL has no addresses until it is linked
			b.ehFrame()
			b.relocs()
		}
	case format.MachO:
		b.machoIndirect()
	}
	if b.tk.Now() {
		return
	}
	b.finish()
}

// machoIndirect turns the parse's indirect symbols (LC_DYSYMTAB) into
// import slots (__got, __la_symbol_ptr, __auth_got) and stub functions
// (__stubs, named "<symbol>@stub", boundary PLT), so a Mach-O's imports
// list their callers like an ELF's.
func (b *builder) machoIndirect() {
	for _, in := range b.f.Indirect {
		if b.tk.Stop() { // the deadline
			break
		}
		if in.Stub {
			b.addFunc(in.VA, in.VA+uint64(in.Size), in.Name+StubSuffix, code.SrcPLT, in.Offset) //nolint:gosec // Size <= 64
			continue
		}
		b.m.Slots = append(b.m.Slots, code.Slot{VA: in.VA, Offset: in.Offset, Name: in.Name, Lib: in.Library})
	}
}

// PLTSuffix and StubSuffix end the names of ELF PLT stubs and Mach-O
// __stubs entries; the xref scanner maps either to its slot by name.
const (
	PLTSuffix  = "@plt"
	StubSuffix = "@stub"
)

// anomaly records a function-map anomaly, up to maxAnomalies.
func (b *builder) anomaly(codeName string, off int64, format string, args ...any) {
	b.nanom++
	switch {
	case b.nanom < maxAnomalies:
		b.m.Anomalies = append(b.m.Anomalies, obj.Anomaly{Code: codeName, Detail: fmt.Sprintf(format, args...), Offset: off})
	case b.nanom == maxAnomalies:
		b.m.Anomalies = append(b.m.Anomalies, obj.Anomaly{Code: "funcmap-anomalies-capped", Detail: fmt.Sprintf("more than %d", maxAnomalies), Offset: -1})
	}
}

func (b *builder) capped(table string) {
	if !slices.Contains(b.m.Capped, table) {
		b.m.Capped = append(b.m.Capped, table)
	}
}

// addFunc adds a function range. A range not in the file, empty or huge
// is an anomaly.
func (b *builder) addFunc(start, end uint64, name string, src code.Source, at int64) {
	if len(b.funcs) >= MaxFuncs {
		b.capped("functions")
		return
	}
	if end <= start || end-start > maxFuncSize {
		b.anomaly("function-range-invalid", at, "%s %#x-%#x", src, start, end)
		return
	}
	if _, ok := b.sp.VAToOffset(start); !ok {
		b.anomaly("function-not-in-file", at, "%s %#x", src, start)
		return
	}
	b.funcs = append(b.funcs, rawFunc{start: start, end: end, name: name, src: src})
}

// addSeed adds a seed; one that is not in the file is an anomaly.
func (b *builder) addSeed(va uint64, name string, src code.Source, at int64) {
	if len(b.seeds) >= MaxSeeds {
		b.capped("seeds")
		return
	}
	off, ok := b.sp.VAToOffset(va)
	if !ok {
		b.anomaly("seed-not-in-file", at, "%s %#x", src, va)
		return
	}
	b.seeds = append(b.seeds, code.Seed{VA: va, Offset: off, Name: name, Source: src, NotExec: !b.exec(off)})
}

// generic adds what every format's parse already states: the entry point,
// exports, code symbols and (PE) import slots.
func (b *builder) generic() {
	f := b.f
	if f.Entry != 0 && f.EntryOffset >= 0 {
		b.addSeed(f.Entry, "entry", code.SrcEntry, -1)
	}
	for _, s := range f.Symbols {
		if b.tk.Stop() { // the deadline
			break
		}
		switch {
		case s.Kind == obj.SymExport && s.Offset >= 0:
			b.addSeed(s.Addr, s.Name, code.SrcExport, s.Entry.Offset)
		case s.Kind == obj.SymDefined && s.Code && s.Addr != 0 && s.Offset >= 0:
			if s.Size > 0 {
				b.addFunc(s.Addr, s.Addr+uint64(s.Size), s.Name, code.SrcSymbol, s.Entry.Offset)
			} else {
				b.addSeed(s.Addr, s.Name, code.SrcSymbol, s.Entry.Offset)
			}
		case s.Kind == obj.SymImport && f.Format == format.PE && s.Addr != 0:
			b.m.Slots = append(b.m.Slots, code.Slot{VA: s.Addr, Offset: s.Offset, Name: s.Name, Lib: s.Library})
		}
	}
}

// Section flags that mark code.
const (
	peScnCntCode    = 0x20
	peScnMemExecute = 0x20000000
	elfShfExecinstr = 0x4
	machoPureInstr  = 0x80000000
	machoSomeInstr  = 0x400
)

// exec reports whether off is in an executable section. A file without
// section headers (a stripped ELF) has nothing to say otherwise.
func (b *builder) exec(off int64) bool {
	f := b.f
	if len(f.Sections) == 0 {
		return true
	}
	s, ok := f.SectionAt(off)
	if !ok {
		return f.Format == format.ELF && !b.elfHasExec()
	}
	switch f.Format {
	case format.PE:
		return s.Flags&(peScnCntCode|peScnMemExecute) != 0
	case format.ELF:
		return s.Flags&elfShfExecinstr != 0
	case format.MachO:
		return s.Flags&(machoPureInstr|machoSomeInstr) != 0
	}
	return true
}

func (b *builder) elfHasExec() bool {
	for _, s := range b.f.Sections {
		if s.Flags&elfShfExecinstr != 0 {
			return true
		}
	}
	return false
}

// srcRank orders sources for a merged function's end (higher wins) and
// name (names come from the first ranked source that has one).
//
// A pclntab range runs to the next function's entry, padding included,
// so unwind metadata and sized symbols, which state the code's own
// extent, win over it.
func endRank(s code.Source) int {
	switch {
	case s&(code.SrcPdata|code.SrcFDE) != 0:
		return 3
	case s&(code.SrcSymbol|code.SrcPLT) != 0:
		return 2
	case s&code.SrcPclntab != 0:
		return 1
	}
	return 0
}

func nameRank(s code.Source) int {
	switch {
	case s&code.SrcSymbol != 0:
		return 7
	case s&code.SrcExport != 0:
		return 6
	case s&code.SrcPclntab != 0:
		return 5
	case s&code.SrcPLT != 0:
		return 4
	case s&code.SrcTLS != 0:
		return 3
	case s&code.SrcEntry != 0:
		return 2
	}
	return 0
}

// finish merges functions and seeds by start, adds every function start
// as a seed, names functions from their seeds, and indexes the model.
func (b *builder) finish() {
	m := b.m
	for start, cs := range b.chunks {
		b.funcs = append(b.funcs, rawFunc{start: start, chunks: cs})
	}
	slices.SortStableFunc(b.funcs, func(x, y rawFunc) int { return cmpU64(x.start, y.start) })
	m.Funcs = make([]code.Func, 0, len(b.funcs))
	b.seeds = slices.Grow(b.seeds, len(b.funcs))
	for i := 0; i < len(b.funcs); {
		j := i
		g := code.Func{Start: b.funcs[i].start}
		er, nr := -1, -1
		for ; j < len(b.funcs) && b.funcs[j].start == g.Start; j++ {
			r := b.funcs[j]
			g.Source |= r.src
			g.Chunks = append(g.Chunks, r.chunks...)
			if r.end != 0 && endRank(r.src) > er {
				g.End, er = r.end, endRank(r.src)
			}
			if r.name != "" && nameRank(r.src) > nr {
				g.Name, nr = r.name, nameRank(r.src)
			}
		}
		i = j
		if g.End == 0 { // chunks whose primary is not a function itself
			b.anomaly("unwind-chain-primary-missing", -1, "%#x", g.Start)
			continue
		}
		g.Offset, _ = b.sp.VAToOffset(g.Start)
		g.Chunks = tidyChunks(g)
		m.Funcs = append(m.Funcs, g)
		b.seeds = append(b.seeds, code.Seed{VA: g.Start, Offset: g.Offset, Source: g.Source & (code.SrcPdata | code.SrcFDE | code.SrcSymbol | code.SrcPLT | code.SrcPclntab), Name: g.Name, NotExec: !b.exec(g.Offset)})
	}
	slices.SortStableFunc(b.seeds, func(x, y code.Seed) int { return cmpU64(x.VA, y.VA) })
	m.Seeds = make([]code.Seed, 0, len(b.seeds))
	for i := 0; i < len(b.seeds); {
		s := b.seeds[i]
		nr := nameRank(s.Source)
		if s.Name == "" {
			nr = -1
		}
		j := i + 1
		for ; j < len(b.seeds) && b.seeds[j].VA == s.VA; j++ {
			t := b.seeds[j]
			s.Source |= t.Source
			if t.Name != "" && nameRank(t.Source) > nr {
				s.Name, nr = t.Name, nameRank(t.Source)
			}
		}
		i = j
		m.Seeds = append(m.Seeds, s)
	}
	// A function takes its seed's sources and name: the seed merged every
	// source at that address, the function's own included, so its name is
	// the best ranked (an export or TLS callback that .pdata also covers).
	for i := range m.Funcs {
		g := &m.Funcs[i]
		if s, ok := m.SeedAt(g.Start); ok {
			g.Source |= s.Source
			if s.Name != "" {
				g.Name = s.Name
			}
		}
	}
	slices.SortStableFunc(m.Slots, func(x, y code.Slot) int { return cmpU64(x.VA, y.VA) })
	m.Index()
}

// tidyChunks sorts a function's chunks, drops duplicates and any that
// repeat the primary range.
func tidyChunks(g code.Func) []code.Chunk {
	if len(g.Chunks) == 0 {
		return nil
	}
	cs := slices.Clone(g.Chunks)
	slices.SortFunc(cs, func(x, y code.Chunk) int { return cmpU64(x.Start, y.Start) })
	cs = slices.Compact(cs)
	return slices.DeleteFunc(cs, func(c code.Chunk) bool { return c.Start == g.Start })
}

func cmpU64(a, b uint64) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	}
	return 0
}

// ExecSpan is the file range of the executable section of f that holds
// off: recursive descent (internal/code/descent) never decodes outside
// it. A file with no section headers (a stripped ELF) has no sections to
// say, so the mapping that holds off stands in. False when off is not in
// executable bytes.
func ExecSpan(f *obj.File, off int64) (obj.Range, bool) {
	if f == nil || off < 0 {
		return obj.Range{}, false
	}
	b := &builder{f: f}
	if len(f.Sections) == 0 || (f.Format == format.ELF && !b.elfHasExec()) {
		for _, m := range f.Mappings {
			if m.Size > 0 && off >= m.Offset && off < m.Offset+m.Size {
				return obj.Range{Offset: m.Offset, Length: m.Size}, true
			}
		}
		return obj.Range{}, false
	}
	s, ok := f.SectionAt(off)
	if !ok || s.Size <= 0 || !b.exec(off) {
		return obj.Range{}, false
	}
	return obj.Range{Offset: s.Offset, Length: s.Size}, true
}

// ExecSections is ExecRanges when f's section headers say which bytes
// are executable, and nil when they do not (no section table, or an ELF
// whose sections name no code, where ExecRanges falls back to whole
// mappings). The commonality finder reads a string inside these ranges
// as code bytes unless it is delimited as data; a
// whole mapping holds the read-only data too, so it is no ground for that.
func ExecSections(f *obj.File) []obj.Range {
	if f == nil || len(f.Sections) == 0 {
		return nil
	}
	if b := (&builder{f: f}); f.Format == format.ELF && !b.elfHasExec() {
		return nil
	}
	return ExecRanges(f)
}

// maxExecSections bounds the sections ExecRanges looks at: a section
// table of tens of thousands of entries is a malformed file, and finding
// the section that holds an offset is a walk over all of them.
const maxExecSections = 4096

// ExecRanges lists the file ranges of f that hold executable bytes, in
// file order and each once: its executable sections (the first
// maxExecSections with bytes in the file), or its mappings when it has
// no section headers to say (as ExecSpan). The commonality finder takes
// its masked n-grams from them.
func ExecRanges(f *obj.File) []obj.Range {
	if f == nil {
		return nil
	}
	var out []obj.Range
	add := func(off int64) {
		if r, ok := ExecSpan(f, off); ok && r.Length > 0 {
			out = append(out, r)
		}
	}
	seen := 0
	for _, s := range f.Sections {
		if s.Size <= 0 {
			continue
		}
		if seen++; seen > maxExecSections {
			break
		}
		add(s.Offset)
	}
	if len(out) == 0 {
		for _, m := range f.Mappings[:min(len(f.Mappings), maxExecSections)] {
			if m.Size > 0 {
				add(m.Offset)
			}
		}
	}
	slices.SortFunc(out, func(a, b obj.Range) int {
		return cmp.Or(cmp.Compare(a.Offset, b.Offset), cmp.Compare(a.Length, b.Length))
	})
	return slices.Compact(out)
}
