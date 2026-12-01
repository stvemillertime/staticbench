package xref

import (
	"cmp"
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"

	"staticbench/internal/addr"
	"staticbench/internal/buffer"
	"staticbench/internal/code"
	"staticbench/internal/code/funcmap"
	"staticbench/internal/format"
	"staticbench/internal/parsers/obj"
	"staticbench/internal/parsers/pe"
)

// Work caps.
const (
	// MaxRefs is the most references one file keeps.
	MaxRefs = 1 << 21
	// MaxRelocs is the most base relocations read.
	MaxRelocs = 1 << 22
	// MaxTables is the most data tables kept.
	MaxTables = 1 << 16
	// MinTable is the shortest run of pointers that is a table.
	MinTable = 3
	// maxTableRun caps one table's entries.
	maxTableRun = 1 << 16
	// maxStr is the longest string text kept for an object.
	maxStr = 48
	// maxStrScan is how far a string probe reads for its terminator.
	maxStrScan = 1024
	// maxAnomalies caps the anomalies recorded.
	maxAnomalies = 64
	// maxCallTargets caps the direct call targets noted.
	maxCallTargets = 1 << 20
	// maxJumpSpan is how close together a run of code pointers must be to
	// be called a jump table rather than a vtable.
	maxJumpSpan = 1 << 16
)

// ErrNoParse is returned for a nil File.
var ErrNoParse = errors.New("xref: no native parse")

// ErrFat is returned for a fat Mach-O: scan each slice.
var ErrFat = errors.New("xref: fat binary, scan each slice")

// Scan finds f's references in data, the bytes f was parsed from. m is
// f's function map (import slots, PLT stubs, function labels); nil is
// allowed and gives no import slots.
func Scan(data []byte, f *obj.File, m *code.Model) (*Index, error) {
	if f == nil {
		return nil, ErrNoParse
	}
	if f.Slices != nil {
		return nil, ErrFat
	}
	s := &scanner{data: data, f: f, sp: f.Space(), m: m, x: &Index{Arch: f.Arch}}
	if gerr := buffer.Guard(s.scan); gerr != nil {
		return nil, gerr
	}
	return s.x, nil
}

type sec struct {
	name   string
	lo, hi uint64 // VAs of the file-backed bytes
	off    int64
	exec   bool
}

type scanner struct {
	data []byte
	f    *obj.File
	sp   *addr.Space
	m    *code.Model
	x    *Index

	secs   []sec    // sorted by lo
	relocs []uint64 // relocated pointer VAs, sorted
	refs   []Xref
	slots  map[uint64]code.Slot
	thunks map[uint64]uint64 // thunk or PLT stub start -> the slot it jumps through
	calls  map[uint64]callTo // direct call target -> its calls
	nanom  int
	capped bool
	ptr    int
	order  binary.ByteOrder
	// strImm is set for an x86 PE with no base relocations: a push
	// imm32 / mov r32, imm32 that lands on the start of a string in a
	// non-executable section is a pattern reference (strImmTo).
	strImm bool
}

func (s *scanner) anomaly(c string, off int64, f string, a ...any) {
	s.nanom++
	if s.nanom <= maxAnomalies {
		s.x.Anomalies = append(s.x.Anomalies, obj.Anomaly{Code: c, Detail: fmt.Sprintf(f, a...), Offset: off})
	}
}

func (s *scanner) cap(table string) {
	if !slices.Contains(s.x.Capped, table) {
		s.x.Capped = append(s.x.Capped, table)
	}
}

func (s *scanner) scan() {
	s.ptr = 4
	if s.f.Bits == 64 {
		s.ptr = 8
	}
	s.order = binary.LittleEndian
	if s.f.Endian == "be" {
		s.order = binary.BigEndian
	}
	s.sections()
	s.importSlots()
	if s.f.Format == format.PE {
		s.baseRelocs()
		s.strImm = s.f.Arch == "x86" && len(s.relocs) == 0
	}
	switch s.f.Arch {
	case "x86_64":
		s.code(true)
	case "x86":
		s.code(false)
	case "arm64":
		s.arm64()
	}
	s.tables()
	s.finish()
}

// sections lists the file-backed sections (or, with no section headers,
// the mappings) with their VAs and whether they hold code.
func (s *scanner) sections() {
	f := s.f
	if len(f.Sections) > 0 {
		for _, sc := range f.Sections {
			if sc.Addr == 0 || sc.Size <= 0 || sc.Offset < 0 {
				continue
			}
			n := sc.Size
			if f.Format == format.PE && sc.VSize > 0 && int64(sc.VSize) < n { //nolint:gosec // VSize is a 32-bit field
				n = int64(sc.VSize) //nolint:gosec // as above
			}
			if sc.Offset > int64(len(s.data)) {
				continue
			}
			n = min(n, int64(len(s.data))-sc.Offset)
			_, exec := funcmap.ExecSpan(f, sc.Offset)
			s.secs = append(s.secs, sec{name: sc.Name, lo: sc.Addr, hi: sc.Addr + uint64(n), off: sc.Offset, exec: exec}) //nolint:gosec // n >= 0
		}
	}
	if len(s.secs) == 0 {
		for _, mp := range f.Mappings {
			if mp.Size <= 0 || mp.Offset < 0 || mp.Offset > int64(len(s.data)) {
				continue
			}
			n := min(mp.Size, int64(len(s.data))-mp.Offset)
			_, exec := funcmap.ExecSpan(f, mp.Offset)
			s.secs = append(s.secs, sec{name: "load", lo: mp.Addr, hi: mp.Addr + uint64(n), off: mp.Offset, exec: exec}) //nolint:gosec // n >= 0
		}
	}
	slices.SortStableFunc(s.secs, func(a, b sec) int { return cmp.Compare(a.lo, b.lo) })
}

// secAt is the section whose file bytes hold va.
func (s *scanner) secAt(va uint64) (*sec, bool) {
	i := sort.Search(len(s.secs), func(i int) bool { return s.secs[i].lo > va })
	for j := i - 1; j >= 0 && j >= i-4; j-- {
		if va < s.secs[j].hi {
			return &s.secs[j], true
		}
	}
	return nil, false
}

// mapped reports whether va is loaded (in the file or not).
func (s *scanner) mapped(va uint64) bool {
	if _, ok := s.secAt(va); ok {
		return true
	}
	_, st := s.sp.Resolve(va)
	return st != addr.Unmapped
}

func (s *scanner) isExec(va uint64) bool {
	sc, ok := s.secAt(va)
	return ok && sc.exec
}

// bytesAt is up to n file bytes at va.
func (s *scanner) bytesAt(va uint64, n int) []byte {
	sc, ok := s.secAt(va)
	if !ok {
		return nil
	}
	o := sc.off + int64(va-sc.lo)                                       //nolint:gosec // va-lo < section size
	e := min(o+int64(n), sc.off+int64(sc.hi-sc.lo), int64(len(s.data))) //nolint:gosec // section size fits
	if o < 0 || o >= e {
		return nil
	}
	return s.data[o:e]
}

func (s *scanner) relocated(at uint64) bool {
	_, ok := slices.BinarySearch(s.relocs, at)
	return ok
}

// add records a reference, up to MaxRefs.
func (s *scanner) add(r Xref) {
	if len(s.refs) >= MaxRefs {
		if !s.capped {
			s.capped = true
			s.cap("xrefs")
		}
		return
	}
	s.refs = append(s.refs, r)
}

// importSlots indexes the function map's import slots and PLT stubs:
// a direct call to a PLT stub is a call through its GOT slot.
func (s *scanner) importSlots() {
	s.slots = map[uint64]code.Slot{}
	s.thunks = map[uint64]uint64{}
	if s.m == nil {
		return
	}
	byName := map[string]uint64{}
	for _, sl := range s.m.Slots {
		s.slots[sl.VA] = sl
		if _, dup := byName[sl.Name]; !dup {
			byName[sl.Name] = sl.VA
		}
	}
	for _, fn := range s.m.Funcs {
		if fn.Source&code.SrcPLT == 0 {
			continue
		}
		for _, sfx := range []string{funcmap.PLTSuffix, funcmap.StubSuffix} {
			if name, ok := strings.CutSuffix(fn.Name, sfx); ok {
				if va, ok := byName[name]; ok {
					s.thunks[fn.Start] = va
				}
			}
		}
	}
}

// Base relocation types.
const (
	relAbsolute = 0
	relHighLow  = 3
	relDir64    = 10
)

// baseRelocs reads the PE base relocation directory. Every
// HIGHLOW or DIR64 entry is a pointer the loader fixes up: an exact
// reference from where it sits to the address it holds.
func (s *scanner) baseRelocs() {
	rva, size, ok := pe.Directory(s.data, pe.DirBaseReloc)
	if !ok {
		return
	}
	off, ok := s.sp.RVAToOffset(uint64(rva))
	if !ok {
		s.anomaly("reloc-unmapped", -1, "RVA %#x", rva)
		return
	}
	end := min(off+int64(size), int64(len(s.data)))
	if off+int64(size) > int64(len(s.data)) {
		s.anomaly("reloc-past-eof", off, "%d bytes, %d in the file", size, end-off)
	}
	base := s.f.ImageBase
	n := 0
	for p := off; p+8 <= end; {
		page := uint64(le32(s.data[p:]))
		bsize := int64(le32(s.data[p+4:]))
		if bsize < 8 || bsize%2 != 0 {
			s.anomaly("reloc-block-invalid", p, "size %d", bsize)
			break
		}
		bend := min(p+bsize, end)
		for q := p + 8; q+2 <= bend; q += 2 {
			e := uint16(s.data[q]) | uint16(s.data[q+1])<<8
			typ, ofs := e>>12, uint64(e&0xfff)
			var w int
			switch typ {
			case relAbsolute:
				continue
			case relHighLow:
				w = 4
			case relDir64:
				w = 8
			default:
				s.anomaly("reloc-type-unsupported", q, "type %d", typ)
				continue
			}
			if n == MaxRelocs {
				s.cap("relocations")
				p = end
				break
			}
			n++
			at := base + page + ofs
			s.relocs = append(s.relocs, at)
			b := s.bytesAt(at, w)
			if len(b) < w {
				continue // the pointer is not in the file (bss) or cut off
			}
			var to uint64
			if w == 8 {
				to = binary.LittleEndian.Uint64(b)
			} else {
				to = uint64(le32(b))
			}
			if to == 0 || !s.mapped(to) {
				continue
			}
			s.add(Xref{From: at, At: at, To: to, Kind: KindReloc, Conf: Exact, Op: OpPtr, InCode: s.isExec(at)})
		}
		p += bsize
	}
	slices.Sort(s.relocs)
	s.relocs = slices.Compact(s.relocs)
	s.x.Stats.Relocs = len(s.relocs)
}

func le32(b []byte) uint32 { return binary.LittleEndian.Uint32(b) }

// code scans the executable sections for RIP-relative (x64) or absolute
// (x86) memory operands, pointer immediates (x86, relocated only), and
// direct calls to import thunks and PLT stubs.
func (s *scanner) code(x64 bool) {
	for i := range s.secs {
		sc := s.secs[i]
		if !sc.exec {
			continue
		}
		b := s.data[sc.off : sc.off+int64(sc.hi-sc.lo)] //nolint:gosec // bounded in sections()
		s.memOperands(b, sc.lo, x64)
		s.directCalls(b, sc.lo)
	}
	s.mapThunks(x64)
	if len(s.thunks) == 0 {
		return
	}
	for i := range s.secs {
		sc := s.secs[i]
		if !sc.exec {
			continue
		}
		b := s.data[sc.off : sc.off+int64(sc.hi-sc.lo)] //nolint:gosec // bounded in sections()
		s.thunkCalls(b, sc.lo)
	}
}

// mapThunks checks every function start and seed the map knows for an
// import thunk (jmp [rip+slot] on x64, jmp [slot] on x86): the linear
// pass can miss one when the bytes before it happen to match a pattern
// that runs into it.
func (s *scanner) mapThunks(x64 bool) {
	if s.m == nil || len(s.slots) == 0 {
		return
	}
	try := func(va uint64) {
		if _, ok := s.thunks[va]; ok {
			return
		}
		b := s.bytesAt(va, 6)
		if len(b) < 6 || b[0] != 0xff || b[1] != 0x25 {
			return
		}
		to := uint64(le32(b[2:]))
		if x64 {
			to = va + 6 + uint64(int64(int32(le32(b[2:])))) //nolint:gosec // wraps like the CPU
		}
		if _, ok := s.slots[to]; !ok {
			return
		}
		s.thunks[va] = to
		conf := Pattern
		if !x64 && s.relocated(va+2) {
			conf = Exact
		}
		s.add(Xref{From: va, At: va + 2, To: to, Kind: KindImport, Conf: conf, Op: OpJmp, InCode: true})
	}
	for _, f := range s.m.Funcs {
		try(f.Start)
	}
	for _, sd := range s.m.Seeds {
		try(sd.VA)
	}
}

// memOperands is the memory-operand pass over one code section.
func (s *scanner) memOperands(b []byte, base uint64, x64 bool) {
	for i := 0; i < len(b); {
		if m, ok := matchMem(b[i:], x64); ok {
			va := base + uint64(i)      //nolint:gosec // i >= 0
			at := va + uint64(m.dispAt) //nolint:gosec // dispAt >= 0
			var to uint64
			kind := KindAbs
			if x64 {
				to = va + uint64(m.n) + uint64(int64(m.disp)) //nolint:gosec // wraps like the CPU
				kind = KindRIP
			} else {
				to = uint64(uint32(m.disp)) //nolint:gosec // an absolute 32-bit address
			}
			if s.mapped(to) {
				conf := Pattern
				if !x64 && s.relocated(at) {
					conf = Exact
				}
				s.add(Xref{From: va, At: at, To: to, Kind: kind, Conf: conf, Op: m.op, InCode: true})
				if m.op == OpJmp {
					if _, slot := s.slots[to]; slot {
						s.thunks[va] = to // jmp [slot]: an import thunk
					}
				}
				i += m.n
				continue
			}
		}
		if !x64 && i+5 <= len(b) && (b[i] == 0x68 || b[i]&0xf8 == 0xb8) { // push imm32, mov r32, imm32
			va := base + uint64(i) //nolint:gosec // i >= 0
			to := uint64(le32(b[i+1:]))
			conf, ok := Exact, s.relocated(va+1) && s.mapped(to)
			if !ok && s.strImm && s.strImmTo(to) {
				conf, ok = Pattern, true
			}
			if ok {
				op := OpImm
				if b[i] == 0x68 {
					op = OpPush
				}
				s.add(Xref{From: va, At: va + 1, To: to, Kind: KindAbs, Conf: conf, Op: op, InCode: true})
				i += 5
				continue
			}
		}
		i++
	}
}

// strImmTo reports whether an unrelocated x86 pointer immediate's value
// to is the start of a string object: a NUL-terminated ASCII or UTF-16LE
// string of 4+ characters in a non-executable section, at the section's
// start or right after a NUL (ASCII) or a 00 00 (UTF-16LE), so a value
// that lands inside a string, in code or on plain data is not taken.
func (s *scanner) strImmTo(to uint64) bool {
	sc, ok := s.secAt(to)
	if !ok || sc.exec {
		return false
	}
	_, n, wide := s.stringAt(to)
	if n == 0 {
		return false
	}
	if to == sc.lo {
		return true
	}
	if !wide {
		p := s.bytesAt(to-1, 1)
		return len(p) == 1 && p[0] == 0
	}
	if to-sc.lo < 2 {
		return false
	}
	p := s.bytesAt(to-2, 2)
	return len(p) == 2 && p[0] == 0 && p[1] == 0
}

// callTo is what the code passes saw of one direct call target.
type callTo struct {
	from uint64 // the first call
	n    int    // how many calls
}

// called notes a direct call at from to to, when to is file-backed code.
func (s *scanner) called(from, to uint64) {
	if !s.isExec(to) {
		return
	}
	c, ok := s.calls[to]
	if !ok {
		if len(s.calls) >= maxCallTargets {
			s.cap("call targets")
			return
		}
		if s.calls == nil {
			s.calls = map[uint64]callTo{}
		}
		c.from = from
	}
	c.n++
	s.calls[to] = c
}

// directCalls notes the target of every e8 rel32 in one code section. The
// pass is by byte, not by instruction, so an e8 inside another
// instruction is read as a call too: callTargets drops what that leaves.
func (s *scanner) directCalls(b []byte, base uint64) {
	for i := 0; i+5 <= len(b); i++ {
		if b[i] != 0xe8 {
			continue
		}
		va := base + uint64(i)                             //nolint:gosec // i >= 0
		to := va + 5 + uint64(int64(int32(le32(b[i+1:])))) //nolint:gosec // wraps like the CPU
		if to == va+5 {                                    // call $+5: reading the instruction pointer
			continue
		}
		if s.ptr == 4 {
			to = uint64(uint32(to)) //nolint:gosec // a 32-bit address space wraps
		}
		s.called(va, to)
	}
}

// callTargets makes Index.CallTargets from the calls noted. On x86 a
// target is kept when two calls name it, or when the bytes before it end
// a function or pad one (a ret, an int3, a nop, a zero, a jmp): one e8
// inside another instruction's bytes names an address that is neither.
// ARM64's instructions are aligned, so every bl is one.
func (s *scanner) callTargets() {
	x86 := s.f.Arch == "x86" || s.f.Arch == "x86_64"
	for to, c := range s.calls {
		if x86 && c.n < 2 && !s.afterEnd(to) {
			continue
		}
		s.x.CallTargets = append(s.x.CallTargets, CodePtr{VA: to, From: c.from, Conf: Pattern})
	}
	slices.SortFunc(s.x.CallTargets, func(a, b CodePtr) int { return cmp.Compare(a.VA, b.VA) })
}

// afterEnd reports whether x86 code at va follows the end of a function
// or its padding: va starts its section, or the byte before is a ret
// (c3, or c2 imm16), an int3, a nop or a zero (the last byte of a long
// nop or of an lea pad), or a jmp ends there (eb rel8, e9 rel32).
func (s *scanner) afterEnd(va uint64) bool {
	sc, ok := s.secAt(va)
	if !ok {
		return false
	}
	n := min(va-sc.lo, 5)
	if n == 0 {
		return true
	}
	p := s.bytesAt(va-n, int(n)) //nolint:gosec // n <= 5
	if uint64(len(p)) != n {
		return false
	}
	switch p[n-1] {
	case 0xc3, 0xcc, 0x90, 0x00:
		return true
	}
	return n >= 3 && p[n-3] == 0xc2 || n >= 2 && p[n-2] == 0xeb || n >= 5 && p[n-5] == 0xe9
}

// thunkCalls finds direct calls and jumps (e8/e9 rel32) to import thunks
// and PLT stubs: calls through their slots.
func (s *scanner) thunkCalls(b []byte, base uint64) {
	for i := 0; i+5 <= len(b); i++ {
		if b[i] != 0xe8 && b[i] != 0xe9 {
			continue
		}
		va := base + uint64(i)                              //nolint:gosec // i >= 0
		tgt := va + 5 + uint64(int64(int32(le32(b[i+1:])))) //nolint:gosec // wraps like the CPU
		slot, ok := s.thunks[tgt]
		if !ok || tgt == va {
			continue
		}
		op := OpCall
		if b[i] == 0xe9 {
			op = OpJmp
		}
		conf := Pattern
		if s.f.Format == format.ELF || s.f.Format == format.MachO { // the stub's slot is a JUMP_SLOT relocation or an indirect symbol
			conf = Exact
		}
		s.add(Xref{From: va, At: va + 1, To: slot, Kind: KindImport, Conf: conf, Op: op, InCode: true})
		i += 4
	}
}

// memMatch is one matched memory-operand instruction.
type memMatch struct {
	n      int   // instruction length
	dispAt int   // offset of the disp32
	disp   int32 // the displacement (x64) or absolute address (x86)
	op     Op
}

// matchMem matches one instruction with a ModRM memory operand of mod 00,
// r/m 101: [rip+disp32] on x64, [disp32] on x86, among the opcodes that
// take addresses (lea, mov, movzx/movsx, the ALU ops, cmp, test, call,
// jmp, push, SSE moves), plus x86's moffs forms (a1/a3).
func matchMem(b []byte, x64 bool) (memMatch, bool) {
	i := 0
	var pfx byte
	if len(b) > 0 && (b[0] == 0x66 || b[0] == 0xf2 || b[0] == 0xf3) {
		pfx = b[0]
		i++
	}
	if x64 && i < len(b) && b[i]&0xf0 == 0x40 {
		i++
	}
	if i >= len(b) {
		return memMatch{}, false
	}
	opc := b[i]
	i++
	if !x64 && pfx == 0 && (opc == 0xa1 || opc == 0xa3) && i+4 <= len(b) { // mov eax, [moffs32] / mov [moffs32], eax
		op := OpLoad
		if opc == 0xa3 {
			op = OpStore
		}
		return memMatch{n: i + 4, dispAt: i, disp: int32(le32(b[i:])), op: op}, true //nolint:gosec // bits
	}
	two := false
	if opc == 0x0f {
		if i >= len(b) {
			return memMatch{}, false
		}
		opc, two = b[i], true
		i++
	}
	if i >= len(b) {
		return memMatch{}, false
	}
	modrm := b[i]
	if modrm&0xc7 != 0x05 {
		return memMatch{}, false
	}
	reg := modrm >> 3 & 7
	i++
	imm := 0
	var op Op
	if two {
		switch opc {
		case 0xb6, 0xb7, 0xbe, 0xbf, 0x10, 0x28, 0x6f:
			op = OpLoad
		case 0x11, 0x29, 0x7f:
			op = OpStore
		case 0x2e, 0x2f:
			op = OpCmp
		default:
			return memMatch{}, false
		}
	} else {
		switch opc {
		case 0x8d:
			op = OpLea
		case 0x8b, 0x8a:
			op = OpLoad
		case 0x63:
			if !x64 {
				return memMatch{}, false
			}
			op = OpLoad
		case 0x89, 0x88:
			op = OpStore
		case 0x3b, 0x39, 0x3a, 0x38:
			op = OpCmp
		case 0x85, 0x84, 0x03, 0x01, 0x2b, 0x29, 0x0b, 0x09, 0x23, 0x21, 0x33, 0x31, 0x87:
			op = OpOther
		case 0x80, 0x83:
			imm, op = 1, OpOther
			if reg == 7 {
				op = OpCmp
			}
		case 0x81:
			imm, op = 4, OpOther
			if pfx == 0x66 {
				imm = 2
			}
			if reg == 7 {
				op = OpCmp
			}
		case 0xc6:
			if reg != 0 {
				return memMatch{}, false
			}
			imm, op = 1, OpStore
		case 0xc7:
			if reg != 0 {
				return memMatch{}, false
			}
			imm, op = 4, OpStore
			if pfx == 0x66 {
				imm = 2
			}
		case 0xff:
			switch reg {
			case 0, 1:
				op = OpOther
			case 2:
				op = OpCall
			case 4:
				op = OpJmp
			case 6:
				op = OpPush
			default:
				return memMatch{}, false
			}
		default:
			return memMatch{}, false
		}
	}
	if i+4+imm > len(b) {
		return memMatch{}, false
	}
	return memMatch{n: i + 4 + imm, dispAt: i, disp: int32(le32(b[i:])), op: op}, true //nolint:gosec // bits
}

// tables finds runs of valid VAs in data sections. Each entry
// is a reference from the table; the table is labelled by what its
// entries point at.
func (s *scanner) tables() {
	w := s.ptr
	for i := range s.secs {
		sc := s.secs[i]
		if sc.exec || skipTables(sc.name) {
			continue
		}
		b := s.data[sc.off : sc.off+int64(sc.hi-sc.lo)] //nolint:gosec // bounded in sections()
		// Align to the pointer size in VA terms.
		start := int((uint64(w) - sc.lo%uint64(w)) % uint64(w)) //nolint:gosec // < w
		run := 0
		for k := start; ; k += w {
			ok := k+w <= len(b)
			var v uint64
			if ok {
				if w == 8 {
					v = s.order.Uint64(b[k:])
				} else {
					v = uint64(s.order.Uint32(b[k:]))
				}
				ok = v != 0 && s.mapped(v)
			}
			if ok && run < maxTableRun {
				run++
				continue
			}
			if run >= MinTable {
				s.splitRun(b, sc, k-run*w, run)
			}
			run = 0
			if k+w > len(b) {
				break
			}
			if ok { // the cap cut a run: this entry starts the next one
				run = 1
			}
		}
	}
}

func skipTables(name string) bool {
	switch name {
	case ".reloc", ".pdata", ".xdata", ".got", ".got.plt", ".dynamic", ".eh_frame", ".eh_frame_hdr", ".idata", ".edata":
		return true
	}
	return false
}

// splitRun records a run of n pointers at b[k:] as tables: one per
// stretch of code pointers or of data pointers when every stretch is a
// table on its own (a string array next to a vtable), else one table
// (a struct that mixes them).
func (s *scanner) splitRun(b []byte, sc sec, k, n int) {
	w := s.ptr
	var cuts []int
	prev := false
	for e := range n {
		var v uint64
		if w == 8 {
			v = s.order.Uint64(b[k+e*w:])
		} else {
			v = uint64(s.order.Uint32(b[k+e*w:]))
		}
		c := s.isExec(v)
		if e > 0 && c != prev {
			cuts = append(cuts, e)
		}
		prev = c
	}
	cuts = append(cuts, n)
	start := 0
	for _, c := range cuts {
		if c-start < MinTable {
			s.table(b, sc, k, n)
			return
		}
		start = c
	}
	start = 0
	for _, c := range cuts {
		s.table(b, sc, k+start*w, c-start)
		start = c
	}
}

// table records one run of n pointers at b[k:].
func (s *scanner) table(b []byte, sc sec, k, n int) {
	if len(s.x.Tables) >= MaxTables {
		s.cap("tables")
		return
	}
	w := s.ptr
	va := sc.lo + uint64(k) //nolint:gosec // k >= 0
	var nstr, ncode, nstart int
	var lo, hi uint64
	exact := true
	tos := make([]uint64, n)
	for e := range n {
		var v uint64
		if w == 8 {
			v = s.order.Uint64(b[k+e*w:])
		} else {
			v = uint64(s.order.Uint32(b[k+e*w:]))
		}
		tos[e] = v
		switch {
		case s.isExec(v):
			ncode++
			if s.startsFunc(v) {
				nstart++
			}
			if ncode == 1 || v < lo {
				lo = v
			}
			hi = max(hi, v)
		default:
			if _, n, _ := s.stringAt(v); n > 0 {
				nstr++
			}
		}
		if !s.relocated(va + uint64(e*w)) { //nolint:gosec // e*w >= 0
			exact = false
		}
	}
	label := "struct"
	switch {
	case nstr == n:
		label = "strings"
	case ncode == n && nstart < n && s.sameFunc(lo, hi):
		label = "jump table"
	case ncode == n:
		label = "vtable"
	}
	t := Table{Start: va, End: va + uint64(n*w), Offset: sc.off + int64(k), Entries: n, Label: label, Exact: exact} //nolint:gosec // n*w > 0
	s.x.Tables = append(s.x.Tables, t)
	for e, to := range tos {
		at := va + uint64(e*w) //nolint:gosec // e*w >= 0
		conf := Pattern
		if s.relocated(at) {
			conf = Exact
		}
		s.add(Xref{From: at, At: at, To: to, Kind: KindTable, Conf: conf, Op: OpPtr})
	}
}

// startsFunc reports whether code address va looks like a function
// start: the map or a seed says so, or (no map entry) the byte before it
// is x86 padding or a return, as the prologue walk-back reads
// it. A jump table's targets are inside one function; a vtable's start
// functions.
func (s *scanner) startsFunc(va uint64) bool {
	if s.m != nil {
		if f, ok := s.m.FuncAt(va); ok {
			return f.Start == va
		}
		if _, ok := s.m.SeedAt(va); ok {
			return true
		}
	}
	if s.f.Arch != "x86" && s.f.Arch != "x86_64" {
		return false
	}
	b := s.bytesAt(va-1, 1)
	return len(b) == 1 && (b[0] == 0xcc || b[0] == 0x90 || b[0] == 0xc3)
}

// sameFunc reports whether code addresses lo..hi are one function's:
// the map puts both in the same function, or (no map entry) they lie
// within maxJumpSpan of each other.
func (s *scanner) sameFunc(lo, hi uint64) bool {
	if s.m != nil {
		if f, ok := s.m.FuncAt(lo); ok {
			return f.Contains(hi)
		}
	}
	return hi-lo < maxJumpSpan
}

// stringAt probes for a NUL-terminated string of at least 4 printable
// characters at va: ASCII first, then UTF-16LE. It returns the text (cut
// to maxStr), the bytes it covers with its terminator, and whether it is
// wide.
func (s *scanner) stringAt(va uint64) (text string, n uint64, wide bool) {
	b := s.bytesAt(va, maxStrScan)
	if t, k, ok := asciiAt(b); ok {
		return t, k, false
	}
	if t, k, ok := wideAt(b); ok {
		return t, k, true
	}
	return "", 0, false
}

func printable(c byte) bool { return c >= 0x20 && c < 0x7f || c == '\t' || c == '\n' || c == '\r' }

func asciiAt(b []byte) (string, uint64, bool) {
	i := 0
	for i < len(b) && printable(b[i]) {
		i++
	}
	if i < 4 || i == len(b) || b[i] != 0 {
		return "", 0, false
	}
	return clip(string(b[:i])), uint64(i + 1), true //nolint:gosec // i >= 0
}

func wideAt(b []byte) (string, uint64, bool) {
	var sb strings.Builder
	i := 0
	for i+1 < len(b) && b[i+1] == 0 && printable(b[i]) {
		if sb.Len() <= maxStr {
			sb.WriteByte(b[i])
		}
		i += 2
	}
	if i < 8 || i+1 >= len(b) || b[i] != 0 || b[i+1] != 0 {
		return "", 0, false
	}
	return clip(sb.String()), uint64(i + 2), true //nolint:gosec // i >= 0
}

// clip cuts s to maxStr characters and escapes control characters.
func clip(s string) string {
	if len(s) > maxStr {
		s = s[:maxStr-1] + "…"
	}
	return escaper.Replace(s)
}

var escaper = strings.NewReplacer("\n", `\n`, "\r", `\r`, "\t", `\t`, `"`, `\"`)

// finish merges duplicate references, tags import references, builds the
// objects the references land on and the code pointers found in data.
func (s *scanner) finish() {
	x := s.x
	refs := s.refs
	// Merge by (At, To): a relocation and the pattern that found the same
	// operand are one reference, with the pattern's instruction and op
	// and the relocation's confidence.
	slices.SortStableFunc(refs, func(a, b Xref) int { return cmp.Or(cmp.Compare(a.At, b.At), cmp.Compare(a.To, b.To)) })
	out := refs[:0]
	for _, r := range refs {
		if k := len(out) - 1; k >= 0 && out[k].At == r.At && out[k].To == r.To {
			p := &out[k]
			if r.Conf == Exact {
				p.Conf = Exact
			}
			if p.Kind == KindReloc && r.Kind != KindReloc { // keep the more specific scanner
				p.From, p.Kind, p.Op = r.From, r.Kind, r.Op
			}
			continue
		}
		out = append(out, r)
	}
	refs = out
	// A code reference to an import slot is an import reference.
	for i := range refs {
		r := &refs[i]
		if _, ok := s.slots[r.To]; ok && r.InCode {
			r.Kind = KindImport
			if s.f.Format == format.ELF || s.f.Format == format.MachO {
				r.Conf = Exact // a JUMP_SLOT/GLOB_DAT relocation or an indirect symbol names the slot
			}
		}
	}
	x.byAt = slices.Clip(refs)
	x.Refs = slices.Clone(refs)
	slices.SortStableFunc(x.Refs, func(a, b Xref) int { return cmp.Or(cmp.Compare(a.To, b.To), cmp.Compare(a.At, b.At)) })
	for _, r := range x.Refs {
		x.Stats.ByKind[r.Kind]++
		if r.Conf == Exact {
			x.Stats.Exact++
		} else {
			x.Stats.Pattern++
		}
	}
	s.objects()
	// Code pointers in data (function-map seeds).
	seen := map[uint64]int{}
	for _, r := range x.Refs {
		if r.InCode || !s.isExec(r.To) {
			continue
		}
		if i, ok := seen[r.To]; ok {
			if r.Conf == Exact {
				x.CodePtrs[i].Conf = Exact
			}
			continue
		}
		seen[r.To] = len(x.CodePtrs)
		x.CodePtrs = append(x.CodePtrs, CodePtr{VA: r.To, From: r.At, Conf: r.Conf})
	}
	s.callTargets()
}

// objects builds one Obj per distinct target, every import slot and
// every table.
func (s *scanner) objects() {
	x := s.x
	objs := make([]Obj, 0, len(s.slots)+len(x.Tables)+len(x.Refs)/4)
	for _, sl := range s.slots {
		name := sl.Name
		if sl.Lib != "" {
			name = sl.Lib + "!" + sl.Name
		}
		objs = append(objs, Obj{VA: sl.VA, Len: uint64(s.ptr), Kind: TSlot, Text: name, Table: -1}) //nolint:gosec // 4 or 8
	}
	for i, t := range x.Tables {
		objs = append(objs, Obj{VA: t.Start, Len: t.End - t.Start, Kind: TTable, Text: t.Name(), Table: i})
	}
	last, have := uint64(0), false
	for _, r := range x.Refs {
		if have && r.To == last {
			continue
		}
		last, have = r.To, true
		if _, ok := s.slots[r.To]; ok {
			continue
		}
		o := Obj{VA: r.To, Len: 1, Kind: TData, Table: -1}
		switch {
		case s.isExec(r.To):
			o.Kind = TCode
			if s.m != nil {
				if f, ok := s.m.FuncAt(r.To); ok && f.Start == r.To {
					o.Text = f.Label()
				} else if sd, ok := s.m.SeedAt(r.To); ok && sd.Name != "" {
					o.Text = sd.Name
				}
			}
			if o.Text == "" {
				o.Text = fmt.Sprintf("sub_%x", r.To)
			}
		default:
			if _, ok := s.secAt(r.To); !ok {
				o.Kind = TBss
			} else if t, n, wide := s.stringAt(r.To); n > 0 {
				o.Kind, o.Text, o.Len, o.Wide = TString, t, n, wide
			}
		}
		objs = append(objs, o)
	}
	rank := func(k Target) int {
		switch k {
		case TSlot:
			return 0
		case TTable:
			return 1
		case TString:
			return 2
		}
		return 3
	}
	slices.SortStableFunc(objs, func(a, b Obj) int { return cmp.Or(cmp.Compare(a.VA, b.VA), cmp.Compare(rank(a.Kind), rank(b.Kind))) })
	x.Objs = slices.CompactFunc(objs, func(a, b Obj) bool { return a.VA == b.VA })
}
