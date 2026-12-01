// Package stackstr rebuilds stack strings without emulation:
// runs of x86/x64 instructions that store immediates into one stack
// frame (mov byte/word/dword/qword [rsp|rbp|esp|ebp+X], imm, and the
// mov reg, imm / mov [rsp+X], reg pairs compilers emit for longer
// strings), and on ARM64 the MOVZ/MOVK runs that build a register and
// the STR/STUR/STRB/STRH/STP that store it off sp or x29, are replayed
// into a frame image, and the printable runs in it are the strings. This covers what FLOSS does not run on: non-PE files
// and machines without FLOSS. The shell turns the strings into KindString
// Evidence keyed like the strings engine's, deduplicated against FLOSS's
// stack strings when FLOSS ran.
//
// The scanner matches bytes over executable sections; it decodes nothing
// with x/arch, never runs anything, bounds-checks every read and caps its
// work. The caller runs Find under buffer.Guard.
package stackstr

import (
	"cmp"
	"encoding/binary"
	"slices"
	"unicode/utf16"

	"staticbench/internal/code"
	"staticbench/internal/code/funcmap"
	"staticbench/internal/parsers/obj"
	"staticbench/internal/strx"
)

// Limits.
const (
	// MinLen is the shortest string kept, in characters: the strings
	// engine's minimum, so a stack string and a static one agree.
	MinLen = strx.DefaultMinLen
	// MaxLen caps a string's characters.
	MaxLen = 1024
	// MaxGap is how many bytes of other instructions may sit between two
	// stores of one run.
	MaxGap = 24
	// MinStores is the fewest stores a run needs: one dword store of
	// "abcd" is a constant, not a string.
	MinStores = 2
	// MaxStrings caps the strings returned.
	MaxStrings = 4096
	// MaxScan caps the code bytes scanned.
	MaxScan = 64 << 20
	// maxFrame caps one run's frame bytes.
	maxFrame = 4096
)

// Encodings, as the strings engine names them.
const (
	EncASCII   = "ascii"
	EncUTF16LE = "utf-16le"
)

// String is one rebuilt stack string.
type String struct {
	Text string
	Enc  string // EncASCII or EncUTF16LE
	// Off and Len are the file range of the instructions that build it
	// (its own stores in the run, and the load feeding the first), VA
	// the first one's address.
	Off, Len int64
	VA       uint64
	// Func is the start of the function holding it, when the map has one.
	Func    uint64
	HasFunc bool
	Stores  int // stores that wrote its bytes
	// Parts are the file ranges that hold it when they are more than
	// Off and Len say: a string joined from several runs, or one whose
	// bytes an SSE load took from the file's data (join). The data first.
	Parts []Piece
	// Key is the one-byte XOR key all its file bytes are under, 0 when
	// they are the text; DataKey the key of its data parts alone, when
	// the instructions' bytes are the text.
	Key, DataKey byte
}

// Frame is a stretch of adjacent stack bytes one run wrote with
// MinStores stores or more, whatever the bytes are: a string built
// encoded (each byte XORed with a key, say, and decoded by a loop after)
// is here though it is no text. Locate finds a
// decoded string's bytes in it.
type Frame struct {
	Bytes []byte
	// Base is the register the stores are off (4 sp, 5 bp; ARM64 31 sp,
	// 29 fp) and Disp the displacement of Bytes[0].
	Base int
	Disp int64
	// alt is Bytes as the stack held them when a data store's register
	// was XORed before the store (pxor); nil when none was. keys are the
	// one-byte masks of those XORs.
	alt  []byte
	keys []byte
	// store[i] is the store that wrote Bytes[i]: an index into ranges.
	store  []uint16
	ranges []frange
	VA     uint64 // the run's first instruction
	HasVA  bool
	off    int64 // its file offset
	fn     uint64
	hasFn  bool
	// small: too short, or of too few stores, to be looked in alone. It
	// is kept only beside XORed data, whose string's tail it may be (join).
	small bool
}

// frange is one store of a frame: the file range of its instruction (and
// of the immediate load feeding it). A data store wrote n bytes of the
// file, at src, to the displacement disp.
type frange struct {
	off, end int64
	data     bool
	xored    bool
	key      byte // the XOR's one-byte mask, when keyed
	keyed    bool
	src      int64
	disp     int64
	n        int
}

// Result is a file's stack strings.
type Result struct {
	Strings []String // sorted by Off
	// Frames are the stack bytes the runs wrote (Frame), at most
	// MaxFrames, in file order.
	Frames []Frame
	Runs   int // store runs seen
	Capped []string
	// reads are the data the code refers to (KeepReads), for LocateData.
	reads  []read
	chunks []chunk
	small  int // small frames held for join
}

// MaxFrames caps the frames kept.
const MaxFrames = 4096

// maxLocate caps the frames one Locate searches: a function's runs.
const maxLocate = 256

// Find scans f's executable sections (each fat slice's) for stack
// strings. m names their functions; nil is fine.
func Find(data []byte, f *obj.File, m *code.Model) *Result {
	r := &Result{}
	if f == nil {
		return r
	}
	if f.Slices != nil {
		for _, sl := range f.Slices {
			find(data, sl, nil, r)
		}
	} else {
		find(data, f, m, r)
	}
	slices.SortStableFunc(r.Strings, func(a, b String) int { return cmp.Compare(a.Off, b.Off) })
	return r
}

// archMode is the decoder mode for a processor, 0 for one the detector
// does not read.
func archMode(arch string) int {
	switch arch {
	case "x86":
		return 32
	case "x86_64":
		return 64
	case "arm64":
		return modeARM64
	}
	return 0
}

// Arches are the processors the detector reads, as it says them.
const Arches = "x86, x86-64 and arm64"

// Supports reports whether Find reads f's code (any slice's, for a fat
// file): on another processor it finds nothing, having looked at nothing.
func Supports(f *obj.File) bool {
	if f == nil {
		return false
	}
	for _, sl := range f.Slices {
		if archMode(sl.Arch) != 0 {
			return true
		}
	}
	return archMode(f.Arch) != 0
}

func find(data []byte, f *obj.File, m *code.Model, r *Result) {
	mode := archMode(f.Arch)
	if mode == 0 {
		return
	}
	sp := f.Space()
	scanned := 0
	first := len(r.Frames)
	defer func() { r.join(first, sp.OffsetToVA, m) }()
	for _, rg := range execRanges(f, int64(len(data))) {
		if scanned >= MaxScan {
			r.Capped = append(r.Capped, "code scanned")
			return
		}
		end := min(rg.End(), rg.Offset+int64(MaxScan-scanned))
		scanned += int(end - rg.Offset)
		va := func(off int64) (uint64, bool) { return sp.OffsetToVA(off) }
		s := scanner{data: data[rg.Offset:end], base: rg.Offset, mode: mode, r: r, file: data, va: va, toOff: sp.VAToOffset}
		if mode == modeARM64 {
			s.scanARM64(va, m)
		} else {
			s.scan(va, m)
		}
		if len(r.Strings) >= MaxStrings {
			r.Capped = append(r.Capped, "stack strings")
			return
		}
	}
}

// execRanges are the distinct executable file ranges of f.
func execRanges(f *obj.File, size int64) []obj.Range {
	var out []obj.Range
	seen := map[obj.Range]bool{}
	try := func(off int64) {
		if rg, ok := funcmap.ExecSpan(f, off); ok && !seen[rg] {
			seen[rg] = true
			if rg.Offset >= 0 && rg.Offset < size {
				rg.Length = min(rg.Length, size-rg.Offset)
				out = append(out, rg)
			}
		}
	}
	for _, s := range f.Sections {
		if s.Size > 0 {
			try(s.Offset)
		}
	}
	for _, mp := range f.Mappings {
		if mp.Size > 0 {
			try(mp.Offset)
		}
	}
	slices.SortFunc(out, func(a, b obj.Range) int { return cmp.Compare(a.Offset, b.Offset) })
	return out
}

// store is one matched instruction.
type store struct {
	off, end int // in the scanned bytes
	base     int // 4 sp, 5 bp (x86); 31 sp, 29 fp (ARM64)
	disp     int64
	val      []byte // the bytes stored; nil for a register load
	reg      int    // a load's destination register, or a store's source (-1: none)
	size     int    // bytes a register store writes
	load     bool   // mov reg, imm
	// A data store (an SSE register stored to the frame, xmm.go): val is
	// the file's bytes at src, alt what the register held if it was XORed
	// first, key that XOR's mask when it is one byte repeated.
	data  bool
	src   int64
	alt   []byte
	key   byte
	keyed bool
}

type scanner struct {
	data []byte
	base int64
	mode int
	r    *Result
	// The whole file, and its addresses, for the data an SSE load reads.
	file  []byte
	va    func(int64) (uint64, bool)
	toOff func(uint64) (int64, bool)
	xmm   [16]xval
}

// scan walks the bytes, gathering runs of stores.
func (s *scanner) scan(va func(int64) (uint64, bool), m *code.Model) {
	var run []store
	flush := func() {
		if len(run) > 0 {
			s.emit(run, va, m)
		}
		run = run[:0]
	}
	lastEnd := -1
	for i := 0; i < len(s.data); {
		st, ok := s.matchXMM(i)
		if !ok {
			st, ok = s.match(i)
		}
		if !ok {
			if lastEnd >= 0 && i-lastEnd > MaxGap {
				flush()
				lastEnd = -1
			}
			i++
			continue
		}
		if lastEnd >= 0 && i-lastEnd > MaxGap {
			flush()
		}
		if len(run) > 0 && !st.load {
			if b := frameBase(run); b >= 0 && b != st.base {
				flush()
			}
		}
		run = append(run, st)
		lastEnd = st.end
		i = st.end
		if len(s.r.Strings) >= MaxStrings {
			return
		}
	}
	flush()
}

// frameBase is the base register of a run's first memory store.
func frameBase(run []store) int {
	for _, st := range run {
		if !st.load {
			return st.base
		}
	}
	return -1
}

// match decodes one store (or register load) at i.
func (s *scanner) match(i int) (store, bool) {
	b := s.data[i:]
	p := 0
	word := false
	if p < len(b) && b[p] == 0x66 {
		word = true
		p++
	}
	rex := byte(0)
	if s.mode == 64 && p < len(b) && b[p]&0xf0 == 0x40 {
		rex = b[p]
		p++
	}
	if p >= len(b) {
		return store{}, false
	}
	op := b[p]
	p++
	switch {
	case op == 0xc6 || op == 0xc7: // mov r/m, imm
		if rex&0x03 != 0 { // REX.X or REX.B: not rsp/rbp
			return store{}, false
		}
		base, disp, n, ok := modrm(b[p:], true)
		if !ok {
			return store{}, false
		}
		p += n
		size := 1
		switch {
		case op == 0xc7 && rex&0x08 != 0: // REX.W wins over 0x66: imm32
			size = 4
		case op == 0xc7 && word:
			size = 2
		case op == 0xc7:
			size = 4
		case word:
			return store{}, false
		}
		if p+size > len(b) {
			return store{}, false
		}
		val := slices.Clone(b[p : p+size])
		p += size
		if op == 0xc7 && rex&0x08 != 0 { // REX.W: imm32 sign-extended to 8 bytes
			ext := byte(0)
			if val[3]&0x80 != 0 {
				ext = 0xff
			}
			val = append(val, ext, ext, ext, ext)
		}
		return store{off: i, end: i + p, base: base, disp: disp, val: val, reg: -1}, true
	case op >= 0xb8 && op <= 0xbf: // mov r32, imm32; REX.W: movabs r64, imm64
		if word {
			return store{}, false
		}
		n := 4
		if rex&0x08 != 0 {
			n = 8
		}
		if p+n > len(b) {
			return store{}, false
		}
		reg := int(op-0xb8) | int(rex&0x01)<<3
		return store{off: i, end: i + p + n, val: slices.Clone(b[p : p+n]), reg: reg, load: true, base: -1}, true
	case op == 0x88 || op == 0x89: // mov r/m, reg
		if p >= len(b) || rex&0x03 != 0 {
			return store{}, false
		}
		reg := int(b[p]>>3&7) | int(rex&0x04)<<1
		base, disp, n, ok := modrm(b[p:], false)
		if !ok {
			return store{}, false
		}
		size := 4
		switch {
		case op == 0x88:
			size = 1
		case rex&0x08 != 0:
			size = 8
		case word:
			size = 2
		}
		return store{off: i, end: i + p + n, base: base, disp: disp, reg: reg, size: size}, true
	}
	return store{}, false
}

// modrm reads a ModRM (and SIB and displacement) naming [esp/rsp+disp] or
// [ebp/rbp+disp]: base 4 or 5, the displacement, the bytes read. slash0
// requires the reg field to be 0 (the /0 of mov r/m, imm).
func modrm(b []byte, slash0 bool) (base int, disp int64, n int, ok bool) {
	if len(b) < 1 {
		return 0, 0, 0, false
	}
	m := b[0]
	mod, reg, rm := m>>6, m>>3&7, m&7
	if slash0 && reg != 0 {
		return 0, 0, 0, false
	}
	n = 1
	switch rm {
	case 4: // SIB: only [esp/rsp] with no index
		if len(b) < 2 || b[1] != 0x24 {
			return 0, 0, 0, false
		}
		base, n = 4, 2
	case 5:
		if mod == 0 {
			return 0, 0, 0, false // [rip+disp32] / [disp32]: not the stack
		}
		base = 5
	default:
		return 0, 0, 0, false
	}
	switch mod {
	case 0:
	case 1:
		if len(b) < n+1 {
			return 0, 0, 0, false
		}
		disp = int64(int8(b[n])) //nolint:gosec // a signed disp8
		n++
	case 2:
		if len(b) < n+4 {
			return 0, 0, 0, false
		}
		disp = int64(int32(binary.LittleEndian.Uint32(b[n:]))) //nolint:gosec // a signed disp32
		n += 4
	default:
		return 0, 0, 0, false
	}
	return base, disp, n, true
}

// emit replays a run into a frame and keeps its strings.
func (s *scanner) emit(run []store, va func(int64) (uint64, bool), m *code.Model) {
	s.r.Runs++
	var regs [32][]byte
	frame := map[int64]byte{}
	writes := map[int64]int{} // which store wrote each byte (an index into run)
	stores := 0
	first := -1
	hasData := false
	for k, st := range run {
		if st.load {
			if st.reg >= 0 && st.reg < len(regs) {
				regs[st.reg] = st.val
			}
			continue
		}
		val := st.val
		if val == nil {
			if st.reg < 0 || st.reg >= 16 || regs[st.reg] == nil {
				continue // a register nothing in the run loaded
			}
			v := regs[st.reg]
			if st.size > len(v) {
				v = append(slices.Clone(v), make([]byte, st.size-len(v))...)
			}
			val = v[:st.size]
		}
		if len(frame) >= maxFrame {
			break
		}
		stores++
		hasData = hasData || st.data
		for j, c := range val {
			frame[st.disp+int64(j)] = c
			writes[st.disp+int64(j)] = k
		}
		if first < 0 {
			first = k
		}
	}
	if first < 0 || stores < MinStores && !hasData {
		return // one immediate store is a constant; one of the file's data is kept for Locate
	}
	disps := make([]int64, 0, len(frame))
	for d := range frame {
		disps = append(disps, d)
	}
	slices.Sort(disps)
	for i := 0; i < len(disps); {
		j := i + 1
		for j < len(disps) && disps[j] == disps[j-1]+1 {
			j++
		}
		seg := make([]byte, j-i)
		for k := i; k < j; k++ {
			seg[k-i] = frame[disps[k]]
		}
		s.keepFrame(run, seg, disps[i:j], writes, va, m)
		for _, str := range texts(seg) {
			n := map[int]bool{}
			data := false
			for k := str.lo; k < str.hi; k++ {
				w := writes[disps[i+k]]
				n[w] = true
				data = data || run[w].data
			}
			if data {
				continue // bytes of the file's data: join's, with the whole function
			}
			if len(n) < MinStores {
				continue // one store's bytes are a constant
			}
			// The string's own instructions: from its first store (and
			// the load that feeds it) to its last, not the whole run,
			// which may build other strings too.
			start, end := -1, 0
			for k := range n {
				a, b := storeRange(run, k)
				if start < 0 || a < start {
					start = a
				}
				end = max(end, b)
			}
			off := s.base + int64(start)
			out := String{Text: str.text, Enc: str.enc, Off: off, Len: int64(end - start), Stores: len(n)}
			if v, ok := va(off); ok {
				out.VA = v
				if fn, ok := m.FuncAt(v); ok {
					out.Func, out.HasFunc = fn.Start, true
				}
			}
			s.r.Strings = append(s.r.Strings, out)
			if len(s.r.Strings) >= MaxStrings {
				return
			}
		}
		i = j
	}
}

// storeRange is the range, in the scanned bytes, of store k of run and
// of the load that feeds it when it stores a register.
func storeRange(run []store, k int) (start, end int) {
	st := run[k]
	start, end = st.off, st.end
	if st.val == nil {
		for j := k - 1; j >= 0; j-- {
			if run[j].load && run[j].reg == st.reg {
				return run[j].off, end
			}
		}
	}
	return start, end
}

// keepFrame keeps seg, adjacent frame bytes at disps, as a Frame when
// MinStores stores or more wrote it, or one that stored the file's data.
func (s *scanner) keepFrame(run []store, seg []byte, disps []int64, writes map[int64]int, va func(int64) (uint64, bool), m *code.Model) {
	f := Frame{Bytes: seg, store: make([]uint16, len(seg)), Disp: disps[0], Base: frameBase(run)}
	idx := map[int]uint16{}
	hasData := false
	for i, d := range disps {
		k := writes[d]
		st := &run[k]
		x, ok := idx[k]
		if !ok {
			a, b := storeRange(run, k)
			x = uint16(len(f.ranges)) //nolint:gosec // a run's stores: under maxFrame
			idx[k] = x
			f.ranges = append(f.ranges, frange{
				off: s.base + int64(a), end: s.base + int64(b),
				data: st.data, xored: st.alt != nil, key: st.key, keyed: st.keyed, src: st.src, disp: st.disp, n: len(st.val),
			})
			hasData = hasData || st.data
			if st.keyed && !slices.Contains(f.keys, st.key) {
				f.keys = append(f.keys, st.key)
			}
		}
		f.store[i] = x
		if j := d - st.disp; st.alt != nil && j >= 0 && j < int64(len(st.alt)) {
			if f.alt == nil {
				f.alt = slices.Clone(seg)
			}
			f.alt[i] = st.alt[j]
		}
	}
	if f.small = len(seg) < MinLen || len(f.ranges) < MinStores && !hasData; f.small {
		if s.r.small >= MaxFrames {
			return
		}
		s.r.small++
	} else if len(s.r.Frames)-s.r.small >= MaxFrames {
		return
	}
	f.off = s.base + int64(run[0].off)
	f.VA, f.HasVA = va(f.off)
	if f.HasVA {
		if fn, ok := m.FuncAt(f.VA); ok {
			f.fn, f.hasFn = fn.Start, true
		}
	}
	s.r.Frames = append(s.r.Frames, f)
}

type text struct {
	text   string
	enc    string
	lo, hi int // the bytes of the segment it came from
}

// texts are the printable runs of a frame segment: UTF-16LE where every
// other byte is zero, else ASCII.
func texts(seg []byte) []text {
	var out []text
	// UTF-16LE first: printable code units, zero high bytes.
	for i := 0; i+1 < len(seg); {
		j := i
		var units []uint16
		for j+1 < len(seg) && seg[j+1] == 0 && printable(seg[j]) && len(units) < MaxLen {
			units = append(units, uint16(seg[j]))
			j += 2
		}
		if len(units) >= MinLen {
			out = append(out, text{text: string(utf16.Decode(units)), enc: EncUTF16LE, lo: i, hi: j})
			i = j
			continue
		}
		i++
	}
	if len(out) > 0 {
		return out
	}
	for i := 0; i < len(seg); {
		j := i
		for j < len(seg) && printable(seg[j]) && j-i < MaxLen {
			j++
		}
		if j-i >= MinLen {
			out = append(out, text{text: string(seg[i:j]), enc: EncASCII, lo: i, hi: j})
			i = j
			continue
		}
		i = j + 1
	}
	return out
}

func printable(c byte) bool { return (c >= 0x20 && c < 0x7f) || c == '\t' }
