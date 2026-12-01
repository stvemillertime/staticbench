// Package region is the region classifier. It labels every
// block of a file as padding, data, code, packed/encrypted or an embedded
// payload from three cheap signals: the block's byte entropy, its byte
// histogram (one dominant byte is padding) and how much of it decodes as
// common instructions for the file's architecture (valid-opcode density).
// Runs of blocks with one class in one section are merged into regions,
// which the hex view's Map column draws as a strip.
//
// Everything here is pure: it reads the mapping it is handed, never runs
// anything, bounds-checks every read and caps its work. Classify runs in
// a bus job under buffer.Guard; nothing in this package is Evidence or
// enters index.db.
package region

import (
	"cmp"
	"fmt"
	"math"
	"slices"
	"sort"

	"golang.org/x/arch/x86/x86asm"

	"staticbench/internal/code/funcmap"
	"staticbench/internal/parsers/obj"
	"staticbench/third_party/arm64asm"
)

// Class is what a block of bytes looks like.
type Class uint8

const (
	Pad     Class = iota // one byte value fills it (zero fill, int3 or nop padding)
	Data                 // anything else that is not code, packed or a payload
	Code                 // decodes as common instructions for the file's architecture
	Packed               // high entropy: compressed or encrypted bytes
	Payload              // an embedded file: a PE, ELF, Mach-O or archive header inside the file
	numClasses
)

var classNames = [numClasses]string{"pad", "data", "code", "packed", "payload"}

func (c Class) String() string {
	if c < numClasses {
		return classNames[c]
	}
	return fmt.Sprintf("class(%d)", uint8(c))
}

// Classes lists every class, in strip legend order.
func Classes() []Class { return []Class{Code, Data, Packed, Payload, Pad} }

// Tuning. The thresholds were set on generated x86-64 and ARM64 code and
// on random, compressed and text bytes (TestThresholds).
const (
	// MaxBlocks caps the blocks a file is cut into; larger files get
	// larger blocks.
	MaxBlocks = 2048
	// MinBlock is the smallest block, in bytes.
	MinBlock = 512
	// PackedEntropy is the entropy (bits per byte) at or above which a
	// block that is not code counts as packed.
	PackedEntropy = 7.2
	// PadShare is the share of one byte value at or above which a block
	// is padding.
	PadShare = 0.9
	// CodeScore is the share of common instructions at or above which a
	// block is code.
	CodeScore = 0.65
	// CodeEntropy is the entropy below which a block may be code: compiled
	// code sits near 5.5–6.5, and a 512-byte random block near 7.6.
	CodeEntropy = 7.0
	// TextShare is the share of text bytes (printable ASCII, and the zero
	// high bytes of UTF-16LE) at or above which a block is data.
	TextShare = 0.8
	// sampleInsts is how many instructions each block's code score
	// decodes (from its start; x86 resynchronizes within a few).
	sampleInsts = 48
	// maxPayloads caps the embedded headers looked at.
	maxPayloads = 64
)

// Block is one fixed-size block of the file.
type Block struct {
	Off     int64
	Len     int32
	Entropy float32 // bits per byte, 0–8
	Score   float32 // share of common instructions in the sample, 0–1; -1 when not decoded
	Class   Class
}

// End is Off+Len.
func (b Block) End() int64 { return b.Off + int64(b.Len) }

// Region is a run of blocks with one class in one section.
type Region struct {
	Off, End int64
	Class    Class
	Section  string  // the section (or "header", "overlay") holding Off
	Entropy  float64 // the highest block entropy in it
	// Exec is set when the region lies in executable bytes.
	Exec bool
	// Why says what decided it: "MZ/PE header", "entropy 7.9", "code
	// outside an executable section".
	Why string
}

// Len is End-Off.
func (r Region) Len() int64 { return r.End - r.Off }

// Section is a file range named for the strip.
type Section struct {
	Name     string
	Off, End int64
	Exec     bool
}

// Map is a file's classification.
type Map struct {
	Size      int64
	BlockSize int64
	Arch      string // the architecture whose decoder scored the blocks; "" when none (a fat file's: its first slice's)
	Blocks    []Block
	Regions   []Region  // sorted by Off, covering the file
	Sections  []Section // sorted by Off; header and overlay included
	// Payloads are the embedded headers found, by offset.
	Payloads []Embedded
	Capped   []string

	// slices are a fat file's slices, each scored by its own decoder.
	slices []sliceScorer
}

// sliceScorer is the decoder of the blocks in [off, end): a fat slice's.
type sliceScorer struct {
	off, end int64
	c        scorer
}

// scorerAt is the decoder of the block at off: its slice's in a fat
// file, else the file's (c).
func (m *Map) scorerAt(off int64, c scorer) scorer {
	for _, s := range m.slices {
		if off >= s.off && off < s.end {
			return s.c
		}
	}
	return c
}

// Embedded is an embedded file header.
type Embedded struct {
	Off  int64
	End  int64 // where the payload ends: from its own headers, else the end of its section or the file
	Kind string
}

// Counts are the bytes per class.
func (m *Map) Counts() [numClasses]int64 {
	var c [numClasses]int64
	if m == nil {
		return c
	}
	for _, r := range m.Regions {
		c[r.Class] += r.Len()
	}
	return c
}

// Summary is "code 42% · data 31% · packed 20% · 1 payload".
func (m *Map) Summary() string {
	if m == nil || m.Size == 0 {
		return "no regions"
	}
	c := m.Counts()
	s := ""
	for _, k := range []Class{Code, Data, Packed, Payload} {
		if c[k] == 0 {
			continue
		}
		if s != "" {
			s += " · "
		}
		s += fmt.Sprintf("%s %d%%", k, (c[k]*100+m.Size/2)/m.Size)
	}
	if n := len(m.Payloads); n > 0 {
		s += fmt.Sprintf(" · %d embedded header", n)
		if n > 1 {
			s += "s"
		}
	}
	if s == "" {
		s = "padding only"
	}
	return "regions: " + s
}

// At is the region holding off.
func (m *Map) At(off int64) (Region, bool) {
	if m == nil {
		return Region{}, false
	}
	i := sort.Search(len(m.Regions), func(i int) bool { return m.Regions[i].End > off })
	if i < len(m.Regions) && m.Regions[i].Off <= off {
		return m.Regions[i], true
	}
	return Region{}, false
}

// Next is the first region starting after off whose class differs from
// the region at off; Prev the start of the region before it. Pad regions
// are stepped over, so ] r goes from code to the next data, not to every
// alignment gap.
func (m *Map) Next(off int64) (Region, bool) {
	if m == nil {
		return Region{}, false
	}
	cur, _ := m.At(off)
	i := sort.Search(len(m.Regions), func(i int) bool { return m.Regions[i].Off > off })
	for ; i < len(m.Regions); i++ {
		if r := m.Regions[i]; r.Class != Pad && (r.Class != cur.Class || r.Section != cur.Section) {
			return r, true
		}
	}
	return Region{}, false
}

// Prev is the start of the nearest region before the one holding off.
func (m *Map) Prev(off int64) (Region, bool) {
	if m == nil {
		return Region{}, false
	}
	cur, ok := m.At(off)
	if !ok {
		return Region{}, false
	}
	// Inside a run, go to its start first.
	j := sort.Search(len(m.Regions), func(i int) bool { return m.Regions[i].Off >= cur.Off })
	for j > 0 && m.Regions[j-1].Class == cur.Class && m.Regions[j-1].Section == cur.Section {
		j--
	}
	if j < len(m.Regions) && m.Regions[j].Off < off {
		cur.Off = m.Regions[j].Off
		return cur, true
	}
	i := sort.Search(len(m.Regions), func(i int) bool { return m.Regions[i].Off >= cur.Off }) - 1
	for ; i >= 0; i-- {
		r := m.Regions[i]
		if r.Class == Pad || (r.Class == cur.Class && r.Section == cur.Section) {
			continue
		}
		// The start of that run of same-class regions.
		for i > 0 && m.Regions[i-1].Class == r.Class && m.Regions[i-1].Section == r.Section {
			i--
			r.Off = m.Regions[i].Off
		}
		return r, true
	}
	return Region{}, false
}

// SectionAt is the section label for off.
func (m *Map) SectionAt(off int64) (Section, bool) {
	if m == nil {
		return Section{}, false
	}
	i := sort.Search(len(m.Sections), func(i int) bool { return m.Sections[i].End > off })
	if i < len(m.Sections) && m.Sections[i].Off <= off {
		return m.Sections[i], true
	}
	return Section{}, false
}

// Classify cuts data into blocks and classifies each. f is the native
// parse (nil for a file no parser knows: then there are no sections and
// blocks are scored as x86-64). It reads data directly; the caller runs
// it under buffer.Guard.
func Classify(data []byte, f *obj.File) *Map {
	size := int64(len(data))
	m := &Map{Size: size}
	if size == 0 {
		return m
	}
	m.BlockSize = blockSize(size)
	m.Sections = sections(f, size)
	c := newScorer(f)
	m.Arch = c.arch
	if f != nil {
		for _, sl := range f.Slices {
			m.slices = append(m.slices, sliceScorer{sl.SliceRange.Offset, sl.SliceRange.End(), newScorer(sl)})
		}
	}
	n := (size + m.BlockSize - 1) / m.BlockSize
	m.Blocks = make([]Block, 0, n)
	var hist [256]int
	for off := int64(0); off < size; off += m.BlockSize {
		end := min(off+m.BlockSize, size)
		// Blocks do not cross a section boundary that falls inside them:
		// the strip would blur a .text/.rdata edge otherwise.
		if s, ok := m.SectionAt(off); ok && s.End < end && s.End > off {
			end = s.End
		}
		b := data[off:end]
		clear(hist[:])
		for _, x := range b {
			hist[x]++
		}
		blk := Block{Off: off, Len: int32(end - off), Entropy: float32(entropy(&hist, len(b))), Score: -1} //nolint:gosec // a block is at most MinBlock<<k, far under 2 GiB
		top := 0
		for _, h := range hist {
			top = max(top, h)
		}
		switch {
		case float64(top) >= PadShare*float64(len(b)):
			blk.Class = Pad
		case textShare(b) >= TextShare:
			blk.Class = Data // ASCII and UTF-16 text decode as push/pop/jcc on x86
		default:
			blk.Class = Data
			if c := m.scorerAt(off, c); blk.Entropy >= 3.0 && c.ok() {
				blk.Score = float32(c.score(b))
				if blk.Score >= CodeScore && blk.Entropy < CodeEntropy {
					blk.Class = Code
				}
			}
			if blk.Class == Data && blk.Entropy >= PackedEntropy {
				blk.Class = Packed
			}
		}
		m.Blocks = append(m.Blocks, blk)
		off = end - m.BlockSize // the next block starts where this one ended
	}
	m.Payloads = payloads(data, f, m)
	m.Regions = m.merge()
	return m
}

// textShare is the share of b that is printable ASCII, a tab or line
// break, or the zero after a printable byte (UTF-16LE).
func textShare(b []byte) float64 {
	n := 0
	prev := false
	for _, c := range b {
		pr := (c >= 0x20 && c < 0x7f) || c == '\t' || c == '\n' || c == '\r'
		if pr || (c == 0 && prev) {
			n++
		}
		prev = pr
	}
	return float64(n) / float64(max(len(b), 1))
}

func blockSize(size int64) int64 {
	bs := int64(MinBlock)
	for size/bs > MaxBlocks {
		bs <<= 1
	}
	return bs
}

func entropy(hist *[256]int, n int) float64 {
	if n == 0 {
		return 0
	}
	e := 0.0
	fn := float64(n)
	for _, h := range hist {
		if h > 0 {
			p := float64(h) / fn
			e -= p * math.Log2(p)
		}
	}
	return e
}

// sections are f's sections as file ranges, plus the headers before the
// first and the overlay after the last; a fat Mach-O's slices' sections
// are in the fat buffer's offsets.
func sections(f *obj.File, size int64) []Section {
	if f == nil {
		return nil
	}
	var out []Section
	add := func(f *obj.File) {
		for _, s := range f.Sections {
			if s.Size <= 0 || s.Offset < 0 || s.Offset >= size {
				continue
			}
			_, exec := funcmap.ExecSpan(f, s.Offset)
			out = append(out, Section{Name: s.Name, Off: s.Offset, End: min(s.Offset+s.Size, size), Exec: exec})
		}
		if len(f.Sections) == 0 {
			for _, mp := range f.Mappings {
				if mp.Size <= 0 || mp.Offset < 0 || mp.Offset >= size {
					continue
				}
				_, exec := funcmap.ExecSpan(f, mp.Offset)
				out = append(out, Section{Name: "load", Off: mp.Offset, End: min(mp.Offset+mp.Size, size), Exec: exec})
			}
		}
	}
	if f.Slices != nil {
		for _, sl := range f.Slices {
			add(sl)
		}
	} else {
		add(f)
	}
	slices.SortStableFunc(out, func(a, b Section) int { return cmp.Compare(a.Off, b.Off) })
	// Overlapping sections (an ELF segment over its sections, a hostile
	// table): keep the first that starts, trim the next to start after it.
	clean := out[:0]
	var hi int64
	for _, s := range out {
		if s.Off < hi {
			s.Off = hi
		}
		if s.End <= s.Off {
			continue
		}
		clean = append(clean, s)
		hi = s.End
	}
	out = clean
	if len(out) == 0 {
		return nil
	}
	var full []Section
	if out[0].Off > 0 {
		full = append(full, Section{Name: "header", Off: 0, End: out[0].Off})
	}
	for i, s := range out {
		full = append(full, s)
		if i+1 < len(out) && out[i+1].Off > s.End {
			full = append(full, Section{Name: "gap", Off: s.End, End: out[i+1].Off})
		}
	}
	if last := out[len(out)-1]; last.End < size {
		full = append(full, Section{Name: "overlay", Off: last.End, End: size})
	}
	return full
}

// merge joins runs of blocks with one class in one section into regions.
func (m *Map) merge() []Region {
	var out []Region
	for _, b := range m.Blocks {
		sec, _ := m.SectionAt(b.Off)
		if k := len(out) - 1; k >= 0 && out[k].Class == b.Class && out[k].Section == sec.Name && out[k].End == b.Off {
			out[k].End = b.End()
			out[k].Entropy = max(out[k].Entropy, float64(b.Entropy))
			continue
		}
		out = append(out, Region{Off: b.Off, End: b.End(), Class: b.Class, Section: sec.Name, Entropy: float64(b.Entropy), Exec: sec.Exec})
	}
	// Payloads override the blocks they cover.
	for _, p := range m.Payloads {
		out = carve(out, p)
	}
	for i := range out {
		r := &out[i]
		if r.Why != "" {
			continue
		}
		switch r.Class {
		case Packed:
			r.Why = fmt.Sprintf("entropy %.1f", r.Entropy)
			if r.Section == "overlay" {
				r.Why += " in the overlay"
			}
		case Code:
			if !r.Exec && len(m.Sections) > 0 {
				r.Why = "code outside an executable section"
			} else {
				r.Why = "common " + archName(m.scorerAt(r.Off, scorer{arch: m.Arch}).arch) + " instructions"
			}
		case Pad:
			r.Why = "one byte value"
		case Data:
			r.Why = fmt.Sprintf("entropy %.1f", r.Entropy)
		}
	}
	return out
}

func archName(a string) string {
	if a == "" {
		return "machine"
	}
	return a
}

// carve replaces [p.Off, p.End) in rs with one payload region.
func carve(rs []Region, p Embedded) []Region {
	var out []Region
	ent := 0.0
	sec := ""
	exec := false
	for _, r := range rs {
		if r.End <= p.Off || r.Off >= p.End {
			out = append(out, r)
			continue
		}
		if sec == "" {
			sec, exec = r.Section, r.Exec
		}
		ent = max(ent, r.Entropy)
		if r.Off < p.Off {
			left := r
			left.End = p.Off
			out = append(out, left)
		}
		if len(out) == 0 || out[len(out)-1].Class != Payload || out[len(out)-1].Off != p.Off {
			out = append(out, Region{Off: p.Off, End: p.End, Class: Payload, Section: sec, Exec: exec, Why: p.Kind + " header"})
		}
		if r.End > p.End {
			right := r
			right.Off = p.End
			out = append(out, right)
		}
	}
	for i := range out {
		if out[i].Class == Payload && out[i].Off == p.Off {
			out[i].Entropy = ent
		}
	}
	return out
}

// --- the code score ---

// scorer decodes a block's first instructions and counts the common ones.
type scorer struct {
	arch string
	mode int // x86asm mode, 0 for ARM64
	arm  bool
}

func newScorer(f *obj.File) scorer {
	arch := "x86_64"
	if f != nil {
		arch = f.Arch
		if len(f.Slices) > 0 {
			arch = f.Slices[0].Arch // a fat file's Map.Arch; each slice is scored by its own (Map.slices)
		}
	}
	switch arch {
	case "x86":
		return scorer{arch: arch, mode: 32}
	case "x86_64":
		return scorer{arch: arch, mode: 64}
	case "arm64":
		return scorer{arch: arch, arm: true}
	}
	return scorer{}
}

func (c scorer) ok() bool { return c.mode != 0 || c.arm }

// score is the share of the sampled instructions that are common ones.
// Bytes that will not decode count against it.
func (c scorer) score(b []byte) (s float64) {
	defer func() {
		if recover() != nil { // a decoder bug on hostile bytes is no code
			s = 0
		}
	}()
	if c.arm {
		return armScore(b)
	}
	tries, common := 0, 0
	for i := 0; i < len(b) && tries < sampleInsts; {
		xi, err := x86asm.Decode(b[i:min(i+15, len(b))], c.mode)
		tries++
		if err != nil || xi.Len <= 0 {
			i++
			continue
		}
		// 00 00 decodes as add [rax], al: zero-filled data, not code.
		if commonX86[xi.Op] && (xi.Op != x86asm.ADD || b[i] != 0) {
			common++
		}
		i += xi.Len
	}
	if tries == 0 {
		return 0
	}
	return float64(common) / float64(tries)
}

func armScore(b []byte) float64 {
	tries, common := 0, 0
	for i := 0; i+4 <= len(b) && tries < sampleInsts; i += 4 {
		tries++
		in, err := arm64asm.Decode(b[i : i+4])
		if err != nil {
			continue
		}
		if commonARM[in.Op] {
			common++
		}
	}
	if tries == 0 {
		return 0
	}
	return float64(common) / float64(tries)
}

// commonX86 are the opcodes compilers emit most: moves, stack, calls and
// branches, compares and the ALU. Random bytes decode to a far wider mix.
var commonX86 = func() map[x86asm.Op]bool {
	m := map[x86asm.Op]bool{}
	for _, op := range []x86asm.Op{
		x86asm.MOV, x86asm.MOVZX, x86asm.MOVSX, x86asm.MOVSXD, x86asm.LEA, x86asm.PUSH, x86asm.POP,
		x86asm.CALL, x86asm.RET, x86asm.JMP, x86asm.JE, x86asm.JNE, x86asm.JA, x86asm.JAE, x86asm.JB,
		x86asm.JBE, x86asm.JG, x86asm.JGE, x86asm.JL, x86asm.JLE, x86asm.JS, x86asm.JNS,
		x86asm.CMP, x86asm.TEST, x86asm.ADD, x86asm.SUB, x86asm.XOR, x86asm.AND, x86asm.OR,
		x86asm.INC, x86asm.DEC, x86asm.SHL, x86asm.SHR, x86asm.SAR, x86asm.IMUL, x86asm.NOP,
		x86asm.INT, x86asm.CMOVE, x86asm.CMOVNE, x86asm.SETE, x86asm.SETNE, x86asm.MOVAPS,
		x86asm.MOVUPS, x86asm.MOVDQA, x86asm.MOVDQU, x86asm.MOVQ, x86asm.MOVD, x86asm.MOVSD_XMM,
		x86asm.MOVSS, x86asm.PXOR, x86asm.XORPS, x86asm.NEG, x86asm.NOT, x86asm.LEAVE, x86asm.CDQE,
		x86asm.CQO, x86asm.CDQ,
	} {
		m[op] = true
	}
	return m
}()

var commonARM = func() map[arm64asm.Op]bool {
	m := map[arm64asm.Op]bool{}
	for _, op := range []arm64asm.Op{
		arm64asm.MOV, arm64asm.MOVZ, arm64asm.MOVK, arm64asm.MOVN, arm64asm.LDR, arm64asm.LDRB, arm64asm.LDRH,
		arm64asm.STR, arm64asm.STRB, arm64asm.STRH, arm64asm.LDP, arm64asm.STP, arm64asm.LDUR, arm64asm.STUR,
		arm64asm.ADD, arm64asm.ADDS, arm64asm.SUB, arm64asm.SUBS, arm64asm.CMP, arm64asm.CMN, arm64asm.TST,
		arm64asm.AND, arm64asm.ORR, arm64asm.EOR, arm64asm.LSL, arm64asm.LSR, arm64asm.ASR,
		arm64asm.B, arm64asm.BL, arm64asm.BR, arm64asm.BLR, arm64asm.RET, arm64asm.CBZ, arm64asm.CBNZ,
		arm64asm.TBZ, arm64asm.TBNZ, arm64asm.ADRP, arm64asm.ADR, arm64asm.CSEL, arm64asm.CSET,
		arm64asm.NOP, arm64asm.MUL, arm64asm.MADD, arm64asm.UBFM, arm64asm.SBFM,
	} {
		m[op] = true
	}
	return m
}()

// --- embedded payloads ---

// payloads finds file headers inside the file (not at offset 0, and not a
// fat Mach-O's own slices).
func payloads(data []byte, f *obj.File, m *Map) []Embedded {
	var out []Embedded
	own := map[int64]bool{0: true}
	if f != nil {
		for _, sl := range f.Slices {
			own[sl.SliceRange.Offset] = true
		}
	}
	size := int64(len(data))
	endOf := func(off int64) int64 {
		if s, ok := m.SectionAt(off); ok {
			return s.End
		}
		return size
	}
	add := func(off, end int64, kind string) {
		if own[off] || len(out) >= maxPayloads {
			return
		}
		if k := len(out) - 1; k >= 0 && off < out[k].End {
			return // inside the one before
		}
		out = append(out, Embedded{Off: off, End: min(max(end, off+1), size), Kind: kind})
	}
	for i := int64(1); i+4 <= size; i++ {
		if len(out) >= maxPayloads {
			m.Capped = append(m.Capped, "payloads")
			break
		}
		switch data[i] {
		case 'M':
			if data[i+1] == 'Z' {
				if end, ok := peEnd(data, i); ok {
					add(i, end, "MZ/PE")
				}
			}
		case 0x7f:
			if data[i+1] == 'E' && data[i+2] == 'L' && data[i+3] == 'F' && i+20 <= size &&
				(data[i+4] == 1 || data[i+4] == 2) && (data[i+5] == 1 || data[i+5] == 2) && data[i+6] == 1 {
				add(i, endOf(i), "ELF")
			}
		case 'P':
			if data[i+1] == 'K' && data[i+2] == 3 && data[i+3] == 4 {
				add(i, endOf(i), "ZIP")
			}
		case '7':
			if i+6 <= size && data[i+1] == 'z' && data[i+2] == 0xbc && data[i+3] == 0xaf && data[i+4] == 0x27 && data[i+5] == 0x1c {
				add(i, endOf(i), "7z")
			}
		case 0xcf, 0xce:
			if i+28 <= size && data[i+1] == 0xfa && data[i+2] == 0xed && data[i+3] == 0xfe && machoSane(data[i:]) {
				add(i, endOf(i), "Mach-O")
			}
		}
	}
	return out
}

// peEnd checks an MZ header at off and returns where its last section's
// raw data ends.
func peEnd(data []byte, off int64) (int64, bool) {
	size := int64(len(data))
	if off+0x40 > size {
		return 0, false
	}
	lfa := int64(le32(data[off+0x3c:]))
	if lfa < 0x40 || lfa > 0x1000 || off+lfa+24 > size {
		return 0, false
	}
	h := off + lfa
	if data[h] != 'P' || data[h+1] != 'E' || data[h+2] != 0 || data[h+3] != 0 {
		return 0, false
	}
	nsec := int64(le16(data[h+6:]))
	optSize := int64(le16(data[h+20:]))
	st := h + 24 + optSize
	end := st + nsec*40
	if nsec == 0 || nsec > 96 || end > size {
		return 0, false
	}
	for k := range nsec {
		s := st + k*40
		raw, ptr := int64(le32(data[s+16:])), int64(le32(data[s+20:]))
		if ptr > 0 && raw > 0 && ptr+raw <= size-off {
			end = max(end, off+ptr+raw)
		}
	}
	return min(end, size), true
}

func machoSane(b []byte) bool {
	ncmds := le32(b[16:])
	sizecmds := le32(b[20:])
	return ncmds > 0 && ncmds < 4096 && sizecmds > 0 && sizecmds < 1<<24
}

func le16(b []byte) uint16 { return uint16(b[0]) | uint16(b[1])<<8 }
func le32(b []byte) uint32 {
	return uint32(b[0]) | uint32(b[1])<<8 | uint32(b[2])<<16 | uint32(b[3])<<24
}
