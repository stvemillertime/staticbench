package disasm

import (
	"errors"
	"fmt"
	"sort"

	"staticbench/internal/addr"
	"staticbench/internal/parsers/obj"
	"staticbench/internal/termsafe"
)

// Line is one row of a linear listing: an instruction and the file
// offset of its first byte.
type Line struct {
	Off int64
	Inst
	// Mapped is false when the space does not load Off (a header, an
	// overlay): Addr is then the file offset itself.
	Mapped bool
	// Err is why the bytes did not decode (ErrInvalid, ErrTruncated,
	// ErrPanic), or nil.
	Err error
}

// Listing is a linear disassembly of a file range.
type Listing struct {
	Arch string
	Off  int64 // the range asked for, clamped to the data
	Len  int64
	// Lines cover [Off, Off+Len) back to back, unless Truncated.
	Lines []Line
	// Truncated is set when MaxLines stopped the sweep before the end of
	// the range.
	Truncated bool
	// Bytes are the range's bytes; LineBytes slices them per line.
	Bytes []byte
	// at is set on a sparse listing (Assemble): line i's bytes start at
	// Bytes[at[i]], and Lines need not be back to back.
	at []int
}

// Assemble builds a sparse listing from lines that need not be back to
// back (recursive descent's blocks, in address order), with raw[i] the
// bytes of lines[i]. Off and Len span the lowest to the highest file
// offset the lines cover.
func Assemble(arch string, lines []Line, raw [][]byte) Listing {
	l := Listing{Arch: arch, Lines: lines, at: make([]int, len(lines))}
	n := 0
	for _, r := range raw {
		n += len(r)
	}
	l.Bytes = make([]byte, 0, n)
	lo, hi := int64(-1), int64(0)
	for i, ln := range lines {
		l.at[i] = len(l.Bytes)
		if i < len(raw) {
			l.Bytes = append(l.Bytes, raw[i]...)
		}
		if lo < 0 || ln.Off < lo {
			lo = ln.Off
		}
		hi = max(hi, ln.Off+int64(ln.Len))
	}
	if lo >= 0 {
		l.Off, l.Len = lo, hi-lo
	}
	return l
}

// Sparse reports whether l was assembled from non-contiguous lines.
func (l *Listing) Sparse() bool { return l != nil && l.at != nil }

// Limits for a linear listing: the TUI decodes at most MaxLines
// instructions of at most MaxRange bytes, so a listing stays a few MB.
const (
	MaxRange = 1 << 20
	MaxLines = 1 << 16
)

// Index returns the line holding file offset off, or false.
func (l *Listing) Index(off int64) (int, bool) {
	if l == nil || len(l.Lines) == 0 {
		return 0, false
	}
	if l.at != nil { // lines in address order, not necessarily offset order
		for i, ln := range l.Lines {
			if off >= ln.Off && off < ln.Off+int64(max(ln.Len, 1)) {
				return i, true
			}
		}
		return 0, false
	}
	if off < l.Lines[0].Off {
		return 0, false
	}
	lo, hi := 0, len(l.Lines)
	for lo < hi {
		m := int(uint(lo+hi) >> 1) //nolint:gosec // non-negative
		if l.Lines[m].Off <= off {
			lo = m + 1
		} else {
			hi = m
		}
	}
	i := lo - 1
	if off-l.Lines[i].Off >= int64(max(l.Lines[i].Len, 1)) {
		return 0, false
	}
	return i, true
}

// IndexVA returns the line whose instruction starts at va, or false.
func (l *Listing) IndexVA(va uint64) (int, bool) {
	if l == nil {
		return 0, false
	}
	if l.at != nil { // sorted by address
		i := sort.Search(len(l.Lines), func(i int) bool { return l.Lines[i].Addr >= va })
		if i < len(l.Lines) && l.Lines[i].Addr == va {
			return i, true
		}
		return 0, false
	}
	for i := range l.Lines {
		if l.Lines[i].Addr == va {
			return i, true
		}
	}
	return 0, false
}

// Linear decodes data[off:off+n] instruction by instruction with d,
// placing each at the VA sp maps its offset to. Bytes that do not decode
// become one Invalid line of d.Step() bytes and the sweep goes on. No
// decode reads past off+n. At most maxLines lines are made (0 means
// MaxLines). The listing's Bytes alias data.
func Linear(d Decoder, data []byte, sp *addr.Space, off, n int64, maxLines int) Listing {
	off = min(max(off, 0), int64(len(data)))
	end := min(off+max(n, 0), int64(len(data)))
	return Sweep(d, data[off:end], off, sp, maxLines)
}

// Sweep is Linear over chunk, the file bytes that start at file offset
// base: the TUI copies a selection out of the mapping (under
// buffer.Guard) and sweeps the copy, so the listing never reads the
// mapping again. The listing keeps chunk as Bytes.
func Sweep(d Decoder, chunk []byte, base int64, sp *addr.Space, maxLines int) Listing {
	d = Guard(d)
	if maxLines <= 0 {
		maxLines = MaxLines
	}
	base = max(base, 0)
	out := Listing{Arch: d.Arch(), Off: base, Len: int64(len(chunk)), Bytes: chunk}
	out.Lines = make([]Line, 0, min(len(chunk)/max(d.Step(), 2)+1, maxLines))
	for i := 0; i < len(chunk); {
		if len(out.Lines) >= maxLines {
			out.Truncated = true
			break
		}
		o := base + int64(i)
		va, mapped := sp.OffsetToVA(o)
		if !mapped {
			va = uint64(o) //nolint:gosec // >= 0
		}
		inst, err := d.Decode(chunk[i:], va)
		if inst.Len <= 0 { // Guard never returns this for non-empty input
			break
		}
		out.Lines = append(out.Lines, Line{Off: o, Inst: inst, Mapped: mapped, Err: err})
		i += inst.Len
	}
	return out
}

// LineBytes are line i's encoded bytes.
func (l *Listing) LineBytes(i int) []byte {
	if l == nil || i < 0 || i >= len(l.Lines) {
		return nil
	}
	if l.at != nil {
		lo := l.at[i]
		hi := lo + l.Lines[i].Len
		if i+1 < len(l.at) {
			hi = min(hi, l.at[i+1])
		}
		if hi > len(l.Bytes) {
			return nil
		}
		return l.Bytes[lo:hi]
	}
	lo := l.Lines[i].Off - l.Off
	hi := lo + int64(l.Lines[i].Len)
	if lo < 0 || hi > int64(len(l.Bytes)) {
		return nil
	}
	return l.Bytes[lo:hi]
}

// ErrNoDecoder is returned when no decoder is registered for a file's
// architecture.
var ErrNoDecoder = errors.New("disasm: no decoder")

// ErrIL is returned for the bytes of a .NET method: IL bytecode, which
// no decoder here reads (decoding it as the PE's machine code would be
// junk).
var ErrIL = errors.New("disasm: .NET IL")

// ForFile picks the decoder and address space for the bytes at file
// offset off of f (code analysis takes a
// *addr.Space): a fat Mach-O's slice holding off gives its own
// architecture and space. A nil f has no architecture.
func ForFile(f *obj.File, off int64) (Decoder, *addr.Space, error) {
	if f == nil {
		return nil, nil, fmt.Errorf("%w: no native parse, so no architecture", ErrNoDecoder)
	}
	if m, ok := f.Managed.ILAt(off); ok {
		return nil, nil, fmt.Errorf("%w: %#x is in %s, a .NET method: its body is IL bytecode, not machine code, and staticbench has no IL decoder (the Functions tab lists the methods; Enter shows one's IL in Hex)", ErrIL, off, termsafe.Line(m.Name))
	}
	arch, sp := Key(f.Arch, f.Endian), f.Space()
	if f.Slices != nil {
		sl, ok := sp.SliceAt(off)
		if !ok {
			return nil, nil, fmt.Errorf("%w: offset %#x is not in a fat slice", ErrNoDecoder, off)
		}
		arch, sp = sl.Arch, sl.Space // a fat slice's ppc is big-endian
	}
	d, ok := For(arch)
	if !ok {
		return nil, nil, fmt.Errorf("%w for %s", ErrNoDecoder, cmpOr(arch, "an unknown architecture"))
	}
	return d, sp, nil
}

func cmpOr(s, def string) string {
	if s == "" || s == "unknown" {
		return def
	}
	return s
}
