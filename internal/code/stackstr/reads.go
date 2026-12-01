package stackstr

import (
	"bytes"
	"cmp"
	"slices"
	"sort"

	"staticbench/internal/code/funcmap"
	"staticbench/internal/code/xref"
	"staticbench/internal/parsers/obj"
)

// A string an emulator saw on the stack is not always built from
// immediates: the compiler inlines strcpy and wcscat of a literal as
// loads from the file's data and stores through a pointer
// (movups xmm0, [rip+X]; movups [rcx], xmm0), and what FLOSS reports is
// what the buffer held then, a part of one literal or the parts of two.
// Its bytes are the file's data that the function refers to.
// Checked on gallium_tool 6f690ccf…:
// "\tapi32" is 14 bytes of the literal "\system32\tapi32.dll" at 0x24698,
// and "\win.com\notepad" is "\win.com" (0x24680) then the head of
// "\notepad.exe" (0x246c8), from the two branches of sub_140002830.

// Limits of the reads kept.
const (
	// readWin is how many bytes are kept at each address code refers to.
	readWin = 256
	// maxReads caps the references kept, maxReadBytes the bytes.
	maxReads     = 1 << 17
	maxReadBytes = 8 << 20
	// maxLocateReads caps the references one LocateData looks through.
	maxLocateReads = 512
	// maxParts caps the pieces LocateData covers a string with.
	maxParts = 4
)

// read is one reference from code to the file's data.
type read struct {
	at  uint64 // the operand's address
	off int64  // the data's file offset
}

// chunk is a stretch of the file's data that code refers to, copied: a
// Result outlives the mapping.
type chunk struct {
	off int64
	b   []byte
}

// KeepReads copies, for LocateData, the data each reference from f's
// code lands on: readWin bytes at every address outside the executable
// ranges. It runs under the caller's buffer.Guard, as Find does. A fat
// file has none.
func (r *Result) KeepReads(data []byte, f *obj.File, x *xref.Index) {
	if r == nil || f == nil || x == nil || f.Slices != nil {
		return
	}
	sp := f.Space()
	size := int64(len(data))
	for _, ref := range x.Refs {
		if !ref.InCode {
			continue
		}
		switch ref.Kind {
		case xref.KindRIP, xref.KindAbs, xref.KindPage, xref.KindPCRel:
		default:
			continue
		}
		off, ok := sp.VAToOffset(ref.To)
		if !ok || off < 0 || off >= size {
			continue
		}
		if _, exec := funcmap.ExecSpan(f, off); exec {
			continue
		}
		if len(r.reads) >= maxReads {
			r.Capped = append(r.Capped, "data references")
			break
		}
		r.reads = append(r.reads, read{at: ref.At, off: off})
	}
	offs := make([]int64, len(r.reads))
	for i, rd := range r.reads {
		offs[i] = rd.off
	}
	slices.Sort(offs)
	total := 0
	for i := 0; i < len(offs); {
		lo, hi := offs[i], min(offs[i]+readWin, size)
		j := i + 1
		for j < len(offs) && offs[j] <= hi {
			hi = min(offs[j]+readWin, size)
			j++
		}
		if total += int(hi - lo); total > maxReadBytes {
			r.Capped = append(r.Capped, "data read")
			break
		}
		r.chunks = append(r.chunks, chunk{off: lo, b: slices.Clone(data[lo:hi])})
		i = j
	}
	slices.SortFunc(r.reads, func(a, b read) int { return cmp.Compare(a.at, b.at) })
}

// window is the bytes kept at off.
func (r *Result) window(off int64) []byte {
	i := sort.Search(len(r.chunks), func(i int) bool { return r.chunks[i].off > off })
	if i == 0 {
		return nil
	}
	c := r.chunks[i-1]
	if off-c.off >= int64(len(c.b)) {
		return nil
	}
	b := c.b[off-c.off:]
	return b[:min(len(b), readWin)]
}

// minKeyed is the shortest string LocateData looks for under a key: 511
// keys over a function's data would find a shorter one by chance.
const minKeyed = 6

// LocateData finds want in the file's data that the code in [lo, hi]
// refers to (a function's start and the instruction a string was seen
// at): whole in one place, as it is or under a one-byte XOR or add key,
// or else as it is in up to maxParts consecutive parts, each of MinLen
// characters or more (unit bytes a character: 1, or 2 for UTF-16). It
// returns the parts in the string's order.
func (r *Result) LocateData(want []byte, unit int, lo, hi uint64) (ps []Piece, kind string, key byte, ok bool) {
	unit = max(unit, 1)
	if r == nil || len(want) < MinLen*unit || hi < lo {
		return nil, "", 0, false
	}
	i := sort.Search(len(r.reads), func(i int) bool { return r.reads[i].at >= lo })
	type win struct {
		off int64
		b   []byte
	}
	var wins []win
	for ; i < len(r.reads) && r.reads[i].at <= hi && len(wins) < maxLocateReads; i++ {
		off := r.reads[i].off
		if slices.ContainsFunc(wins, func(w win) bool { return w.off == off }) {
			continue
		}
		if b := r.window(off); len(b) > 0 {
			wins = append(wins, win{off, b})
		}
	}
	for _, w := range wins {
		at, kind, key, ok := keyed(w.b, want, func(int) bool { return true })
		if ok && (key == 0 || len(want) >= minKeyed*unit) {
			return []Piece{{Off: w.off + int64(at), Len: int64(len(want)), Data: true}}, kind, key, true
		}
	}
	// In parts: the longest head of what is left that some window holds.
	for pos := 0; pos < len(want); {
		if len(ps) >= maxParts {
			return nil, "", 0, false
		}
		best := Piece{}
		for n := len(want) - pos; n >= MinLen*unit && best.Len == 0; n -= unit {
			for _, w := range wins {
				if at := bytes.Index(w.b, want[pos:pos+n]); at >= 0 {
					best = Piece{Off: w.off + int64(at), Len: int64(n), Data: true}
					break
				}
			}
		}
		if best.Len == 0 {
			return nil, "", 0, false
		}
		ps = append(ps, best)
		pos += int(best.Len)
	}
	return ps, KeyXOR, 0, len(ps) > 0
}
