package stackstr

import (
	"bytes"
	"cmp"
	"slices"

	"staticbench/internal/code"
)

// Piece is one file range that holds part of a built string: the
// instructions whose immediates are its bytes, or (Data) the bytes
// themselves, where an SSE load or a copy took them from the file's data.
type Piece struct {
	Off, Len int64
	Data     bool
}

// pieces adds the file ranges that hold Bytes[lo:hi] to out: one over
// the instructions of the stores that wrote them, and one for each data
// store's bytes. stores is how many stores wrote them, data whether one
// of them stored the file's data.
func (f *Frame) pieces(lo, hi int, out []Piece) (_ []Piece, stores int, data bool) {
	type cut struct{ lo, hi int64 }
	var seen []uint16
	cuts := map[uint16]cut{}
	off, end := int64(-1), int64(0)
	for i := max(lo, 0); i < hi && i < len(f.store); i++ {
		x := f.store[i]
		r := f.ranges[x]
		if !slices.Contains(seen, x) {
			seen = append(seen, x)
		}
		if off < 0 || r.off < off {
			off = r.off
		}
		end = max(end, r.end)
		if r.data {
			j := f.Disp + int64(i) - r.disp
			c, ok := cuts[x]
			if !ok {
				c = cut{j, j}
			}
			cuts[x] = cut{min(c.lo, j), max(c.hi, j)}
		}
	}
	if off < 0 {
		return out, 0, false
	}
	for _, x := range seen {
		if c, ok := cuts[x]; ok {
			out = append(out, Piece{Off: f.ranges[x].src + c.lo, Len: c.hi - c.lo + 1, Data: true})
		}
	}
	out = append(out, Piece{Off: off, Len: end - off})
	return out, len(seen), len(cuts) > 0
}

// tidy sorts pieces, the data first and each kind by offset, and joins
// those that touch.
func tidy(ps []Piece) []Piece {
	slices.SortFunc(ps, func(a, b Piece) int {
		if a.Data != b.Data {
			if a.Data {
				return -1
			}
			return 1
		}
		return cmp.Compare(a.Off, b.Off)
	})
	out := ps[:0]
	for _, p := range ps {
		if n := len(out); n > 0 && out[n-1].Data == p.Data && p.Off <= out[n-1].Off+out[n-1].Len {
			out[n-1].Len = max(out[n-1].Len, p.Off+p.Len-out[n-1].Off)
			continue
		}
		out = append(out, p)
	}
	return out
}

// cell is one byte of a function's frame: the frame that wrote it last
// and where in it.
type cell struct {
	f   int // index into Result.Frames
	pos int
}

// image is the frames fs (indexes, in file order) off one base register
// replayed into one stretch of stack per run of adjacent displacements:
// what a function wrote, however many runs it took. A later store wins.
func (r *Result) image(fs []int, base int) [][]cell {
	at := map[int64]cell{}
	for _, i := range fs {
		f := &r.Frames[i]
		if f.Base != base {
			continue
		}
		for p := range f.Bytes {
			at[f.Disp+int64(p)] = cell{i, p}
		}
	}
	disps := make([]int64, 0, len(at))
	for d := range at {
		disps = append(disps, d)
	}
	slices.Sort(disps)
	var out [][]cell
	for i := 0; i < len(disps); {
		j := i + 1
		for j < len(disps) && disps[j] == disps[j-1]+1 {
			j++
		}
		seg := make([]cell, j-i)
		for k := i; k < j; k++ {
			seg[k-i] = at[disps[k]]
		}
		out = append(out, seg)
		i = j
	}
	return out
}

// cellPieces are the file ranges that hold cells: each frame's own.
func (r *Result) cellPieces(cells []cell) (ps []Piece, stores int, data bool) {
	for i := 0; i < len(cells); {
		j := i
		lo, hi := cells[i].pos, cells[i].pos
		for j < len(cells) && cells[j].f == cells[i].f {
			lo, hi = min(lo, cells[j].pos), max(hi, cells[j].pos)
			j++
		}
		var n int
		var d bool
		ps, n, d = r.Frames[cells[i].f].pieces(lo, hi+1, ps)
		stores += n
		data = data || d
		i = j
	}
	return tidy(ps), stores, data
}

// Keys a string's bytes are tried under by Locate.
const (
	KeyXOR = "xor"
	KeyAdd = "add" // each byte plus the key, mod 256
)

// keyed looks for want in hay as it is, then under a one-byte XOR key,
// then with a one-byte key added, and returns the first place yes
// accepts. A key is found in one pass, not 255: under XOR the XOR of
// each two neighbouring bytes is the plaintext's, and under add their
// difference is (Locate runs for every string FLOSS built).
func keyed(hay, want []byte, yes func(at int) bool) (at int, kind string, key byte, ok bool) {
	if len(want) < 2 || len(hay) < len(want) {
		return 0, "", 0, false
	}
	each := func(h, w []byte, keyAt func(i int) (byte, bool)) (int, byte, bool) {
		for from := 0; from+len(w) <= len(h); {
			i := bytes.Index(h[from:], w)
			if i < 0 {
				break
			}
			if k, ok := keyAt(from + i); ok && yes(from+i) {
				return from + i, k, true
			}
			from += i + 1
		}
		return 0, 0, false
	}
	if at, _, ok := each(hay, want, func(int) (byte, bool) { return 0, true }); ok {
		return at, KeyXOR, 0, true
	}
	delta := func(b []byte, f func(a, b byte) byte) []byte {
		out := make([]byte, len(b)-1)
		for i := range out {
			out[i] = f(b[i], b[i+1])
		}
		return out
	}
	xor := func(a, b byte) byte { return a ^ b }
	sub := func(a, b byte) byte { return b - a }
	if at, k, ok := each(delta(hay, xor), delta(want, xor), func(i int) (byte, bool) { k := hay[i] ^ want[0]; return k, k != 0 }); ok {
		return at, KeyXOR, k, true
	}
	if at, k, ok := each(delta(hay, sub), delta(want, sub), func(i int) (byte, bool) { k := hay[i] - want[0]; return k, k != 0 }); ok {
		return at, KeyAdd, k, true
	}
	return 0, "", 0, false
}

// Locate finds want, as built on the stack under a one-byte key, in
// the frames whose run starts in [lo, hi] (a function's start and the
// instruction a decoder's output was seen at): the bytes XORed with a
// key, or with a key added. Each frame is tried, then all of them as
// one image of the function's stack, so a string that two runs built
// (other instructions between its stores) or whose head an SSE register
// brought from the file's data is found too. It returns the file ranges
// that hold the bytes, the key's kind and value (xor 0 is the bytes as
// they are), and whether they were found. want shorter than MinLen
// bytes, or written by fewer than MinStores immediate stores, is not
// looked for: it would match by chance.
func (r *Result) Locate(want []byte, lo, hi uint64) (ps []Piece, kind string, key byte, ok bool) {
	if len(want) < MinLen {
		return nil, "", 0, false
	}
	var fs []int
	var bases []int
	for i := range r.Frames {
		f := &r.Frames[i]
		if !f.HasVA || f.VA < lo || f.VA > hi {
			continue
		}
		if f.small {
			fs = append(fs, i) // part of the image, never looked in alone
			continue
		}
		if len(fs) >= maxLocate {
			break
		}
		fs = append(fs, i)
		if !slices.Contains(bases, f.Base) {
			bases = append(bases, f.Base)
		}
	}
	for _, i := range fs {
		f := &r.Frames[i]
		if f.small {
			continue
		}
		at, kind, key, ok := keyed(f.Bytes, want, func(at int) bool {
			_, n, data := f.pieces(at, at+len(want), nil)
			return n >= MinStores || data
		})
		if ok {
			ps, _, _ = f.pieces(at, at+len(want), nil)
			return tidy(ps), kind, key, true
		}
	}
	if len(fs) < 2 {
		return nil, "", 0, false
	}
	for _, base := range bases {
		for _, seg := range r.image(fs, base) {
			for _, alt := range []bool{false, true} {
				hay, any := r.bytesOf(seg, alt)
				if alt && !any {
					continue
				}
				at, kind, key, ok := keyed(hay, want, func(at int) bool {
					_, n, data := r.cellPieces(seg[at : at+len(want)])
					return n >= MinStores || data
				})
				if ok {
					ps, _, _ = r.cellPieces(seg[at : at+len(want)])
					return ps, kind, key, true
				}
			}
		}
	}
	return nil, "", 0, false
}

// bytesOf is a stretch of an image as bytes: the file's (alt false), or
// what the stack held after the XORs of the data stores (alt true; any
// is whether that differs).
func (r *Result) bytesOf(seg []cell, alt bool) (b []byte, any bool) {
	b = make([]byte, len(seg))
	for i, c := range seg {
		f := &r.Frames[c.f]
		b[i] = f.Bytes[c.pos]
		if alt && f.alt != nil {
			b[i] = f.alt[c.pos]
			any = true
		}
	}
	return b, any
}

// joinGap is how far apart two runs may start and still be taken for
// one function's, when no function map says.
const joinGap = 1024

// join reads the strings that only a function's runs together hold, in
// the frames kept since first: one whose head an SSE register brought
// from the file's data and XORed (xmm.go), its tail in immediate stores
// of another run. The function's frames are replayed into one image,
// and the image is read as the stack held it after the stores, and under
// each one-byte mask the XORs used (a tail a loop decodes later is
// stored under the same key as the head's data). Of two readings of the
// same bytes the one that ends in a NUL is kept. Only a string that holds
// XORed data is new here: a plain copy of the file's data is a static
// string, and a run's own strings are emit's.
func (r *Result) join(first int, va func(int64) (uint64, bool), m *code.Model) {
	keep := first // the small frames of a function with no XORed data go
	defer func() {
		clear(r.Frames[keep:])
		r.Frames = r.Frames[:keep]
	}()
	for i := first; i < len(r.Frames); {
		j := i + 1
		for j < len(r.Frames) && sameFunc(&r.Frames[j-1], &r.Frames[j]) {
			j++
		}
		var fs, bases []int
		var keys []byte
		xored := false
		for k := i; k < j; k++ {
			f := &r.Frames[k]
			fs = append(fs, k)
			if !slices.Contains(bases, f.Base) {
				bases = append(bases, f.Base)
			}
			xored = xored || f.alt != nil
			for _, key := range f.keys {
				if !slices.Contains(keys, key) {
					keys = append(keys, key)
				}
			}
		}
		if xored && len(r.Strings) < MaxStrings {
			for _, base := range bases {
				for _, seg := range r.image(fs, base) {
					r.joinSeg(seg, keys, va, m)
				}
			}
		}
		for k := i; k < j; k++ {
			if f := &r.Frames[k]; xored || !f.small {
				r.Frames[keep] = *f
				keep++
			} else {
				r.small--
			}
		}
		i = j
	}
}

func sameFunc(a, b *Frame) bool {
	if a.hasFn || b.hasFn {
		return a.hasFn && b.hasFn && a.fn == b.fn
	}
	return b.off-a.off <= joinGap
}

// reading is one text read from an image under one view of its bytes.
type reading struct {
	text
	key   byte
	held  bool // read as the stack held it, not under a key
	score int
}

func (r *Result) joinSeg(seg []cell, keys []byte, va func(int64) (uint64, bool), m *code.Model) {
	isXored := func(c cell) bool {
		f := &r.Frames[c.f]
		return f.ranges[f.store[c.pos]].xored
	}
	var got []reading
	read := func(b []byte, key byte, held bool, score int) {
		for _, t := range texts(b) {
			if !slices.ContainsFunc(seg[t.lo:t.hi], isXored) {
				continue
			}
			sc := score
			if t.hi < len(b) && b[t.hi] == 0 {
				sc += 2 // NUL-terminated: the view the program reads it under
			}
			got = append(got, reading{t, key, held, sc})
		}
	}
	raw, _ := r.bytesOf(seg, false)
	for _, k := range keys {
		b := make([]byte, len(raw))
		for i, c := range raw {
			b[i] = c ^ k
		}
		read(b, k, false, 0)
	}
	held, _ := r.bytesOf(seg, true)
	read(held, 0, true, 1)
	slices.SortStableFunc(got, func(a, b reading) int { return cmp.Compare(b.score, a.score) })
	var kept []reading
	for _, g := range got {
		if slices.ContainsFunc(kept, func(k reading) bool { return g.lo < k.hi && k.lo < g.hi }) {
			continue
		}
		kept = append(kept, g)
		ps, stores, _ := r.cellPieces(seg[g.lo:g.hi])
		out := String{Text: g.text.text, Enc: g.enc, Stores: stores, Parts: ps, Key: g.key}
		if g.held {
			out.Key, out.DataKey = r.heldKey(seg[g.lo:g.hi])
		}
		for _, p := range ps {
			if !p.Data { // the first of its instructions
				out.Off, out.Len = p.Off, p.Len
				break
			}
		}
		if v, ok := va(out.Off); ok {
			out.VA = v
			if fn, ok := m.FuncAt(v); ok {
				out.Func, out.HasFunc = fn.Start, true
			}
		}
		r.Strings = append(r.Strings, out)
		if len(r.Strings) >= MaxStrings {
			return
		}
	}
}

// heldKey is the key of a string read as the stack held it: all, when
// every byte of it is data XORed with one mask (its file bytes are all
// under that key), or data, when only its data parts are.
func (r *Result) heldKey(cells []cell) (all, data byte) {
	whole := true
	var key byte
	for _, c := range cells {
		f := &r.Frames[c.f]
		rg := f.ranges[f.store[c.pos]]
		switch {
		case !rg.xored:
			whole = false
		case !rg.keyed || key != 0 && rg.key != key:
			return 0, 0
		default:
			key = rg.key
		}
	}
	if whole {
		return key, 0
	}
	return 0, key
}
