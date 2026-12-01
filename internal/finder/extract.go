// Package finder is the commonality finder: given N
// related samples it returns what most of them share and goodware does
// not, ranked, as rule material for the detection cart.
//
// The work is split in two so a changed selection costs only the samples
// that are new to it. Sample reads one sample once: its strings (strx,
// ASCII and UTF-16LE, 6 characters or more) and the masked n-grams of its
// code (the instruction normalizer's linear pass over each executable
// range, cut at instruction boundaries into windows of 8 to 24 bytes),
// each reduced to a 64-bit hash and where it was first seen. Run then
// counts the hashes and the indexed evidence keys across the members,
// drops what too few of them have and what goodware has (the index's
// prevalence for keys, the chaff filter for strings), scores, collapses
// overlapping items and returns the top rows with a reserve behind them.
// Strings and n-grams are not indexed, so their goodware count is unknown
// until the caller's confirming YARA-X scan of the goodware corpora
// answers through Result.Confirm.
//
// The package is pure: it reads bytes that are mapped read-only and never
// writes to them, runs or emulates nothing, and does no I/O of its own
// (the prevalence lookup and the chaff filter are handed in).
package finder

import (
	"context"
	"hash/maphash"
	"slices"
	"sort"

	"staticbench/internal/buffer"
	"staticbench/internal/code/codesig"
	"staticbench/internal/code/funcmap"
	"staticbench/internal/parsers/obj"
	"staticbench/internal/strx"
)

// Limits of one sample's extraction.
const (
	// MinString and MaxString bound a candidate string, in characters.
	MinString = 6
	MaxString = 1024
	// GramMin and GramMax bound a masked n-gram, in bytes.
	// Two windows start at each instruction: the longest run of whole
	// instructions within GramMax, and the longest within gramShort, so a
	// short shared block between different code is still found.
	GramMin   = 8
	GramMax   = 24
	gramShort = 12
	// MinFixed, MinAtom and minDistinct are what a window needs to be a
	// candidate: fully fixed bytes, a longest run of them (YARA-X takes
	// its atoms from it) and distinct values among them, so padding and
	// windows that are mostly wildcards are not counted.
	MinFixed    = 8
	MinAtom     = 4
	minDistinct = 4
	// MaxCode is how much code of one sample is normalized and MaxScan
	// how much of it is read for strings; Extract.Capped names what was
	// cut.
	MaxCode = 4 << 20
	MaxScan = 256 << 20
	// maxPad is one less than the longest run of one padding byte (int3,
	// nop, zero) a window may hold.
	maxPad = 2
	// maxRanges is the most executable ranges of one sample that are
	// normalized.
	maxRanges = 1024
	// maxFront is the most leading bytes a window may lose to reach its
	// first fixed byte.
	maxFront = 15
)

// shards cut the hash space by its top byte: Run counts each shard on its
// own, in parallel.
const shards = 256

// seed keys every hash of this process. Extracts are never stored, so
// the seed need not outlive it.
var seed = maphash.MakeSeed()

// String flags of a rec.
const (
	fASCII  = 1 << iota // seen as ASCII in the sample
	fWide               // seen as UTF-16LE
	fAtWide             // the occurrence at off is the UTF-16LE one
	// fJunk: every occurrence is bytes that only read as text (junk.go).
	fJunk
)

// rec is one string or n-gram of a sample: its hash and its first
// occurrence.
type rec struct {
	h   uint64
	off uint32 // the first byte (an n-gram: its first fixed byte)
	n   uint16 // length in bytes (a wide string: its encoded length)
	// front is how many bytes an n-gram's window lost before off, back
	// to the instruction it starts at.
	front uint8
	// flags are a string's f* bits; for an n-gram, the bytes its window
	// lost after its last fixed byte, up to the instruction boundary.
	flags uint8
}

// codeMask is the normalizer's mask over one executable range.
type codeMask struct {
	off  int64
	mask []byte
}

// Extract is what Run needs of one sample. It holds no reference to the
// sample's bytes.
type Extract struct {
	Size int64
	Arch string // of the code the n-grams came from; "" when there are none
	// Strings and Grams count the distinct candidates, CodeBytes the
	// code that was normalized.
	Strings, Grams int
	CodeBytes      int64
	// Junk counts the distinct strings that are not text anywhere in the
	// sample: relocation entries and code bytes that read as characters
	// (junk.go). Run does not take them as candidates.
	Junk int
	// Capped names what the limits cut: "strings" (MaxScan), "code"
	// (MaxCode).
	Capped []string

	strs, grams []rec // sorted by hash, one per hash
	sb, gb      [shards + 1]uint32
	code        []codeMask
}

// Sample extracts data's candidates. file is its native parse (nil for a
// buffer that is not an object file: it has strings and no n-grams). A
// memory fault reading a truncated mapping is returned as an error, with
// what was read before it.
func Sample(ctx context.Context, data []byte, file *obj.File) (*Extract, error) {
	x := &Extract{Size: int64(len(data))}
	scan := data
	if len(scan) > MaxScan {
		scan = scan[:MaxScan]
		x.Capped = append(x.Capped, "strings")
	}
	jr := junkRanges(file)
	opts := strx.Options{MinLen: MinString}
	bars := file.StringBars() // as the Strings view's (StrxVersion 6)
	opts.SkipWide, opts.NoWide, opts.WideNUL, opts.NoUTF8 = bars.SkipWide, bars.NoWide, bars.WideNUL, bars.NoUTF8
	err := strx.Extract(ctx, scan, opts, func(b strx.Batch) error {
		for _, s := range b.Strings {
			if len(s.Value) > MaxString {
				continue
			}
			r := rec{h: maphash.String(seed, s.Value), off: uint32(s.Offset), n: uint16(s.Len), flags: fASCII} //nolint:gosec // within MaxScan; at most 2*MaxString
			if s.Kind == strx.Wide {
				r.flags = fWide | fAtWide
			}
			if jr.junk(scan, s.Offset, s.Len, s.Kind == strx.Wide) {
				r.flags |= fJunk
			}
			x.strs = append(x.strs, r)
		}
		return nil
	})
	if err == nil && file != nil && !file.Document() {
		err = buffer.Guard(func() {
			budget := int64(MaxCode)
			if len(file.Slices) > 0 {
				for _, sl := range file.Slices {
					x.addCode(scan, sl, &budget)
				}
			} else {
				x.addCode(scan, file, &budget)
			}
		})
	}
	x.strs, x.sb = uniq(x.strs, true)
	x.grams, x.gb = uniq(x.grams, false)
	x.Strings, x.Grams = len(x.strs), len(x.grams)
	for _, r := range x.strs {
		if r.flags&fJunk != 0 {
			x.Junk++
		}
	}
	return x, err
}

// addCode normalizes f's executable ranges and cuts their windows.
func (x *Extract) addCode(data []byte, f *obj.File, budget *int64) {
	switch f.Arch {
	case "x86", "x86_64", "arm64":
	default:
		return
	}
	n := codesig.Normalizer{Arch: f.Arch, Level: codesig.MaskOperands}
	sp := f.Space()
	for _, r := range funcmap.ExecRanges(f) {
		lo, hi := max(r.Offset, 0), min(r.End(), int64(len(data)))
		// Each byte is normalized once and the ranges stay in file order
		// (ExecRanges sorts them; a fat binary's slices follow one
		// another), so a malformed file whose sections overlap, or that
		// has thousands of them, costs no more than its size.
		if k := len(x.code); k > 0 {
			lo = max(lo, x.code[k-1].off+int64(len(x.code[k-1].mask)))
		}
		if len(x.code) == maxRanges {
			break
		}
		if hi-lo > *budget {
			hi = lo + *budget
			if !slices.Contains(x.Capped, "code") {
				x.Capped = append(x.Capped, "code")
			}
		}
		if hi-lo < GramMin {
			continue
		}
		*budget -= hi - lo
		va, _ := sp.OffsetToVA(lo)
		starts := make([]int32, 0, (hi-lo)/3)
		p, _ := n.LinearInsts(data[lo:hi], va, &starts)
		x.code = append(x.code, codeMask{off: lo, mask: p.Mask})
		x.CodeBytes += hi - lo
		if x.Arch == "" {
			x.Arch = f.Arch
		}
		x.windows(p, starts, lo, f.Arch != "arm64")
	}
}

// windows adds the n-grams of one normalized range that starts at file
// offset base: for each instruction, the run of whole instructions that
// fits in GramMax bytes and the one that fits in gramShort, each trimmed
// to its first and last fully fixed byte.
func (x *Extract) windows(p codesig.Pattern, starts []int32, base int64, x86 bool) {
	total := int32(len(p.Bytes)) //nolint:gosec // at most MaxCode
	bound := func(i int) int32 { // the end of instruction i-1: the start of i
		if i < len(starts) {
			return starts[i]
		}
		return total
	}
	var buf [2 * GramMax]byte
	jl, js := 0, 0
	for i, s := range starts {
		jl, js = max(jl, i+1), max(js, i+1)
		for jl < len(starts) && bound(jl+1)-s <= GramMax {
			jl++
		}
		for js < len(starts) && bound(js+1)-s <= gramShort {
			js++
		}
		next := bound(i + 1)
		lo := s
		for lo < next && p.Mask[lo] != 0xFF {
			lo++
		}
		if lo == next || lo-s > maxFront {
			// Nothing of this instruction is fixed: the window that
			// starts at the next one covers what follows.
			continue
		}
		if b := p.Bytes[lo]; x86 && (b == 0xCC || b == 0x90 || b == 0x00) {
			continue // padding before a function: the window at the function says the same without it
		}
		for pass, j := range [2]int{jl, js} {
			end := bound(j)
			if pass == 1 && j == jl || end-s > GramMax {
				continue
			}
			hi := end
			for hi > lo && p.Mask[hi-1] != 0xFF {
				hi--
			}
			if hi-lo < GramMin || !solid(p.Bytes[lo:hi], p.Mask[lo:hi]) {
				continue
			}
			n := int(hi - lo)
			copy(buf[:n], p.Bytes[lo:hi])
			copy(buf[n:2*n], p.Mask[lo:hi])
			x.grams = append(x.grams, rec{h: maphash.Bytes(seed, buf[:2*n]), off: uint32(base) + uint32(lo), //nolint:gosec // within MaxScan
				n: uint16(n), front: uint8(lo - s), flags: uint8(end - hi)}) //nolint:gosec // n, front and the tail are at most GramMax
		}
	}
}

// solid reports whether a trimmed window is worth counting.
func solid(b, mask []byte) bool {
	fixed, run, best, pad := 0, 0, 0, 0
	var seen [4]uint64
	distinct := 0
	for i, m := range mask {
		if m != 0xFF {
			run, pad = 0, 0
			continue
		}
		fixed++
		run++
		best = max(best, run)
		// Padding between functions (int3, nop, zero): a window across
		// it describes the linker's alignment, not the code.
		if v := b[i]; (v == 0xCC || v == 0x90 || v == 0x00) && i > 0 && b[i-1] == v && mask[i-1] == 0xFF {
			if pad++; pad >= maxPad {
				return false
			}
		} else {
			pad = 0
		}
		if v := b[i]; seen[v>>6]&(1<<(v&63)) == 0 {
			seen[v>>6] |= 1 << (v & 63)
			distinct++
		}
	}
	return fixed >= MinFixed && best >= MinAtom && distinct >= minDistinct
}

// uniq sorts recs by hash and keeps the first occurrence of each (the
// lowest offset: recs arrive in offset order and the sort is stable). A
// string's ASCII and wide flags are those of all its occurrences; one
// that is junk where it is first seen and text later is kept where it is
// text, so fJunk stays only on a string that is junk everywhere. It also
// returns where each shard starts.
func uniq(recs []rec, strs bool) ([]rec, [shards + 1]uint32) {
	var b [shards + 1]uint32
	if len(recs) == 0 {
		return nil, b
	}
	sortRecs(recs)
	out := recs[:1]
	for _, r := range recs[1:] {
		last := &out[len(out)-1]
		if r.h == last.h {
			if strs {
				if last.flags&fJunk != 0 && r.flags&fJunk == 0 {
					last.off, last.n = r.off, r.n
					last.flags = last.flags&^(fJunk|fAtWide) | r.flags&fAtWide
				}
				last.flags |= r.flags &^ (fAtWide | fJunk)
			}
			continue
		}
		out = append(out, r)
	}
	out = slices.Clip(out)
	for s := 1; s <= shards; s++ {
		b[s] = uint32(sort.Search(len(out), func(i int) bool { return out[i].h>>56 >= uint64(s) })) //nolint:gosec // a slice index
	}
	return out, b
}

// sortRecs is a stable sort by hash: an LSD radix sort over 16-bit
// digits, which is what makes a megabyte of code's windows cheap to
// order.
func sortRecs(recs []rec) {
	if len(recs) < 1<<12 {
		slices.SortStableFunc(recs, func(a, b rec) int {
			switch {
			case a.h < b.h:
				return -1
			case a.h > b.h:
				return 1
			}
			return 0
		})
		return
	}
	tmp := make([]rec, len(recs))
	src, dst := recs, tmp
	count := make([]uint32, 1<<16)
	for shift := uint(0); shift < 64; shift += 16 {
		clear(count)
		for i := range src {
			count[uint16(src[i].h>>shift)]++ //nolint:gosec // one 16-bit digit
		}
		sum := uint32(0)
		for i, c := range count {
			count[i] = sum
			sum += c
		}
		for i := range src {
			d := uint16(src[i].h >> shift) //nolint:gosec // one 16-bit digit
			dst[count[d]] = src[i]
			count[d]++
		}
		src, dst = dst, src
	}
	// Four passes: the sorted recs are back in recs.
}

// find is the rec with hash h among recs (sorted by hash, cut by bounds).
func find(recs []rec, bounds *[shards + 1]uint32, h uint64) (rec, bool) {
	s := h >> 56
	part := recs[bounds[s]:bounds[s+1]]
	i := sort.Search(len(part), func(i int) bool { return part[i].h >= h })
	if i < len(part) && part[i].h == h {
		return part[i], true
	}
	return rec{}, false
}

// maskAt is the normalizer's mask over [off, off+n) of the sample, or nil
// when that is not inside one normalized range.
func (x *Extract) maskAt(off int64, n int) []byte {
	// The ranges are in file order and do not overlap: the last one that
	// starts at or before off is the only one that can hold it.
	i := sort.Search(len(x.code), func(i int) bool { return x.code[i].off > off }) - 1
	if i < 0 {
		return nil
	}
	if c := x.code[i]; off+int64(n) <= c.off+int64(len(c.mask)) {
		return c.mask[off-c.off : off-c.off+int64(n)]
	}
	return nil
}
