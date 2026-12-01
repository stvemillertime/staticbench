package chaff

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"io"
	"math"
	"math/bits"
	"os"
	"sync/atomic"

	"github.com/FastFilter/xorfilter"
)

// A fuse section is 2^b BinaryFuse8 sub-filters, one per value of the
// key's top b bits, so a build only ever holds one shard's keys and the
// filter's construction buffers for them (one filter over
// 155 M keys needed ~5 GB to build). Keys are fmix64-mixed, so shards are
// even. b grows with the key count until a shard would hold fewer than
// minShardKeys keys, up to maxFuseBits; below 2×minShardKeys keys there is
// a single sub-filter. Layout, little-endian:
//
//	bits u32 | reserved u32 | offsets: 2^bits+1 × u64, relative to the
//	section start; sub-filter i spans [off[i], off[i+1]), empty when the
//	shard has no keys | sub-filters
//
// A sub-filter is stored as its parameters and then its fingerprints, so a
// reader uses it in place from the mapping:
//
//	seed u64 | segment length u32 | length mask u32 | segment count u32 |
//	count×length u32 | fingerprint count u64 | fingerprints
//
// An empty tier (no keys) has an empty section.
const (
	fuseHeader   = 32 // one sub-filter's parameters
	maxFuseBits  = 8
	minShardKeys = 1 << 16
)

// fuseBits is the shard bits for n keys.
func fuseBits(n uint64) int {
	b := 0
	for b < maxFuseBits && n>>(b+1) >= minShardKeys {
		b++
	}
	return b
}

func fuseTableSize(b int) uint64 { return 8 + (uint64(1)<<b+1)*8 }

func fuseShard(key uint64, b uint) int {
	if b == 0 {
		return 0
	}
	return int(key >> (64 - b)) //nolint:gosec // b ≤ maxFuseBits, so < 256
}

// fuseWriter builds a sharded fuse section from keys added in increasing
// order. Sub-filters go to a temporary file beside the output as each
// shard completes; finish writes the offset table and copies them.
type fuseWriter struct {
	bits    int
	tmp     *os.File
	w       *bufio.Writer
	off     []uint64 // sub-filter start, relative to the first sub-filter
	shard   int      // shard being collected
	keys    []uint64 // its keys
	written uint64
	n       uint64
	last    uint64
	b       xorfilter.BinaryFuseBuilder
	err     error
}

// newFuseWriter starts a section expected to hold about n keys (n only
// picks the shard count). The temporary file goes in dir.
func newFuseWriter(dir string, n uint64) (*fuseWriter, error) {
	f, err := os.CreateTemp(dir, ".fuse-*")
	if err != nil {
		return nil, err
	}
	b := fuseBits(n)
	return &fuseWriter{bits: b, tmp: f, w: bufio.NewWriterSize(f, 1<<20), off: make([]uint64, 1<<b+1)}, nil
}

func (f *fuseWriter) add(key uint64) {
	if f.err != nil {
		return
	}
	if f.n > 0 && key <= f.last {
		f.err = fmt.Errorf("chaff: fuse keys out of order (%#x after %#x)", key, f.last)
		return
	}
	f.n++
	f.last = key
	if s := fuseShard(key, uint(f.bits)); s != f.shard { //nolint:gosec // bits ≤ 8
		f.flush()
		for f.shard < s {
			f.shard++
			f.off[f.shard] = f.written
		}
	}
	f.keys = append(f.keys, key)
}

// flush writes the current shard's sub-filter.
func (f *fuseWriter) flush() {
	if f.err != nil || len(f.keys) == 0 {
		return
	}
	if len(f.keys) > math.MaxUint32 {
		f.err = fmt.Errorf("chaff: %d keys in one fuse shard, at most %d", len(f.keys), uint64(math.MaxUint32))
		return
	}
	var n uint64
	n, f.err = writeSubFuse(f.w, &f.b, f.keys)
	f.written += n
	f.keys = f.keys[:0]
}

// finish completes the section, writes it to w and returns its length.
// The temporary file is removed either way.
func (f *fuseWriter) finish(w io.Writer) (uint64, error) {
	defer f.abort()
	f.flush()
	for f.shard < len(f.off)-1 {
		f.shard++
		f.off[f.shard] = f.written
	}
	if f.err != nil {
		return 0, f.err
	}
	if f.n == 0 {
		return 0, nil
	}
	if err := f.w.Flush(); err != nil {
		return 0, err
	}
	table := fuseTableSize(f.bits)
	le := binary.LittleEndian
	hdr := make([]byte, 0, table)
	hdr = le.AppendUint32(hdr, uint32(f.bits)) //nolint:gosec // ≤ 8
	hdr = le.AppendUint32(hdr, 0)
	for _, o := range f.off {
		hdr = le.AppendUint64(hdr, table+o)
	}
	if _, err := w.Write(hdr); err != nil {
		return 0, err
	}
	if _, err := f.tmp.Seek(0, io.SeekStart); err != nil {
		return 0, err
	}
	if _, err := io.Copy(w, bufio.NewReaderSize(f.tmp, 1<<20)); err != nil {
		return 0, err
	}
	return table + f.written, nil
}

func (f *fuseWriter) abort() {
	if f.tmp != nil {
		_ = f.tmp.Close()
		_ = os.Remove(f.tmp.Name())
		f.tmp = nil
	}
}

// writeSubFuse builds one BinaryFuse8 over keys (distinct, non-empty) and
// writes it, returning its length.
func writeSubFuse(w io.Writer, b *xorfilter.BinaryFuseBuilder, keys []uint64) (uint64, error) {
	f, err := xorfilter.BuildBinaryFuse[uint8](b, keys)
	if err != nil {
		return 0, fmt.Errorf("chaff: fuse filter: %w", err)
	}
	le := binary.LittleEndian
	var fh [fuseHeader]byte
	le.PutUint64(fh[0:], f.Seed)
	le.PutUint32(fh[8:], f.SegmentLength)
	le.PutUint32(fh[12:], f.SegmentLengthMask)
	le.PutUint32(fh[16:], f.SegmentCount)
	le.PutUint32(fh[20:], f.SegmentCountLength)
	le.PutUint64(fh[24:], uint64(len(f.Fingerprints)))
	if _, err := w.Write(fh[:]); err != nil {
		return 0, err
	}
	if _, err := w.Write(f.Fingerprints); err != nil {
		return 0, err
	}
	return fuseHeader + uint64(len(f.Fingerprints)), nil
}

// subFuseBytes estimates one sub-filter for n keys, following xorfilter
// v0.5.1's sizing (arity 3, capacity n×max(1.125, 0.875 + 0.25·ln 10⁶/ln
// n), rounded up to whole segments plus two).
func subFuseBytes(n uint64) uint64 {
	if n == 0 {
		return 0
	}
	segLen := uint64(1) << int(math.Floor(math.Log(float64(n))/math.Log(3.33)+2.25))
	segLen = min(segLen, 262144)
	capacity := uint64(0)
	if n > 1 {
		factor := math.Max(1.125, 0.875+0.25*math.Log(1000000)/math.Log(float64(n)))
		capacity = uint64(math.Round(float64(n) * factor))
	}
	segs := max((capacity+segLen-1)/segLen, 3)
	return fuseHeader + segs*segLen
}

// fuseBytes estimates the section fuseWriter produces for n keys, taking
// the shards as even (the keys are mixed). The budget fitting uses it to
// pick a min-df before building, then checks the real size.
func fuseBytes(n uint64) uint64 {
	if n == 0 {
		return 0
	}
	b := fuseBits(n)
	shards := uint64(1) << b
	per, extra := n/shards, n%shards
	return fuseTableSize(b) + extra*subFuseBytes(per+1) + (shards-extra)*subFuseBytes(per)
}

// fuseSet is a parsed fuse section. Only its shard table is read when it
// is opened; each shard's header is checked, and its sub-filter built,
// the first time a lookup lands on it. A real build has up
// to 256 shards in each of three files, scattered across 590 MB, so
// checking them all at open faulted in one page each: 113 ms on a build
// whose pages were not in memory, in front of the first frame.
type fuseSet struct {
	bits uint
	b    []byte
	off  []uint64 // 2^bits+1 offsets into b; shard i is [off[i], off[i+1])
	subs []atomic.Pointer[fuseShardState]
}

// fuseShardState is one shard once a lookup has checked it: its
// sub-filter, or why its header is corrupt.
type fuseShardState struct {
	sub *xorfilter.BinaryFuse8
	err error
}

// Contains reports whether key is (probably, ~0.4% false positives) in
// the set. A shard whose header turns out corrupt is an error, and every
// later lookup on it is the same error.
func (f *fuseSet) Contains(key uint64) (bool, error) {
	i := fuseShard(key, f.bits)
	st := f.subs[i].Load()
	if st == nil {
		lo, hi := f.off[i], f.off[i+1]
		st = &fuseShardState{}
		if hi > lo {
			st.sub, st.err = parseSubFuse(f.b[lo:hi])
		}
		// Two first lookups build the same state; either one is kept.
		if !f.subs[i].CompareAndSwap(nil, st) {
			st = f.subs[i].Load()
		}
	}
	if st.err != nil {
		return false, st.err
	}
	return st.sub != nil && st.sub.Contains(key), nil
}

// check builds every shard's sub-filter now, as a lookup would: the
// first corrupt header is the error. Opening does not call it; tests and
// a build's own verification do.
func (f *fuseSet) check() error {
	for i := range f.subs {
		// Any key whose top bits are i lands on shard i.
		key := uint64(i) << (64 - f.bits)
		if f.bits == 0 {
			key = 0
		}
		if _, err := f.Contains(key); err != nil {
			return err
		}
	}
	return nil
}

// parseFuse validates a fuse section's shard table for nkeys keys; the
// shards' own headers are checked by their first lookup (fuseSet). It
// returns nil for an empty tier.
func parseFuse(b []byte, nkeys uint64) (*fuseSet, error) {
	if nkeys == 0 {
		if len(b) != 0 {
			return nil, corrupt("fuse section in an empty file")
		}
		return nil, nil
	}
	if len(b) < 8 {
		return nil, corrupt("fuse section is %d bytes", len(b))
	}
	le := binary.LittleEndian
	nb := le.Uint32(b)
	if nb > maxFuseBits {
		return nil, corrupt("fuse shard bits %d", nb)
	}
	table := fuseTableSize(int(nb))
	size := uint64(len(b))
	if table > size {
		return nil, corrupt("fuse table of %d bytes in a %d-byte section", table, size)
	}
	n := 1 << nb
	f := &fuseSet{bits: uint(nb), b: b, off: make([]uint64, n+1), subs: make([]atomic.Pointer[fuseShardState], n)}
	prev := le.Uint64(b[8:])
	if prev != table {
		return nil, corrupt("fuse sub-filters start at %d, after a %d-byte table", prev, table)
	}
	f.off[0] = prev
	found := false
	for i := range n {
		next := le.Uint64(b[8+8*(i+1):])
		if next < prev || next > size {
			return nil, corrupt("fuse shard %d spans [%d, %d) of %d bytes", i, prev, next, size)
		}
		if next > prev {
			if next-prev < fuseHeader {
				return nil, corrupt("fuse sub-filter is %d bytes", next-prev)
			}
			found = true
		}
		f.off[i+1] = next
		prev = next
	}
	if prev != size {
		return nil, corrupt("fuse section has %d trailing bytes", size-prev)
	}
	if !found {
		return nil, corrupt("fuse section with %d keys has no filters", nkeys)
	}
	return f, nil
}

// parseSubFuse rebuilds one BinaryFuse8 over the mapped fingerprints. Its
// Contains reads Fingerprints[h0..h2] with h0 < count×length and h1, h2 in
// the next two segments, so the fingerprints must cover count+2 segments
// of a power-of-two length.
func parseSubFuse(b []byte) (*xorfilter.BinaryFuse8, error) {
	if len(b) < fuseHeader {
		return nil, corrupt("fuse sub-filter is %d bytes", len(b))
	}
	le := binary.LittleEndian
	f := &xorfilter.BinaryFuse8{
		Seed:               le.Uint64(b[0:]),
		SegmentLength:      le.Uint32(b[8:]),
		SegmentLengthMask:  le.Uint32(b[12:]),
		SegmentCount:       le.Uint32(b[16:]),
		SegmentCountLength: le.Uint32(b[20:]),
	}
	nfp := le.Uint64(b[24:])
	sl, sc := uint64(f.SegmentLength), uint64(f.SegmentCount)
	switch {
	case sl == 0 || bits.OnesCount64(sl) != 1 || f.SegmentLengthMask != f.SegmentLength-1:
		return nil, corrupt("fuse segment length %d mask %#x", sl, f.SegmentLengthMask)
	case sc == 0 || sc*sl != uint64(f.SegmentCountLength):
		return nil, corrupt("fuse segments %d × %d ≠ %d", sc, sl, f.SegmentCountLength)
	case nfp != uint64(len(b)-fuseHeader) || nfp < (sc+2)*sl: //nolint:gosec // len(b) ≥ fuseHeader, checked above
		return nil, corrupt("fuse has %d fingerprints for %d segments of %d", nfp, sc, sl)
	}
	f.Fingerprints = b[fuseHeader:]
	return f, nil
}
