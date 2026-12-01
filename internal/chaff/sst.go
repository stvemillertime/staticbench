package chaff

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"path/filepath"
	"slices"
	"sync/atomic"

	"staticbench/internal/buffer"
	"staticbench/internal/fsutil"
)

// strings.sst layout, all little-endian:
//
//	header   96 bytes (below), CRC-32 over its first 88 bytes
//	data     nkeys entries of 20 bytes, sorted by key:
//	           key u64 | os mask u64 | goodware file count u32
//	index    the first key of every block of blockEntries entries (u64 each)
//	fuse     the sharded BinaryFuse8 section over every key (fuse.go)
//	os       OS directory names, bit i = name i: count u32, then per name
//	         a u16 length and the bytes
//
// Fixed-size entries let the reader binary-search the mapped file in place;
// the block index keeps that search to one data page, and the fuse filter
// answers most misses without touching the data at all.
const (
	sstMagic     = "SBCHSST1"
	sstVersion   = 2 // 2: sharded fuse section
	headerSize   = 96
	entrySize    = 20
	blockEntries = 256
	// MaxOS is how many OS directories the bitmask names. With more, the
	// first MaxOS-1 (in name order) keep their bits and the rest share the
	// last one, named OtherOS.
	MaxOS   = 64
	OtherOS = "(other)"
	maxName = 255
)

// ErrCorrupt reports a chaff file that fails validation.
var ErrCorrupt = errors.New("chaff: corrupt file")

func corrupt(format string, args ...any) error {
	return fmt.Errorf("%w: "+format, append([]any{ErrCorrupt}, args...)...)
}

type header struct {
	nkeys, files                                      uint64
	blockEntries, nOS                                 uint32
	dataOff, indexOff, fuseOff, fuseLen, osOff, osLen uint64
}

func (h *header) marshal() []byte {
	b := make([]byte, headerSize)
	copy(b, sstMagic)
	le := binary.LittleEndian
	le.PutUint32(b[8:], sstVersion)
	le.PutUint32(b[12:], KeyVersion)
	le.PutUint64(b[16:], h.nkeys)
	le.PutUint64(b[24:], h.files)
	le.PutUint32(b[32:], h.blockEntries)
	le.PutUint32(b[36:], h.nOS)
	le.PutUint64(b[40:], h.dataOff)
	le.PutUint64(b[48:], h.indexOff)
	le.PutUint64(b[56:], h.fuseOff)
	le.PutUint64(b[64:], h.fuseLen)
	le.PutUint64(b[72:], h.osOff)
	le.PutUint64(b[80:], h.osLen)
	le.PutUint32(b[88:], crc32.ChecksumIEEE(b[:88]))
	return b
}

// --- writer ---

// sstWriter streams entries in key order to a temporary file and finishes
// it with the index, fuse filter, OS table and header, then renames it into
// place.
type sstWriter struct {
	f     *fsutil.File
	w     *bufio.Writer
	path  string
	fuse  *fuseWriter // built shard by shard as keys arrive
	n     uint64
	index []uint64
	last  uint64
	err   error
}

// newSSTWriter starts a strings.sst at path for about nkeys keys (the
// count only sizes the fuse shards).
func newSSTWriter(path string, nkeys uint64) (*sstWriter, error) {
	fw, err := newFuseWriter(filepath.Dir(path), nkeys)
	if err != nil {
		return nil, err
	}
	f, err := fsutil.Create(path, 0o600)
	if err != nil {
		fw.abort()
		return nil, err
	}
	w := &sstWriter{f: f, w: bufio.NewWriterSize(f, 1<<20), path: path, fuse: fw}
	_, w.err = w.w.Write(make([]byte, headerSize))
	return w, nil
}

// add appends one entry. Keys must arrive strictly increasing.
func (w *sstWriter) add(key, mask uint64, count uint32) {
	if w.err != nil {
		return
	}
	if w.n > 0 && key <= w.last {
		w.err = fmt.Errorf("chaff: keys out of order (%#x after %#x)", key, w.last)
		return
	}
	if w.n%blockEntries == 0 {
		w.index = append(w.index, key)
	}
	w.n++
	w.fuse.add(key)
	w.last = key
	var e [entrySize]byte
	binary.LittleEndian.PutUint64(e[0:], key)
	binary.LittleEndian.PutUint64(e[8:], mask)
	binary.LittleEndian.PutUint32(e[16:], count)
	_, w.err = w.w.Write(e[:])
}

func (w *sstWriter) abort() {
	w.fuse.abort()
	w.f.Abort()
}

// finish writes the trailing sections and the header and renames the file
// into place.
func (w *sstWriter) finish(files uint64, osNames []string) (err error) {
	defer func() {
		if err != nil {
			w.abort()
		}
	}()
	if w.err != nil {
		return w.err
	}
	n := w.n
	h := header{nkeys: n, files: files, blockEntries: blockEntries, nOS: uint32(len(osNames)), dataOff: headerSize} //nolint:gosec // ≤ MaxOS
	h.indexOff = h.dataOff + n*entrySize
	le := binary.LittleEndian
	for _, k := range w.index {
		_, _ = w.w.Write(le.AppendUint64(nil, k)) // bufio keeps the first error; Flush reports it
	}
	h.fuseOff = h.indexOff + uint64(len(w.index))*8
	if h.fuseLen, err = w.fuse.finish(w.w); err != nil {
		return err
	}
	h.osOff = h.fuseOff + h.fuseLen
	osTab := le.AppendUint32(nil, uint32(len(osNames))) //nolint:gosec // ≤ MaxOS
	for _, name := range osNames {
		if len(name) > maxName {
			name = name[:maxName]
		}
		osTab = le.AppendUint16(osTab, uint16(len(name))) //nolint:gosec // ≤ maxName
		osTab = append(osTab, name...)
	}
	_, _ = w.w.Write(osTab) // Flush reports any error
	h.osLen = uint64(len(osTab))
	if err := w.w.Flush(); err != nil {
		return err
	}
	if _, err := w.f.WriteAt(h.marshal(), 0); err != nil {
		return err
	}
	return w.f.Commit()
}

// --- reader ---

// Exact is a mapped strings.sst. Lookups are safe from any goroutine.
type Exact struct {
	data    []byte
	closeFn func() error
	h       header
	entries []byte // the data section
	index   []byte
	fuse    *fuseSet
	os      []string
	fault   atomic.Pointer[error]
}

// OpenExact maps and validates a strings.sst. Validation reads only the
// header, index bounds, fuse parameters and OS table, so opening a large
// file is O(1) in its size.
func OpenExact(path string) (*Exact, error) {
	data, closeFn, err := buffer.Map(path)
	if err != nil {
		return nil, err
	}
	var e *Exact
	gerr := buffer.Guard(func() { e, err = parseExact(data) })
	if err == nil {
		err = gerr
	}
	if err != nil {
		_ = closeFn()
		return nil, err
	}
	e.closeFn = closeFn
	return e, nil
}

// parseExact validates data as a strings.sst. Every offset is checked
// before use, so no input can make it, or a later lookup, index out of
// range.
func parseExact(data []byte) (*Exact, error) {
	if len(data) < headerSize {
		return nil, corrupt("%d bytes, shorter than the header", len(data))
	}
	le := binary.LittleEndian
	if string(data[:8]) != sstMagic {
		return nil, corrupt("bad magic %q", data[:8])
	}
	if crc32.ChecksumIEEE(data[:88]) != le.Uint32(data[88:]) {
		return nil, corrupt("header checksum mismatch")
	}
	if v := le.Uint32(data[8:]); v != sstVersion {
		return nil, fmt.Errorf("chaff: strings.sst version %d, this build reads %d; rebuild it", v, sstVersion)
	}
	if v := le.Uint32(data[12:]); v != KeyVersion {
		return nil, fmt.Errorf("chaff: strings.sst key version %d, this build hashes with %d; rebuild it", v, KeyVersion)
	}
	h := header{
		nkeys: le.Uint64(data[16:]), files: le.Uint64(data[24:]),
		blockEntries: le.Uint32(data[32:]), nOS: le.Uint32(data[36:]),
		dataOff: le.Uint64(data[40:]), indexOff: le.Uint64(data[48:]),
		fuseOff: le.Uint64(data[56:]), fuseLen: le.Uint64(data[64:]),
		osOff: le.Uint64(data[72:]), osLen: le.Uint64(data[80:]),
	}
	size := uint64(len(data))
	section := func(name string, off, n uint64) ([]byte, error) {
		if off > size || n > size-off {
			return nil, corrupt("%s section [%d, +%d) outside the %d-byte file", name, off, n, size)
		}
		return data[off : off+n], nil
	}
	if h.blockEntries == 0 || h.blockEntries > 1<<16 {
		return nil, corrupt("block size %d", h.blockEntries)
	}
	if h.nkeys > size/entrySize {
		return nil, corrupt("%d keys cannot fit", h.nkeys)
	}
	e := &Exact{data: data, h: h}
	var err error
	if e.entries, err = section("data", h.dataOff, h.nkeys*entrySize); err != nil {
		return nil, err
	}
	nblocks := (h.nkeys + uint64(h.blockEntries) - 1) / uint64(h.blockEntries)
	if e.index, err = section("index", h.indexOff, nblocks*8); err != nil {
		return nil, err
	}
	fuse, err := section("fuse", h.fuseOff, h.fuseLen)
	if err != nil {
		return nil, err
	}
	if e.fuse, err = parseFuse(fuse, h.nkeys); err != nil {
		return nil, err
	}
	osTab, err := section("os", h.osOff, h.osLen)
	if err != nil {
		return nil, err
	}
	if e.os, err = parseOS(osTab, h.nOS); err != nil {
		return nil, err
	}
	return e, nil
}

func parseOS(b []byte, n uint32) ([]string, error) {
	if n > MaxOS || len(b) < 4 || binary.LittleEndian.Uint32(b) != n {
		return nil, corrupt("os table of %d names", n)
	}
	names := make([]string, 0, n)
	p := 4
	for range n {
		if p+2 > len(b) {
			return nil, corrupt("os table truncated")
		}
		l := int(binary.LittleEndian.Uint16(b[p:]))
		p += 2
		if l > maxName || p+l > len(b) {
			return nil, corrupt("os name of %d bytes", l)
		}
		names = append(names, string(b[p:p+l]))
		p += l
	}
	if p != len(b) {
		return nil, corrupt("%d trailing bytes in the os table", len(b)-p)
	}
	return names, nil
}

// Close unmaps the file.
func (e *Exact) Close() error {
	if e.closeFn == nil {
		return nil
	}
	c := e.closeFn
	e.closeFn = nil
	return c()
}

// Keys is the number of distinct keys (raw and normalized).
func (e *Exact) Keys() uint64 { return e.h.nkeys }

// Files is the number of goodware files the build read.
func (e *Exact) Files() uint64 { return e.h.files }

// OS lists the OS directory names; bit i of a mask is OS()[i].
func (e *Exact) OS() []string { return slices.Clone(e.os) }

// OSNames names the bits set in mask.
func (e *Exact) OSNames(mask uint64) []string {
	var out []string
	for i, name := range e.os {
		if mask&(1<<uint(i)) != 0 {
			out = append(out, name)
		}
	}
	return out
}

// Err is the first memory fault a lookup hit (the file was truncated while
// mapped); lookups after a fault report misses.
func (e *Exact) Err() error {
	if p := e.fault.Load(); p != nil {
		return *p
	}
	return nil
}

// Hit is an exact-tier match.
type Hit struct {
	Files      uint32 // goodware files containing the string
	OSMask     uint64
	Normalized bool // matched only after normalization
}

// Lookup reports whether s, or failing that Normalize(s), is in goodware.
func (e *Exact) Lookup(s string) (Hit, bool) {
	if n, m, ok := e.LookupKey(RawKey(s)); ok {
		return Hit{Files: n, OSMask: m}, true
	}
	if n, m, ok := e.LookupKey(NormKey(s)); ok {
		return Hit{Files: n, OSMask: m, Normalized: true}, true
	}
	return Hit{}, false
}

// LookupKey finds one key: the fuse filter first, then the block index,
// then a binary search inside the block.
func (e *Exact) LookupKey(key uint64) (count uint32, mask uint64, ok bool) {
	if e.h.nkeys == 0 || e.fault.Load() != nil {
		return 0, 0, false
	}
	var ferr error
	err := buffer.Guard(func() { count, mask, ok, ferr = e.find(key) })
	if err == nil {
		err = ferr
	}
	if err != nil {
		e.fault.CompareAndSwap(nil, &err)
		return 0, 0, false
	}
	return count, mask, ok
}

func (e *Exact) find(key uint64) (uint32, uint64, bool, error) {
	if e.fuse != nil {
		if in, err := e.fuse.Contains(key); err != nil || !in {
			return 0, 0, false, err
		}
	}
	le := binary.LittleEndian
	nblocks := len(e.index) / 8
	// The last block whose first key is ≤ key.
	lo, hi := 0, nblocks
	for lo < hi {
		m := int(uint(lo+hi) >> 1)
		if le.Uint64(e.index[m*8:]) <= key {
			lo = m + 1
		} else {
			hi = m
		}
	}
	if lo == 0 {
		return 0, 0, false, nil
	}
	n := int(e.h.nkeys) //nolint:gosec // nkeys ≤ len(data)/20, validated
	be := int(e.h.blockEntries)
	start := (lo - 1) * be
	end := min(start+be, n)
	for start < end {
		m := int(uint(start+end) >> 1)
		switch k := le.Uint64(e.entries[m*entrySize:]); {
		case k == key:
			ent := e.entries[m*entrySize:]
			return le.Uint32(ent[16:]), le.Uint64(ent[8:]), true, nil
		case k < key:
			start = m + 1
		default:
			end = m
		}
	}
	return 0, 0, false, nil
}
