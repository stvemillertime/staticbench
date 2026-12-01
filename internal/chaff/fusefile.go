package chaff

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"path/filepath"
	"sync/atomic"

	"staticbench/internal/buffer"
	"staticbench/internal/fsutil"
)

// A fuse file is a filter-only tier: the n-gram tier (ngram<N>.fuse) or
// the rare exact strings (rare.fuse). Layout, little-endian:
//
//	header 64 bytes: magic | version u32 | key version u32 | n u32 |
//	       min-df u32 | nkeys u64 | goodware files u64 | fuse offset u64 |
//	       fuse length u64 | reserved u32 | CRC-32 of bytes [0, 60)
//	fuse   the fuse section (fuse.go); empty when nkeys is 0
//
// n is the n-gram window length (0 in rare.fuse). min-df is the n-gram
// tier's final min-df, or for rare.fuse the exact tier's T: every key in it
// was seen in fewer than T goodware files.
const fuseFileHeader = 64

type fuseFileHeader64 struct {
	n, minDF        uint32
	nkeys, files    uint64
	fuseOff, fuseLn uint64
}

func (h *fuseFileHeader64) marshal(magic string, version uint32) []byte {
	b := make([]byte, fuseFileHeader)
	copy(b, magic)
	le := binary.LittleEndian
	le.PutUint32(b[8:], version)
	le.PutUint32(b[12:], KeyVersion)
	le.PutUint32(b[16:], h.n)
	le.PutUint32(b[20:], h.minDF)
	le.PutUint64(b[24:], h.nkeys)
	le.PutUint64(b[32:], h.files)
	le.PutUint64(b[40:], h.fuseOff)
	le.PutUint64(b[48:], h.fuseLn)
	le.PutUint32(b[60:], crc32.ChecksumIEEE(b[:60]))
	return b
}

// fuseFileWriter streams keys, distinct and increasing, into a fuse file,
// written to path.tmp and renamed into place by finish.
type fuseFileWriter struct {
	path, magic string
	version     uint32
	fw          *fuseWriter
}

// newFuseFileWriter starts a fuse file for about this many keys (the count
// only sizes the shards).
func newFuseFileWriter(path, magic string, version uint32, about uint64) (*fuseFileWriter, error) {
	fw, err := newFuseWriter(filepath.Dir(path), about)
	if err != nil {
		return nil, err
	}
	return &fuseFileWriter{path: path, magic: magic, version: version, fw: fw}, nil
}

func (w *fuseFileWriter) add(key uint64) { w.fw.add(key) }

func (w *fuseFileWriter) abort() { w.fw.abort() }

// finish writes the file and returns its size and key count.
func (w *fuseFileWriter) finish(n, minDF uint32, files uint64) (size int64, nkeys uint64, err error) {
	defer w.fw.abort()
	f, err := fsutil.Create(w.path, 0o600)
	if err != nil {
		return 0, 0, err
	}
	defer func() {
		if err != nil {
			f.Abort()
		}
	}()
	h := fuseFileHeader64{n: n, minDF: minDF, nkeys: w.fw.n, files: files, fuseOff: fuseFileHeader}
	bw := bufio.NewWriterSize(f, 1<<20)
	if _, err := bw.Write(make([]byte, fuseFileHeader)); err != nil {
		return 0, 0, err
	}
	if h.fuseLn, err = w.fw.finish(bw); err != nil {
		return 0, 0, err
	}
	if err := bw.Flush(); err != nil {
		return 0, 0, err
	}
	if _, err := f.WriteAt(h.marshal(w.magic, w.version), 0); err != nil {
		return 0, 0, err
	}
	if err := f.Commit(); err != nil {
		return 0, 0, err
	}
	return int64(fuseFileHeader + h.fuseLn), h.nkeys, nil //nolint:gosec // a file size
}

// writeFuseFile writes a fuse file whose keys fill streams to add.
func writeFuseFile(path, magic string, version uint32, about uint64, fill func(add func(uint64)) error, n, minDF uint32, files uint64) (int64, uint64, error) {
	w, err := newFuseFileWriter(path, magic, version, about)
	if err != nil {
		return 0, 0, err
	}
	if err := fill(w.add); err != nil {
		w.abort()
		return 0, 0, err
	}
	return w.finish(n, minDF, files)
}

// fuseFile is a mapped fuse file. Lookups are safe from any goroutine.
type fuseFile struct {
	closeFn func() error
	h       fuseFileHeader64
	fuse    *fuseSet
	fault   atomic.Pointer[error]
}

// openFuseFile maps and validates a fuse file. It reads only the header
// and the fuse parameters, so it is O(1) in the file size.
func openFuseFile(path, magic string, version uint32, what string) (*fuseFile, error) {
	data, closeFn, err := buffer.Map(path)
	if err != nil {
		return nil, err
	}
	var f *fuseFile
	gerr := buffer.Guard(func() { f, err = parseFuseFile(data, magic, version, what) })
	if err == nil {
		err = gerr
	}
	if err != nil {
		_ = closeFn()
		return nil, err
	}
	f.closeFn = closeFn
	return f, nil
}

func parseFuseFile(data []byte, magic string, version uint32, what string) (*fuseFile, error) {
	if len(data) < fuseFileHeader {
		return nil, corrupt("%d bytes, shorter than the %s header", len(data), what)
	}
	le := binary.LittleEndian
	if string(data[:8]) != magic {
		return nil, corrupt("bad magic %q", data[:8])
	}
	if crc32.ChecksumIEEE(data[:60]) != le.Uint32(data[60:]) {
		return nil, corrupt("header checksum mismatch")
	}
	if v := le.Uint32(data[8:]); v != version {
		return nil, fmt.Errorf("chaff: %s version %d, this build reads %d; rebuild it", what, v, version)
	}
	if v := le.Uint32(data[12:]); v != KeyVersion {
		return nil, fmt.Errorf("chaff: %s key version %d, this build hashes with %d; rebuild it", what, v, KeyVersion)
	}
	h := fuseFileHeader64{
		n: le.Uint32(data[16:]), minDF: le.Uint32(data[20:]),
		nkeys: le.Uint64(data[24:]), files: le.Uint64(data[32:]),
		fuseOff: le.Uint64(data[40:]), fuseLn: le.Uint64(data[48:]),
	}
	size := uint64(len(data))
	if h.fuseOff != fuseFileHeader || h.fuseLn != size-fuseFileHeader {
		return nil, corrupt("fuse section [%d, +%d) in a %d-byte file", h.fuseOff, h.fuseLn, size)
	}
	if h.nkeys > size {
		return nil, corrupt("%d keys cannot fit", h.nkeys)
	}
	fuse, err := parseFuse(data[h.fuseOff:], h.nkeys)
	if err != nil {
		return nil, err
	}
	return &fuseFile{h: h, fuse: fuse}, nil
}

// Close unmaps the file.
func (f *fuseFile) Close() error {
	if f == nil || f.closeFn == nil {
		return nil
	}
	c := f.closeFn
	f.closeFn = nil
	return c()
}

// Keys is the number of keys in the filter.
func (f *fuseFile) Keys() uint64 { return f.h.nkeys }

// Err is the first memory fault a lookup hit; later lookups report misses.
func (f *fuseFile) Err() error {
	if f == nil {
		return nil
	}
	if p := f.fault.Load(); p != nil {
		return *p
	}
	return nil
}

// Contains reports whether a key is (probably, ~0.4% false positives) in
// the filter.
func (f *fuseFile) Contains(key uint64) bool {
	if f.fuse == nil || f.fault.Load() != nil {
		return false
	}
	var ok bool
	var cerr error
	err := buffer.Guard(func() { ok, cerr = f.fuse.Contains(key) })
	if err == nil {
		err = cerr
	}
	if err != nil {
		f.fault.CompareAndSwap(nil, &err)
		return false
	}
	return ok
}
