package evidence

import (
	"encoding/hex"
	"fmt"
	"runtime"
	"sync/atomic"
	"unsafe"
)

// BufferID is the sha256 of the bytes. Raw files and derived buffers share
// one namespace.
type BufferID [32]byte

// String returns lowercase hex.
func (id BufferID) String() string { return hex.EncodeToString(id[:]) }

// ParseBufferID accepts exactly 64 lowercase hex digits.
func ParseBufferID(s string) (BufferID, error) {
	var id BufferID
	if !isLowerHex(s, 64) {
		return id, fmt.Errorf("evidence: buffer id must be 64 lowercase hex digits, got %q", s)
	}
	_, _ = hex.Decode(id[:], []byte(s))
	return id, nil
}

func (id BufferID) MarshalText() ([]byte, error) { return []byte(id.String()), nil }

func (id *BufferID) UnmarshalText(b []byte) error {
	v, err := ParseBufferID(string(b))
	if err != nil {
		return err
	}
	*id = v
	return nil
}

// FormatInfo is what format sniffing (and later the parsers) detect.
type FormatInfo struct {
	Format string `json:"format"`           // "pe", "elf", "macho", "macho-fat", "zip", "unknown"
	Arch   string `json:"arch,omitempty"`   // "x86", "x86_64", "arm", "arm64", "" if unknown
	Bits   int    `json:"bits,omitempty"`   // 32, 64, 0
	Endian string `json:"endian,omitempty"` // "le", "be", ""
}

// Transform records how a derived buffer was produced. M3 fills it in; the
// recipe text is the stable form.
type Transform struct {
	Recipe string `json:"recipe"` // e.g. "slice(0x10) | base64 | rc4(key=@0x8f00+16)"
}

// Buffer is bytes the tool can view: a raw sample or a derived buffer.
//
// A Buffer is a handle on its bytes' mapping (ADR 0001 step 5).
// A raw file's first handle maps it (NewBuffer with a
// closer); a derived buffer whose bytes lie in that mapping (a leading
// slice, a carved object) is another handle on it (Alias). The mapping is
// unmapped when its last handle closes, so a parent's tab can close while
// a derived buffer of it is still open. A handle that is dropped unclosed
// gives its hold back when the collector finds it unreachable.
type Buffer struct {
	ID      BufferID
	Size    int64
	Data    []byte     // mmap'd PROT_READ for raw files; never written
	Parent  *Span      // source span in the parent buffer; nil for raw files
	Lineage *Transform // how this buffer was produced from Parent
	Format  FormatInfo

	h *hold // nil: memory of its own, nothing to release
}

// mapping is the memory a raw file's handles share.
type mapping struct {
	refs   atomic.Int64
	closer func() error
}

// hold is one handle's hold on a mapping.
type hold struct {
	m      *mapping
	closed atomic.Bool
}

// release lets go of h once; the last hold unmaps.
func (h *hold) release() error {
	if !h.closed.CompareAndSwap(false, true) {
		return nil
	}
	if h.m.refs.Add(-1) == 0 {
		return h.m.closer()
	}
	return nil
}

func newHold(m *mapping) *hold {
	m.refs.Add(1)
	return &hold{m: m}
}

func (b *Buffer) attach(h *hold) {
	b.h = h
	runtime.AddCleanup(b, func(h *hold) { _ = h.release() }, h)
}

// NewBuffer wraps data. closer (may be nil) releases it, e.g. munmap,
// when this handle and every Alias of it are closed.
func NewBuffer(id BufferID, data []byte, closer func() error) *Buffer {
	b := &Buffer{ID: id, Size: int64(len(data)), Data: data}
	if closer != nil {
		b.attach(newHold(&mapping{closer: closer}))
	}
	return b
}

// Alias is a new handle for data, which must lie in b's Data: a derived
// buffer over b's bytes. It keeps b's mapping open until it is closed
// too. For a buffer with memory of its own it is a plain buffer over data.
func (b *Buffer) Alias(id BufferID, data []byte) *Buffer {
	nb := &Buffer{ID: id, Size: int64(len(data)), Data: data}
	if b.h != nil {
		nb.attach(newHold(b.h.m))
	}
	return nb
}

// Holds reports whether data lies in b's Data (Alias may be used).
func (b *Buffer) Holds(data []byte) bool {
	if b == nil || len(data) == 0 || len(b.Data) == 0 {
		return false
	}
	lo := uintptr(unsafe.Pointer(unsafe.SliceData(b.Data))) //nolint:gosec // an address compared, never followed
	p := uintptr(unsafe.Pointer(unsafe.SliceData(data)))    //nolint:gosec // an address compared, never followed
	return p >= lo && p+uintptr(len(data)) <= lo+uintptr(len(b.Data))
}

// Close lets go of this handle once; the mapping is unmapped when its
// last handle closes. Data is left as it was: a reader that still has it
// must have been waited for (a tab's jobs), and after the unmap a read
// faults (buffer.Guard turns that into an error). Close is safe from any
// goroutine and against other handles' Close.
func (b *Buffer) Close() error {
	if b == nil || b.h == nil {
		return nil
	}
	return b.h.release()
}

// Closed reports whether this handle was closed.
func (b *Buffer) Closed() bool { return b != nil && b.h != nil && b.h.closed.Load() }
