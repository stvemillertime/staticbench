// Package buffer opens samples as read-only memory maps and hashes them.
//
// Open maps the file PROT_READ, computes sha256 synchronously (it is the
// BufferID) and sniffs the format. md5, sha1 and TLSH come later from
// StartDigests, so nothing but sha256 makes a full-file pass before the
// first paint.
//
// Every read of mapped memory that this package does runs under Guard, so a
// file truncated while mapped becomes a *FaultError instead of a crash.
// Callers that read Buffer.Data outside this package on a non-UI goroutine
// should do the same.
package buffer

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"staticbench/internal/evidence"
	"staticbench/internal/format"
)

var (
	// ErrSymlink: Open never follows symlinks (O_NOFOLLOW).
	ErrSymlink = errors.New("buffer: refusing to open a symlink")
	// ErrNotRegular: directories, FIFOs, devices and sockets are not samples.
	ErrNotRegular = errors.New("buffer: not a regular file")
	// ErrTooLarge: the file does not fit in the address space.
	ErrTooLarge = errors.New("buffer: file too large to map")
)

// Open maps path read-only, hashes it and sniffs its format. The returned
// Buffer must be closed; its Data is invalid after Close. Zero-length files
// open fine (empty Data, the sha256 of no bytes).
func Open(path string) (*evidence.Buffer, error) {
	data, closer, err := mapFile(path)
	if err != nil {
		return nil, err
	}
	var id evidence.BufferID
	var fi evidence.FormatInfo
	if err := Guard(func() {
		id = sha256.Sum256(data)
		fi = format.Sniff(data)
	}); err != nil {
		_ = closer()
		return nil, err
	}
	b := evidence.NewBuffer(id, data, closer)
	b.Format = fi
	return b, nil
}

// Map maps path read-only without hashing or sniffing it, for callers that
// hash in their own single pass (ingest: ComputeDigests withSHA256). It has
// Open's file checks (O_NOFOLLOW, regular files only). Reads of data must
// run under Guard; close unmaps it.
func Map(path string) (data []byte, closeFn func() error, err error) {
	return mapFile(path)
}

// ProvisionalThreshold is the largest file Open hashes before the first
// paint. sha256 of 256 MiB takes ~150 ms with ARMv8 SHA instructions;
// anything larger opens with a provisional ID (OpenView).
const ProvisionalThreshold = 256 << 20

// provisionalThreshold is ProvisionalThreshold; tests lower it.
var provisionalThreshold int64 = ProvisionalThreshold

// OpenView opens path for viewing. Files up to ProvisionalThreshold are
// hashed now, exactly as Open does. A larger file is mapped and sniffed
// only, and gets a provisional ID: the sha256 of "provisional", the path,
// size and modification time. provisional is then true, and the caller
// computes the real sha256 as a job (bus.Digests with withSHA256) and
// replaces the ID when it lands. A provisional ID is display-only: it must
// never be stored or put in an evidence key.
func OpenView(path string) (b *evidence.Buffer, provisional bool, err error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return nil, false, err
	}
	if fi.Size() <= provisionalThreshold {
		b, err := Open(path)
		return b, false, err
	}
	data, closer, err := mapFile(path)
	if err != nil {
		return nil, false, err
	}
	var f evidence.FormatInfo
	if err := Guard(func() { f = format.Sniff(data) }); err != nil {
		_ = closer()
		return nil, false, err
	}
	abs, _ := filepath.Abs(path)
	h := sha256.New()
	_, _ = fmt.Fprintf(h, "provisional\x00%s\x00%d\x00%d", abs, len(data), fi.ModTime().UnixNano())
	var id evidence.BufferID
	h.Sum(id[:0])
	b = evidence.NewBuffer(id, data, closer)
	b.Format = f
	return b, true, nil
}
