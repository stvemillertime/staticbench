package pe

import (
	"hash"

	"staticbench/internal/parsers/obj"
)

// Authentihash writes the bytes Authenticode signs to h and reports
// where the certificate table is (a zero Range for an unsigned file). ok
// is false when data has no readable PE optional header.
//
// What is hashed is the file with three things left out: the CheckSum
// field, the security directory entry and the certificate table itself.
// Those are what signing, re-signing and stripping a signature change,
// so a signed file, a copy signed again by someone else and a copy with
// its signature removed all give one value. Bytes after the certificate
// table are hashed (Windows does not sign them; a file with data there
// is not validly signed, and this keeps two such files apart).
//
// It does not run under buffer.Guard: the caller does.
func Authentihash(data []byte, h hash.Hash) (cert obj.Range, ok bool) {
	if len(data) < 0x40 || data[0] != 'M' || data[1] != 'Z' {
		return cert, false
	}
	lfanew := uint64(le.Uint32(data[0x3c:]))
	fh, okh := obj.Bytes(data, lfanew, 24)
	if !okh || string(fh[:4]) != "PE\x00\x00" {
		return cert, false
	}
	optSize := uint64(le.Uint16(fh[20:]))
	opt := lfanew + 24
	m, okm := obj.Bytes(data, opt, 2)
	if !okm {
		return cert, false
	}
	fixed, nfield := uint64(96), uint64(92)
	switch le.Uint16(m) {
	case 0x10b:
	case 0x20b:
		fixed, nfield = 112, 108
	default:
		return cert, false
	}
	if optSize < fixed {
		return cert, false
	}
	if _, okf := obj.Bytes(data, opt, fixed); !okf {
		return cert, false
	}
	size := uint64(len(data))
	checksum := opt + 64
	// The security directory entry, when the optional header has room
	// for it and it is inside the file.
	secEntry := uint64(0)
	if n := min(uint64(le.Uint32(data[opt+nfield:])), (optSize-fixed)/8); n > dirSecurity {
		if at := opt + fixed + 8*dirSecurity; at+8 <= size {
			secEntry = at
			off, n := uint64(le.Uint32(data[at:])), uint64(le.Uint32(data[at+4:]))
			if off != 0 && n != 0 && off >= at+8 && off <= size && n <= size-off {
				cert = obj.Range{Offset: obj.I64(off), Length: obj.I64(n)}
			}
		}
	}
	_, _ = h.Write(data[:checksum])
	at := checksum + 4
	if secEntry != 0 {
		_, _ = h.Write(data[at:secEntry])
		at = secEntry + 8
	}
	if cert.Length > 0 {
		_, _ = h.Write(data[at:cert.Offset])
		at = uint64(cert.End()) //nolint:gosec // inside the file
	}
	_, _ = h.Write(data[at:])
	return cert, true
}
