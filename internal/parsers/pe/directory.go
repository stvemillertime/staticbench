package pe

import "staticbench/internal/parsers/obj"

// Data directory indexes the function maps read (internal/code/funcmap).
const (
	DirException = 3
	DirBaseReloc = 5
	DirTLS       = 9
)

// Directory returns data directory i (an RVA and a size) of the PE image
// in data, re-reading only the headers Parse already checked. ok is false
// when the headers are unreadable, the directory is past
// NumberOfRvaAndSizes or the optional header, or it is empty. The CLR
// directory (14) is read where it would be whatever the count says, as
// Parse reads it.
func Directory(data []byte, i int) (rva, size uint32, ok bool) {
	if i < 0 || i >= numDirs || len(data) < 0x40 || data[0] != 'M' || data[1] != 'Z' {
		return 0, 0, false
	}
	lfanew := uint64(le.Uint32(data[0x3c:]))
	fh, ok := obj.Bytes(data, lfanew, 24)
	if !ok || string(fh[:4]) != "PE\x00\x00" {
		return 0, 0, false
	}
	optSize := uint64(le.Uint16(fh[20:]))
	opt := lfanew + 24
	m, ok := obj.Bytes(data, opt, 2)
	if !ok {
		return 0, 0, false
	}
	fixed, nfield := uint64(96), uint64(92)
	switch le.Uint16(m) {
	case 0x10b:
	case 0x20b:
		fixed, nfield = 112, 108
	default:
		return 0, 0, false
	}
	n, ok := obj.Bytes(data, opt+nfield, 4)
	if !ok || optSize < fixed {
		return 0, 0, false
	}
	count := min(uint64(le.Uint32(n)), (optSize-fixed)/8, numDirs)
	if uint64(i) >= count && i != dirCLR { //nolint:gosec // i >= 0
		return 0, 0, false
	}
	d, ok := obj.Bytes(data, opt+fixed+8*uint64(i), 8) //nolint:gosec // i >= 0
	if !ok {
		return 0, 0, false
	}
	rva, size = le.Uint32(d), le.Uint32(d[4:])
	return rva, size, rva != 0 && size != 0
}
