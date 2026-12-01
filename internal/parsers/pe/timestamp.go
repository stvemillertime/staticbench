package pe

// Timestamp is the COFF header's TimeDateStamp: what YARA-X's
// pe.timestamp and sb.pe.timestamp report. It reads only the DOS stub's
// e_lfanew and the 4 bytes at e_lfanew+8, so it is cheap enough to run
// over a whole corpus. ok is false when data is not a PE (no MZ, no
// "PE\0\0" where e_lfanew points, or the header is past the end).
func Timestamp(data []byte) (uint32, bool) {
	if len(data) < 0x40 || data[0] != 'M' || data[1] != 'Z' {
		return 0, false
	}
	off := uint64(le.Uint32(data[0x3c:]))
	if off+12 > uint64(len(data)) {
		return 0, false
	}
	if string(data[off:off+4]) != "PE\x00\x00" {
		return 0, false
	}
	return le.Uint32(data[off+8:]), true
}
