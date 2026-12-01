package gen

import (
	"crypto/sha1" //nolint:gosec // the DEX header's own signature algorithm
	"encoding/binary"
	"hash/adler32"
	"unicode/utf16"
)

// DEX returns a minimal Dalvik executable: a version 035 header and a
// string pool holding strs (ASCII only), with a valid checksum and
// signature, plus its map list. It has no classes or code; YARA-X's dex module parses it.
func DEX(strs ...string) []byte {
	const hdr = 0x70
	idsOff := hdr
	dataOff := idsOff + 4*len(strs)
	var data []byte
	ids := make([]byte, 4*len(strs))
	for i, s := range strs {
		binary.LittleEndian.PutUint32(ids[4*i:], uint32(dataOff+len(data))) //nolint:gosec // tiny fixture
		data = appendULEB(data, uint32(len(s)))                             //nolint:gosec // tiny fixture
		data = append(data, s...)
		data = append(data, 0)
	}
	for len(data)%4 != 0 {
		data = append(data, 0)
	}
	mapOff := dataOff + len(data)
	le := binary.LittleEndian
	items := [][3]uint32{{0x0000, 1, 0}, {0x0001, uint32(len(strs)), uint32(idsOff)}, //nolint:gosec // tiny fixture
		{0x2002, uint32(len(strs)), uint32(dataOff)}, {0x1000, 1, uint32(mapOff)}} //nolint:gosec // tiny fixture
	data = le.AppendUint32(data, uint32(len(items))) //nolint:gosec // tiny fixture
	for _, it := range items {
		data = le.AppendUint16(data, uint16(it[0])) //nolint:gosec // type codes fit
		data = le.AppendUint16(data, 0)
		data = le.AppendUint32(data, it[1])
		data = le.AppendUint32(data, it[2])
	}
	b := make([]byte, hdr, dataOff+len(data))
	copy(b, "dex\n035\x00")
	b = append(b, ids...)
	b = append(b, data...)
	le.PutUint32(b[0x34:], uint32(mapOff)) //nolint:gosec // tiny fixture
	le.PutUint32(b[0x20:], uint32(len(b))) //nolint:gosec // tiny fixture
	le.PutUint32(b[0x24:], hdr)
	le.PutUint32(b[0x28:], 0x12345678)
	le.PutUint32(b[0x38:], uint32(len(strs))) //nolint:gosec // tiny fixture
	if len(strs) > 0 {
		le.PutUint32(b[0x3c:], uint32(idsOff)) //nolint:gosec // tiny fixture
	}
	le.PutUint32(b[0x68:], uint32(len(data))) //nolint:gosec // tiny fixture
	le.PutUint32(b[0x6c:], uint32(dataOff))   //nolint:gosec // tiny fixture
	sig := sha1.Sum(b[0x20:])                 //nolint:gosec // format-defined
	copy(b[0x0c:], sig[:])
	le.PutUint32(b[0x08:], adler32.Checksum(b[0x0c:]))
	return b
}

func appendULEB(b []byte, v uint32) []byte {
	for v >= 0x80 {
		b = append(b, byte(v)|0x80)
		v >>= 7
	}
	return append(b, byte(v))
}

// LNK returns a minimal Windows shell link: the 76-byte header (unicode
// flag, the given FILETIME-derived unix creation time, file size 4096)
// and a NAME_STRING, then the terminal block. It points at nothing and is
// never meant to be opened by a shell.
func LNK(name string, created int64) []byte {
	const (
		hasName   = 0x00000004
		isUnicode = 0x00000080
	)
	b := make([]byte, 0x4c)
	le := binary.LittleEndian
	le.PutUint32(b, 0x4c)
	copy(b[4:], "\x01\x14\x02\x00\x00\x00\x00\x00\xc0\x00\x00\x00\x00\x00\x00\x46")
	le.PutUint32(b[0x14:], hasName|isUnicode)
	le.PutUint32(b[0x18:], 0x20)                   // FILE_ATTRIBUTE_ARCHIVE
	ft := uint64(created+11644473600) * 10_000_000 //nolint:gosec // fixture times are positive
	le.PutUint64(b[0x1c:], ft)
	le.PutUint64(b[0x24:], ft)
	le.PutUint64(b[0x2c:], ft)
	le.PutUint32(b[0x34:], 4096)
	le.PutUint32(b[0x3c:], 1) // SW_SHOWNORMAL
	u := utf16.Encode([]rune(name))
	b = le.AppendUint16(b, uint16(len(u))) //nolint:gosec // tiny fixture
	for _, c := range u {
		b = le.AppendUint16(b, c)
	}
	return append(b, 0, 0, 0, 0) // TerminalBlock
}
