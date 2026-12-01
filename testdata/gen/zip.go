package gen

import (
	"bytes"
	"compress/flate"
	"encoding/binary"
	"hash/crc32"
)

// ZipMember is one member of a generated ZIP archive.
type ZipMember struct {
	Name string
	Data []byte
	// Store keeps the member uncompressed; otherwise it is DEFLATEd.
	Store bool
	// Flags are general-purpose flag bits to set (0x800: the name is
	// UTF-8), and Extra the extra fields of both headers.
	Flags uint16
	Extra []byte
}

// Zip writes a ZIP archive of members. With a password every member is
// encrypted with the traditional PKWARE cipher (ZipCrypto), the scheme
// "zip -P" and most malware-sharing archives use; the 12-byte encryption
// headers come from a fixed seed, so the archive is the same every time.
// It is written here and not with archive/zip, which has no encryption.
func Zip(password string, members ...ZipMember) []byte {
	le := binary.LittleEndian
	var out, dir bytes.Buffer
	for i, m := range members {
		body := m.Data
		method := uint16(0)
		if !m.Store {
			var b bytes.Buffer
			w, err := flate.NewWriter(&b, flate.BestCompression)
			if err != nil {
				panic(err)
			}
			if _, err := w.Write(m.Data); err != nil {
				panic(err)
			}
			if err := w.Close(); err != nil {
				panic(err)
			}
			body, method = b.Bytes(), 8
		}
		crc := crc32.ChecksumIEEE(m.Data)
		flags := m.Flags
		if password != "" {
			flags |= 1
			head := Random(12, uint64(100+i)) //nolint:gosec // small
			head[11] = byte(crc >> 24)        // what a reader checks the password against
			body = zipCrypt([]byte(password), append(head, body...))
		}
		hdr := make([]byte, 30)
		copy(hdr, "PK\x03\x04")
		le.PutUint16(hdr[4:], 20)
		le.PutUint16(hdr[6:], flags)
		le.PutUint16(hdr[8:], method)
		le.PutUint16(hdr[10:], 0x6000) // 12:00:00
		le.PutUint16(hdr[12:], 0x5b6f) // 2025-11-15
		le.PutUint32(hdr[14:], crc)
		le.PutUint32(hdr[18:], uint32(len(body)))    //nolint:gosec // small
		le.PutUint32(hdr[22:], uint32(len(m.Data)))  //nolint:gosec // small
		le.PutUint16(hdr[26:], uint16(len(m.Name)))  //nolint:gosec // small
		le.PutUint16(hdr[28:], uint16(len(m.Extra))) //nolint:gosec // small
		at := out.Len()
		out.Write(hdr)
		out.WriteString(m.Name)
		out.Write(m.Extra)
		out.Write(body)

		cd := make([]byte, 46)
		copy(cd, "PK\x01\x02")
		le.PutUint16(cd[4:], 20)
		copy(cd[6:], hdr[4:30])           // version needed … extra length
		le.PutUint32(cd[42:], uint32(at)) //nolint:gosec // small
		dir.Write(cd)
		dir.WriteString(m.Name)
		dir.Write(m.Extra)
	}
	end := make([]byte, 22)
	copy(end, "PK\x05\x06")
	le.PutUint16(end[8:], uint16(len(members)))  //nolint:gosec // small
	le.PutUint16(end[10:], uint16(len(members))) //nolint:gosec // small
	le.PutUint32(end[12:], uint32(dir.Len()))    //nolint:gosec // small
	le.PutUint32(end[16:], uint32(out.Len()))    //nolint:gosec // small
	out.Write(dir.Bytes())
	out.Write(end)
	return out.Bytes()
}

// zipCrypt encrypts plain with the traditional PKWARE stream cipher
// (APPNOTE 6.1).
func zipCrypt(password, plain []byte) []byte {
	k0, k1, k2 := uint32(0x12345678), uint32(0x23456789), uint32(0x34567890)
	update := func(b byte) {
		k0 = crc32.IEEETable[byte(k0)^b] ^ (k0 >> 8)
		k1 = (k1+(k0&0xff))*134775813 + 1
		k2 = crc32.IEEETable[byte(k2)^byte(k1>>24)] ^ (k2 >> 8)
	}
	for _, b := range password {
		update(b)
	}
	out := make([]byte, len(plain))
	for i, p := range plain {
		t := (k2 & 0xffff) | 2
		out[i] = p ^ byte((t*(t^1))>>8)
		update(p)
	}
	return out
}

// CRStrippedZip is an archive as a text-mode transfer leaves it: built
// whole, then every CR LF pair in the file turned into LF. Members 0
// and 3 hold no CR LF and are intact behind headers that moved; member
// 1 (a PNG signature) and member 2 (two text lines) each lost bytes.
// Lost is how many CRs were removed.
func CRStrippedZip() (data []byte, lost int) {
	whole := Zip("",
		ZipMember{Name: "res/intact.txt", Data: []byte("sbgen: a member with no line ends in it"), Store: true},
		ZipMember{Name: "res/icon.png", Data: append([]byte("\x89PNG\r\n\x1a\n"), Random(64, 77)...), Store: true},
		ZipMember{Name: "res/lines.txt", Data: []byte("line one\r\nline two\r\n"), Store: true},
		ZipMember{Name: "classes.txt", Data: bytes.Repeat([]byte("sbgen: deflated and after the damage. "), 8)})
	data = bytes.ReplaceAll(whole, []byte("\r\n"), []byte("\n"))
	return data, len(whole) - len(data)
}
