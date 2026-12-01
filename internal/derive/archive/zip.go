// Package archive reads archives out of a byte slice, for the carver and
// the unzip transform ("archives expand into child
// buffers; password-protected archives prompt for a password or try a
// configured list").
//
// Only ZIP is read: the central directory (or, without one, the local
// headers), stored, DEFLATE, bzip2 and Zstandard members, and both
// password schemes, the traditional PKWARE cipher (ZipCrypto) and WinZip
// AES (AE-1 and AE-2). Nothing is written anywhere and no member is run:
// a member is only decrypted, decompressed and returned.
//
// The input may be hostile. Every offset is checked against the slice,
// the entry list is capped at MaxEntries and every extraction at the
// caller's limit.
package archive

import (
	"bytes"
	"compress/bzip2"
	"compress/flate"
	"crypto/aes"
	"crypto/hmac"
	"crypto/sha1" //nolint:gosec // WinZip AES is defined over HMAC-SHA1
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"slices"
	"sort"
	"unicode/utf8"

	"github.com/klauspost/compress/zstd"
	"golang.org/x/crypto/pbkdf2"
)

// MaxEntries caps the entries read from one archive.
const MaxEntries = 4096

// maxEOCD caps the end-of-central-directory candidates tried.
const maxEOCD = 64

// ZIP compression methods.
const (
	Stored  = 0
	Deflate = 8
	Bzip2   = 12
	Zstd    = 93
	aesWrap = 99
)

var (
	// ErrFormat: the bytes are not a ZIP archive this reader understands.
	ErrFormat = errors.New("not a readable zip archive")
	// ErrNeedPassword: the member is encrypted and no password was given.
	ErrNeedPassword = errors.New("the member is encrypted: a password is needed")
	// ErrPassword: the password does not decrypt the member.
	ErrPassword = errors.New("wrong password")
	// ErrMethod: the member's compression method is not one read here.
	ErrMethod = errors.New("compression method not supported")
	// ErrChecksum: the member decompressed but its CRC-32 does not match.
	ErrChecksum = errors.New("checksum mismatch")
	// ErrTooLarge: the member is larger than the caller's limit.
	ErrTooLarge = errors.New("member is over the size cap")
	// ErrEntry: there is no such entry.
	ErrEntry = errors.New("no such entry")
)

var le = binary.LittleEndian

// Entry is one member of a ZIP archive.
type Entry struct {
	Index  int
	Name   string
	Method uint16 // the compression method (the real one under WinZip AES)
	// Encrypted members need a password; AES is the WinZip AES key
	// strength (1, 2, 3 for 128, 192, 256 bits) and 0 for ZipCrypto.
	Encrypted bool
	AES       uint8
	Packed    int64 // bytes in the archive
	Size      int64 // bytes when extracted, as the archive says
	CRC       uint32
	Dir       bool
	// Header is the offset of the member's local header in the data the
	// archive was read from.
	Header int64

	flags   uint16
	modTime uint16
	// unicode is the name an Info-ZIP Unicode Path field (0x7075) gives,
	// when its CRC-32 is the one of Name.
	unicode string
	aeV2    bool // AE-2: no CRC is stored
	toEnd   bool // sizes unknown (a streamed member): Packed runs to the end
}

// Scheme names how the entry is stored: "deflate", "stored · zipcrypto",
// "deflate · aes-256".
func (e *Entry) Scheme() string {
	s := MethodName(e.Method)
	switch {
	case e.Encrypted && e.AES > 0:
		s += fmt.Sprintf(" · aes-%d", 64+64*int(e.AES))
	case e.Encrypted:
		s += " · zipcrypto"
	}
	return s
}

// MethodName names a compression method.
func MethodName(m uint16) string {
	switch m {
	case Stored:
		return "stored"
	case Deflate:
		return "deflate"
	case 9:
		return "deflate64"
	case Bzip2:
		return "bzip2"
	case 14:
		return "lzma"
	case Zstd:
		return "zstd"
	case 98:
		return "ppmd"
	}
	return fmt.Sprintf("method %d", m)
}

// Zip is a ZIP archive found in a byte slice.
type Zip struct {
	Entries []Entry
	// Start and End are the archive's extent in the data: the first local
	// header and the end of the end-of-central-directory record.
	Start, End int64
	// NoEnd: there is no usable central directory; the entries come from
	// the local headers, as far as they could be followed.
	NoEnd bool
	// Capped: there are more than MaxEntries entries.
	Capped bool
	// CRStripped: the archive went through a text-mode transfer that
	// turned every CR LF into LF. Its central
	// directory is whole and names every member, the local headers were
	// found before the offsets it states, and a member whose packed
	// bytes held a CR LF pair is damaged and fails its checksum. Drift
	// is how many bytes were lost before the directory.
	CRStripped bool
	Drift      int64
}

// Encrypted reports whether any member needs a password.
func (z *Zip) Encrypted() bool {
	return slices.ContainsFunc(z.Entries, func(e Entry) bool { return e.Encrypted })
}

// Files counts the members that are not directories.
func (z *Zip) Files() int {
	n := 0
	for i := range z.Entries {
		if !z.Entries[i].Dir {
			n++
		}
	}
	return n
}

// Open reads the archive in data: the last one whose central directory
// is whole, wherever it starts (bytes before it, a self-extractor's
// stub, are skipped), or else the local headers from the first one.
func Open(data []byte) (*Zip, error) {
	if z := byDirectory(data, false); z != nil {
		return z, nil
	}
	if z := byMovedDirectory(data); z != nil {
		return z, nil
	}
	i := bytes.Index(data, localSig)
	if i < 0 {
		return nil, ErrFormat
	}
	return byLocals(data, int64(i))
}

// At reads the archive that starts at data[0]: the first central
// directory whose first member is there, or else the local headers. It
// is what the carver calls at a local-header signature.
func At(data []byte) (*Zip, error) {
	if len(data) < 30 || !bytes.HasPrefix(data, localSig) {
		return nil, ErrFormat
	}
	if z := byDirectory(data, true); z != nil {
		return z, nil
	}
	return byLocals(data, 0)
}

var (
	localSig   = []byte("PK\x03\x04")
	centralSig = []byte("PK\x01\x02")
	endSig     = []byte("PK\x05\x06")
	end64Sig   = []byte("PK\x06\x06")
	loc64Sig   = []byte("PK\x06\x07")
	descSig    = []byte("PK\x07\x08")
)

// byDirectory looks for an end-of-central-directory record whose
// directory parses. atStart wants the archive that begins at data[0]
// and searches forward; otherwise the search runs back from the end.
func byDirectory(data []byte, atStart bool) *Zip {
	tried := 0
	if atStart {
		for from := 0; tried < maxEOCD; tried++ {
			i := bytes.Index(data[from:], endSig)
			if i < 0 {
				return nil
			}
			e := from + i
			if z := directoryAt(data, int64(e), false); z != nil && z.Start == 0 {
				return z
			}
			from = e + 1
		}
		return nil
	}
	for end := len(data); tried < maxEOCD && end >= 4; tried++ {
		e := bytes.LastIndex(data[:end], endSig)
		if e < 0 {
			return nil
		}
		if z := directoryAt(data, int64(e), false); z != nil {
			return z
		}
		end = e + 3 // the next match starts before e
	}
	return nil
}

// directoryAt reads the central directory the end record at e names.
// The archive's base (what its offsets are relative to) is worked out
// from where the directory really is, so an archive embedded in another
// file reads the same whether its offsets count from its own start or
// from the host's.
//
// moved reads the directory of an archive that lost bytes before it
// (byMovedDirectory): offsets count from the start of data, and a local
// header that is not where its entry says is looked for afterwards.
func directoryAt(data []byte, e int64, moved bool) *Zip {
	size := int64(len(data))
	if e < 0 || e+22 > size {
		return nil
	}
	cdSize := int64(le.Uint32(data[e+12:]))
	cdOff := int64(le.Uint32(data[e+16:]))
	comment := int64(le.Uint16(data[e+20:]))
	cdEnd := e
	if (cdSize == 0xffffffff || cdOff == 0xffffffff) && e >= 76 &&
		bytes.Equal(data[e-20:e-16], loc64Sig) && bytes.Equal(data[e-76:e-72], end64Sig) {
		s, o := le.Uint64(data[e-76+40:]), le.Uint64(data[e-76+48:])
		if s > uint64(size) || o > 1<<62 {
			return nil
		}
		cdSize, cdOff, cdEnd = int64(s), int64(o), e-76 //nolint:gosec // bounded above
	}
	cdStart := cdEnd - cdSize
	if cdStart < 0 || cdSize < 0 {
		return nil
	}
	base := cdStart - cdOff
	if moved {
		base = 0
	}
	z := &Zip{End: min(e+22+comment, size), Start: -1}
	for pos := cdStart; pos+46 <= cdEnd; {
		if !bytes.Equal(data[pos:pos+4], centralSig) {
			return nil
		}
		nameLen := int64(le.Uint16(data[pos+28:]))
		extraLen := int64(le.Uint16(data[pos+30:]))
		commLen := int64(le.Uint16(data[pos+32:]))
		next := pos + 46 + nameLen + extraLen + commLen
		if next > cdEnd {
			return nil
		}
		if len(z.Entries) >= MaxEntries {
			z.Capped = true
			break
		}
		en := Entry{
			Index:   len(z.Entries),
			flags:   le.Uint16(data[pos+8:]),
			Method:  le.Uint16(data[pos+10:]),
			modTime: le.Uint16(data[pos+12:]),
			CRC:     le.Uint32(data[pos+16:]),
			Packed:  int64(le.Uint32(data[pos+20:])),
			Size:    int64(le.Uint32(data[pos+24:])),
			Name:    string(data[pos+46 : pos+46+nameLen]),
		}
		lho := int64(le.Uint32(data[pos+42:]))
		en.extras(data[pos+46+nameLen:pos+46+nameLen+extraLen], &lho)
		en.Header = base + lho
		en.finish()
		if !moved {
			if en.Header < 0 || en.Header+30 > size || !bytes.Equal(data[en.Header:en.Header+4], localSig) {
				return nil
			}
			if z.Start < 0 || en.Header < z.Start {
				z.Start = en.Header
			}
		}
		z.Entries = append(z.Entries, en)
		pos = next
	}
	if len(z.Entries) == 0 {
		return nil // an empty archive has nothing to carve or expand
	}
	if moved && !z.relocate(data, cdStart, cdOff-cdStart) {
		return nil
	}
	return z
}

// maxDrift bounds how far before its stated offset a CR-stripped
// archive's directory may sit: the bytes lost before it.
const maxDrift = 4 << 20

var crlf = []byte("\r\n")

// byMovedDirectory reads an archive that a text-mode transfer damaged:
// every CR LF pair in the file became LF (FTP in ASCII mode, a checkout
// with line-ending conversion), so there is no CR LF anywhere in it,
// the central directory sits before the offset the end record states
// by the number of bytes lost, and each local header sits before its
// stated offset by the bytes lost up to it. On the gate's malware
// corpus one archive in nine is like this (382 APKs). The directory is
// usually whole (the end record's size still leads back to its first
// signature), so it names every member; a member with no CR LF in its
// packed bytes extracts and passes its CRC-32, and the others fail it.
func byMovedDirectory(data []byte) *Zip {
	e := int64(bytes.LastIndex(data, endSig))
	if e < 0 || e+22 > int64(len(data)) {
		return nil
	}
	cdSize := int64(le.Uint32(data[e+12:]))
	cdOff := int64(le.Uint32(data[e+16:]))
	cdStart := e - cdSize
	if drift := cdOff - cdStart; cdStart < 0 || drift <= 0 || drift > maxDrift ||
		cdStart+4 > int64(len(data)) || !bytes.Equal(data[cdStart:cdStart+4], centralSig) {
		return nil
	}
	if bytes.Contains(data, crlf) {
		return nil
	}
	return directoryAt(data, e, true)
}

// relocate finds each entry's local header in an archive that lost
// drift bytes before its directory at cdStart: the nearest local header
// at or before the stated offset, no further back than drift, that
// carries the entry's name. An entry with none keeps Header -1 and is
// listed without its bytes. False when no entry was found.
func (z *Zip) relocate(data []byte, cdStart, drift int64) bool {
	var sigs []int64
	for from := int64(0); len(sigs) < 4*MaxEntries; {
		i := bytes.Index(data[from:cdStart], localSig)
		if i < 0 {
			break
		}
		sigs = append(sigs, from+int64(i))
		from += int64(i) + 4
	}
	found := 0
	z.Start = -1
	for k := range z.Entries {
		en := &z.Entries[k]
		stated := en.Header
		en.Header = -1
		i := sort.Search(len(sigs), func(i int) bool { return sigs[i] > stated }) - 1
		for ; i >= 0 && stated-sigs[i] <= drift; i-- {
			p := sigs[i]
			if p+30+int64(len(en.Name)) > cdStart || int(le.Uint16(data[p+26:])) != len(en.Name) || string(data[p+30:p+30+int64(len(en.Name))]) != en.Name {
				continue
			}
			en.Header = p
			found++
			if z.Start < 0 || p < z.Start {
				z.Start = p
			}
			break
		}
	}
	z.CRStripped, z.Drift = true, drift
	return found > 0
}

// Text is the entry's name as text: the Info-ZIP Unicode Path field's
// when it has one for this name; the bytes as UTF-8 when the UTF-8 flag
// (bit 11) is set or they are valid UTF-8 (writers that do not set the
// flag, macOS's among them); else the bytes as code page 437, which is
// what the format says a name without the flag is. A control character
// or a byte that is not UTF-8 under the flag is kept, for the views to
// show as an escape.
func (e *Entry) Text() string {
	switch {
	case e.unicode != "":
		return e.unicode
	case e.flags&0x800 != 0 || utf8.ValidString(e.Name):
		return e.Name
	}
	r := make([]rune, len(e.Name))
	for i := 0; i < len(e.Name); i++ {
		r[i] = rune(e.Name[i])
		if c := e.Name[i]; c >= 0x80 {
			r[i] = cp437[c-0x80]
		}
	}
	return string(r)
}

// cp437 is code page 437's upper half.
var cp437 = []rune("\u00c7\u00fc\u00e9\u00e2\u00e4\u00e0\u00e5\u00e7\u00ea\u00eb\u00e8\u00ef\u00ee\u00ec\u00c4\u00c5\u00c9\u00e6\u00c6\u00f4\u00f6\u00f2\u00fb\u00f9\u00ff\u00d6\u00dc\u00a2\u00a3\u00a5\u20a7\u0192\u00e1\u00ed\u00f3\u00fa\u00f1\u00d1\u00aa\u00ba\u00bf\u2310\u00ac\u00bd\u00bc\u00a1\u00ab\u00bb\u2591\u2592\u2593\u2502\u2524\u2561\u2562\u2556\u2555\u2563\u2551\u2557\u255d\u255c\u255b\u2510\u2514\u2534\u252c\u251c\u2500\u253c\u255e\u255f\u255a\u2554\u2569\u2566\u2560\u2550\u256c\u2567\u2568\u2564\u2565\u2559\u2558\u2552\u2553\u256b\u256a\u2518\u250c\u2588\u2584\u258c\u2590\u2580\u03b1\u00df\u0393\u03c0\u03a3\u03c3\u00b5\u03c4\u03a6\u0398\u03a9\u03b4\u221e\u03c6\u03b5\u2229\u2261\u00b1\u2265\u2264\u2320\u2321\u00f7\u2248\u00b0\u2219\u00b7\u221a\u207f\u00b2\u25a0\u00a0")

// extras reads the extra fields that change how the entry is read: the
// Zip64 sizes and the WinZip AES record; and the Info-ZIP Unicode Path.
func (en *Entry) extras(x []byte, lho *int64) {
	for len(x) >= 4 {
		id, n := le.Uint16(x), int(le.Uint16(x[2:]))
		x = x[4:]
		if n > len(x) {
			return
		}
		f := x[:n]
		x = x[n:]
		switch id {
		case 0x0001: // Zip64: the fields that were 0xffffffff, in this order
			take := func(v *int64) {
				if *v == 0xffffffff && len(f) >= 8 {
					if u := le.Uint64(f); u < 1<<62 {
						*v = int64(u)
					}
					f = f[8:]
				}
			}
			take(&en.Size)
			take(&en.Packed)
			if lho != nil {
				take(lho)
			}
		case 0x7075: // Info-ZIP Unicode Path: version 1, the CRC-32 of the header's name, the name in UTF-8
			if len(f) > 5 && f[0] == 1 && le.Uint32(f[1:]) == crc32.ChecksumIEEE([]byte(en.Name)) && utf8.Valid(f[5:]) {
				en.unicode = string(f[5:])
			}
		case 0x9901: // WinZip AES
			if len(f) >= 7 && en.Method == aesWrap {
				en.aeV2 = le.Uint16(f) == 2
				en.AES = f[4]
				en.Method = le.Uint16(f[5:])
			}
		}
	}
}

func (en *Entry) finish() {
	en.Encrypted = en.flags&1 != 0
	en.Dir = len(en.Name) > 0 && en.Name[len(en.Name)-1] == '/' || len(en.Name) > 0 && en.Name[len(en.Name)-1] == '\\'
	if en.Method == aesWrap && en.AES == 0 {
		en.AES = 0xff // the AES record is missing: Extract refuses it
	}
}

// byLocals follows the local headers from start. It stops at the first
// one it cannot follow (a streamed member whose size only its data
// descriptor has); a streamed DEFLATE member is kept, read to wherever
// its stream ends.
func byLocals(data []byte, start int64) (*Zip, error) {
	size := int64(len(data))
	z := &Zip{Start: start, End: start, NoEnd: true}
	for pos := start; pos+30 <= size && bytes.Equal(data[pos:pos+4], localSig); {
		if len(z.Entries) >= MaxEntries {
			z.Capped = true
			break
		}
		nameLen := int64(le.Uint16(data[pos+26:]))
		extraLen := int64(le.Uint16(data[pos+28:]))
		body := pos + 30 + nameLen + extraLen
		if body > size || !plausibleLocal(data[pos:pos+30]) {
			break
		}
		en := Entry{
			Index:   len(z.Entries),
			flags:   le.Uint16(data[pos+6:]),
			Method:  le.Uint16(data[pos+8:]),
			modTime: le.Uint16(data[pos+10:]),
			CRC:     le.Uint32(data[pos+14:]),
			Packed:  int64(le.Uint32(data[pos+18:])),
			Size:    int64(le.Uint32(data[pos+22:])),
			Name:    string(data[pos+30 : pos+30+nameLen]),
			Header:  pos,
		}
		en.extras(data[pos+30+nameLen:body], nil)
		en.finish()
		if en.flags&8 != 0 && en.Packed == 0 && !en.Dir {
			// The sizes are in a data descriptor after the data.
			if en.Method != Deflate || en.Encrypted {
				break
			}
			en.toEnd, en.Packed, en.Size = true, size-body, -1
			z.Entries = append(z.Entries, en)
			z.End = size
			break
		}
		if en.Packed < 0 || body+en.Packed > size {
			break
		}
		z.Entries = append(z.Entries, en)
		pos = body + en.Packed
		if en.flags&8 != 0 { // a data descriptor follows, with or without its signature
			switch {
			case pos+16 <= size && bytes.Equal(data[pos:pos+4], descSig):
				pos += 16
			case pos+12 <= size && !bytes.Equal(data[pos:pos+4], localSig):
				pos += 12
			}
		}
		z.End = pos
	}
	if len(z.Entries) == 0 {
		return nil, ErrFormat
	}
	return z, nil
}

// plausibleLocal reports whether a local header with no central
// directory to vouch for it reads like one: a version and a method that
// exist, and a name.
func plausibleLocal(h []byte) bool {
	version, method, nameLen := h[4], le.Uint16(h[8:]), le.Uint16(h[26:])
	if version > 63 || nameLen == 0 || nameLen > 1024 {
		return false
	}
	switch method {
	case Stored, Deflate, 9, Bzip2, 14, Zstd, 95, 96, 97, 98, aesWrap:
		return true
	}
	return false
}

// packed is entry i's bytes in the archive, after its local header.
func (z *Zip) packed(data []byte, i int) (*Entry, []byte, error) {
	if i < 0 || i >= len(z.Entries) {
		return nil, nil, fmt.Errorf("%w: %d of %d", ErrEntry, i, len(z.Entries))
	}
	en := &z.Entries[i]
	size := int64(len(data))
	h := en.Header
	if h < 0 || h+30 > size || !bytes.Equal(data[h:h+4], localSig) {
		return nil, nil, fmt.Errorf("%w: entry %d has no local header", ErrFormat, i)
	}
	body := h + 30 + int64(le.Uint16(data[h+26:])) + int64(le.Uint16(data[h+28:]))
	if en.Packed < 0 || body > size || en.Packed > size-body {
		return nil, nil, fmt.Errorf("%w: entry %d runs past the end", ErrFormat, i)
	}
	return en, data[body : body+en.Packed : body+en.Packed], nil
}

// Body is where entry i's packed bytes sit in data (after its local
// header): what a Structure row jumps to (internal/parsers/zip).
func (z *Zip) Body(data []byte, i int) (off, n int64, err error) {
	en, raw, err := z.packed(data, i)
	if err != nil {
		return 0, 0, err
	}
	h := en.Header
	return h + 30 + int64(le.Uint16(data[h+26:])) + int64(le.Uint16(data[h+28:])), int64(len(raw)), nil
}

// Extract returns entry i decrypted and decompressed. data is what the
// archive was read from. password may be nil for a member that is not
// encrypted. An output over limit bytes is ErrTooLarge. A stored member
// that is not encrypted is returned as a slice of data, not a copy.
func (z *Zip) Extract(data []byte, i int, password []byte, limit int64) ([]byte, error) {
	en, raw, err := z.packed(data, i)
	if err != nil {
		return nil, err
	}
	if en.Size > limit {
		return nil, ErrTooLarge
	}
	if en.Encrypted {
		if password == nil {
			return nil, ErrNeedPassword
		}
		if en.AES > 0 {
			raw, err = aesDecrypt(raw, password, en.AES)
		} else {
			raw, err = zipCryptoDecrypt(raw, password, en.checkByte())
		}
		if err != nil {
			return nil, err
		}
	}
	out, err := inflate(en.Method, raw, limit)
	if err != nil {
		if en.Encrypted && en.AES == 0 && !errors.Is(err, ErrTooLarge) && !errors.Is(err, ErrMethod) {
			return nil, ErrPassword // ZipCrypto's check is one byte: garbage got past it
		}
		if z.CRStripped && !errors.Is(err, ErrTooLarge) && !errors.Is(err, ErrMethod) {
			return nil, fmt.Errorf("%w (%s)", err, crStrippedNote)
		}
		return nil, err
	}
	if !en.aeV2 && !en.toEnd && crc32.ChecksumIEEE(out) != en.CRC {
		if en.Encrypted && en.AES == 0 {
			return nil, ErrPassword
		}
		if z.CRStripped {
			return nil, fmt.Errorf("%w (%s)", ErrChecksum, crStrippedNote)
		}
		return nil, ErrChecksum
	}
	return out, nil
}

// crStrippedNote says why a member of a CR-stripped archive fails.
const crStrippedNote = "the archive lost its CR bytes in a text-mode transfer, some of them in this member's data"

// checkByte is what the last byte of a ZipCrypto header decrypts to: the
// CRC's high byte, or the time's when the CRC comes after the data.
func (en *Entry) checkByte() byte {
	if en.flags&8 != 0 {
		return byte(en.modTime >> 8)
	}
	return byte(en.CRC >> 24)
}

// inflate decompresses raw by method, to at most limit bytes.
func inflate(method uint16, raw []byte, limit int64) ([]byte, error) {
	var r io.Reader
	switch method {
	case Stored:
		if int64(len(raw)) > limit {
			return nil, ErrTooLarge
		}
		return raw, nil
	case Deflate:
		r = flate.NewReader(bytes.NewReader(raw))
	case Bzip2:
		r = bzip2.NewReader(bytes.NewReader(raw))
	case Zstd:
		d, err := zstd.NewReader(bytes.NewReader(raw), zstd.WithDecoderConcurrency(1), zstd.WithDecoderLowmem(true),
			zstd.WithDecoderMaxWindow(64<<20), zstd.WithDecoderMaxMemory(uint64(max(limit, 1)))) //nolint:gosec // positive
		if err != nil {
			return nil, fmt.Errorf("%w: zstd: %w", ErrFormat, err)
		}
		defer d.Close()
		r = d
	default:
		return nil, fmt.Errorf("%w: %s", ErrMethod, MethodName(method))
	}
	var buf bytes.Buffer
	n, err := io.Copy(&buf, io.LimitReader(r, limit+1))
	if n > limit || errors.Is(err, zstd.ErrDecoderSizeExceeded) {
		return nil, ErrTooLarge
	}
	if err != nil {
		return nil, fmt.Errorf("%w: %s: %w", ErrFormat, MethodName(method), err)
	}
	return buf.Bytes(), nil
}

// --- ZipCrypto (the traditional PKWARE cipher, APPNOTE 6.1) ---

type zipCrypto struct{ k0, k1, k2 uint32 }

func newZipCrypto(password []byte) zipCrypto {
	c := zipCrypto{0x12345678, 0x23456789, 0x34567890}
	for _, b := range password {
		c.update(b)
	}
	return c
}

func (c *zipCrypto) update(b byte) {
	c.k0 = crc32.IEEETable[(c.k0^uint32(b))&0xff] ^ (c.k0 >> 8)
	c.k1 = (c.k1+(c.k0&0xff))*134775813 + 1
	c.k2 = crc32.IEEETable[(c.k2^(c.k1>>24))&0xff] ^ (c.k2 >> 8)
}

func (c *zipCrypto) next(b byte) byte {
	t := (c.k2 & 0xffff) | 2
	p := b ^ byte((t*(t^1))>>8&0xff) //nolint:gosec // masked to a byte
	c.update(p)
	return p
}

// zipCryptoDecrypt decrypts raw (a 12-byte header, then the data) into a
// new slice. The header's last byte must decrypt to check.
func zipCryptoDecrypt(raw, password []byte, check byte) ([]byte, error) {
	if len(raw) < 12 {
		return nil, fmt.Errorf("%w: the encryption header is cut short", ErrFormat)
	}
	c := newZipCrypto(password)
	var last byte
	for _, b := range raw[:12] {
		last = c.next(b)
	}
	if last != check {
		return nil, ErrPassword
	}
	out := make([]byte, len(raw)-12)
	for i, b := range raw[12:] {
		out[i] = c.next(b)
	}
	return out, nil
}

// --- WinZip AES (AE-1, AE-2) ---

// aesDecrypt checks the password verifier and the authentication code
// and decrypts raw: salt, 2-byte verifier, ciphertext, 10-byte HMAC-SHA1.
func aesDecrypt(raw, password []byte, strength uint8) ([]byte, error) {
	if strength < 1 || strength > 3 {
		return nil, fmt.Errorf("%w: unknown AES strength", ErrFormat)
	}
	keyLen := 8 + 8*int(strength)
	saltLen := keyLen / 2
	if len(raw) < saltLen+2+10 {
		return nil, fmt.Errorf("%w: the AES member is cut short", ErrFormat)
	}
	dk := pbkdf2.Key(password, raw[:saltLen], 1000, 2*keyLen+2, sha1.New)
	if subtle.ConstantTimeCompare(dk[2*keyLen:], raw[saltLen:saltLen+2]) != 1 {
		return nil, ErrPassword
	}
	ct := raw[saltLen+2 : len(raw)-10]
	mac := hmac.New(sha1.New, dk[keyLen:2*keyLen])
	mac.Write(ct)
	if !hmac.Equal(mac.Sum(nil)[:10], raw[len(raw)-10:]) {
		return nil, ErrPassword // the two-byte verifier passed by chance, or the data is damaged
	}
	blk, err := aes.NewCipher(dk[:keyLen])
	if err != nil {
		return nil, err
	}
	// CTR with a little-endian counter that starts at 1.
	out := make([]byte, len(ct))
	var ctr, ks [16]byte
	for i := 0; i < len(ct); i += 16 {
		for j := range ctr {
			ctr[j]++
			if ctr[j] != 0 {
				break
			}
		}
		blk.Encrypt(ks[:], ctr[:])
		subtle.XORBytes(out[i:min(i+16, len(ct))], ct[i:min(i+16, len(ct))], ks[:])
	}
	return out, nil
}

// --- passwords ---

// Accepts reports whether password decrypts the archive's encrypted
// members: the smallest one is extracted (to at most limit bytes) and
// its checksum or authentication code checked. An archive with no
// encrypted member accepts nothing.
func (z *Zip) Accepts(data, password []byte, limit int64) bool {
	best := -1
	for i := range z.Entries {
		e := &z.Entries[i]
		if e.Encrypted && !e.Dir && (best < 0 || e.Packed < z.Entries[best].Packed) {
			best = i
		}
	}
	if best < 0 {
		return false
	}
	_, err := z.Extract(data, best, password, limit)
	return err == nil
}

// FindPassword tries each password of list and returns the first the
// archive accepts.
func (z *Zip) FindPassword(data []byte, list [][]byte, limit int64) ([]byte, bool) {
	for _, p := range list {
		if z.Accepts(data, p, limit) {
			return p, true
		}
	}
	return nil, false
}
