package format

import (
	"bytes"
	"encoding/binary"
)

// The document checks below are the one reading of each header: Sniff
// names the format with them, the carver (internal/derive/carve) finds
// embedded documents and their lengths with them, and the native parsers
// (internal/parsers/{ole,pdf,rtf}) start from them.

// sniffWindow is how far into a buffer Sniff looks for a PDF header:
// readers accept one anywhere in the first 1024 bytes, and malicious
// documents use that.
const sniffWindow = 1024

var (
	pdfHead = []byte("%PDF-")
	pdfEOF  = []byte("%%EOF")
)

// PDFHeader reports whether d starts with a PDF header ("%PDF-1.7").
func PDFHeader(d []byte) bool {
	return len(d) >= 16 && string(d[:5]) == "%PDF-" && d[5] >= '1' && d[5] <= '9' && d[6] == '.' && d[7] >= '0' && d[7] <= '9'
}

// PDFStart is the offset of the PDF header in d's first 1024 bytes, or -1.
func PDFStart(d []byte) int64 {
	w := d[:min(len(d), sniffWindow)]
	for at := 0; ; {
		i := bytes.Index(w[at:], pdfHead)
		if i < 0 {
			return -1
		}
		at += i
		if PDFHeader(d[at:]) {
			return int64(at)
		}
		at++
	}
}

// PDFLen checks a PDF header at d[0] and returns the end of the last
// %%EOF before the next header (the end of d when there is none).
func PDFLen(d []byte) (int64, bool) {
	if !PDFHeader(d) {
		return 0, false
	}
	limit := len(d)
	if i := bytes.Index(d[5:], pdfHead); i >= 0 {
		limit = 5 + i
	}
	e := bytes.LastIndex(d[:limit], pdfEOF)
	if e < 0 {
		return int64(limit), true
	}
	e += len(pdfEOF)
	for e < limit && (d[e] == '\r' || d[e] == '\n') {
		e++
	}
	return int64(e), true
}

// OLEHeader checks a compound file header ([MS-CFB] 2.2) at d[0] and
// returns the sector size: 512 (version 3) or 4096 (version 4).
func OLEHeader(d []byte) (sector int64, ok bool) {
	le := binary.LittleEndian
	if len(d) < 512 || le.Uint32(d) != 0xe011cfd0 || le.Uint32(d[4:]) != 0xe11ab1a1 || le.Uint16(d[0x1c:]) != 0xfffe {
		return 0, false
	}
	shift := le.Uint16(d[0x1e:])
	if shift != 9 && shift != 12 {
		return 0, false
	}
	if n := le.Uint32(d[0x2c:]); n == 0 || n > 1<<16 {
		return 0, false
	}
	return 1 << shift, true
}

// OLELen checks a compound file header at d[0] and returns the end of
// the last sector its allocation table uses.
func OLELen(d []byte) (int64, bool) {
	ss, ok := OLEHeader(d)
	if !ok {
		return 0, false
	}
	le := binary.LittleEndian
	size := int64(len(d))
	nfat := int64(le.Uint32(d[0x2c:]))
	last := int64(-1) // the highest sector in use
	per := ss / 4
	for k := range min(nfat, 109) {
		sec := int64(le.Uint32(d[0x4c+4*k:]))
		at := (sec + 1) * ss
		if sec >= 0xfffffffa || at+ss > size {
			continue
		}
		last = max(last, sec)
		for e := per - 1; e >= 0; e-- {
			if le.Uint32(d[at+4*e:]) != 0xffffffff { // not FREESECT
				last = max(last, k*per+e)
				break
			}
		}
	}
	if last < 0 {
		return min(size, 2*ss), true
	}
	return (last + 2) * ss, true
}

// RTFHeader reports whether d starts an RTF document. Word reads "{\rt"
// as one, and malicious documents rarely spell out "{\rtf1".
func RTFHeader(d []byte) bool {
	return len(d) >= 5 && string(d[:4]) == `{\rt`
}
