package obj

import (
	"fmt"
	"strings"
	"unicode/utf16"
	"unicode/utf8"

	"staticbench/internal/evidence"
)

// Bytes returns data[off:off+n] when the whole range is inside data. off and
// n are untrusted: overflow and huge values are rejected, never wrapped.
func Bytes(data []byte, off, n uint64) ([]byte, bool) {
	size := uint64(len(data))
	if off > size || n > size-off {
		return nil, false
	}
	return data[off : off+n], true
}

// Fits reports whether [off, off+n) lies inside a buffer of size bytes.
func Fits(size int64, off, n uint64) bool {
	if size < 0 {
		return false
	}
	s := uint64(size)
	return off <= s && n <= s-off
}

// CString reads a NUL-terminated string at off, scanning at most max bytes.
// ok is false when off is outside data or no NUL is found in range; the
// string read so far is still returned.
func CString(data []byte, off uint64, max int) (string, bool) {
	if off >= uint64(len(data)) {
		return "", false
	}
	b := data[off:]
	if len(b) > max {
		b = b[:max]
	}
	for i, c := range b {
		if c == 0 {
			return string(b[:i]), true
		}
	}
	return string(b), false
}

// FixedString trims a fixed-width, NUL-padded name field.
func FixedString(b []byte) string {
	for i, c := range b {
		if c == 0 {
			return string(b[:i])
		}
	}
	return string(b)
}

// UTF16 decodes little-endian UTF-16 code units.
// It makes one pass and one allocation (the result), where decoding via
// []uint16 and []rune made three: hostile resource trees name thousands of
// entries with 64 Ki-unit strings.
// Unpaired surrogates become U+FFFD, as utf16.Decode does.
func UTF16(b []byte) string {
	n := len(b) / 2
	ascii := true
	for i := range n {
		if b[2*i+1] != 0 || b[2*i] >= utf8.RuneSelf {
			ascii = false
			break
		}
	}
	var sb strings.Builder
	if ascii {
		sb.Grow(n)
		for i := range n {
			sb.WriteByte(b[2*i])
		}
		return sb.String()
	}
	sb.Grow(n * 3) // a BMP unit is at most 3 UTF-8 bytes; a pair is 4 for 2 units
	for i := 0; i < n; i++ {
		r := rune(b[2*i]) | rune(b[2*i+1])<<8
		if utf16.IsSurrogate(r) && i+1 < n {
			r2 := rune(b[2*i+2]) | rune(b[2*i+3])<<8
			if d := utf16.DecodeRune(r, r2); d != utf8.RuneError {
				sb.WriteRune(d)
				i++
				continue
			}
		}
		if utf16.IsSurrogate(r) {
			r = utf8.RuneError
		}
		sb.WriteRune(r)
	}
	return sb.String()
}

// I64 converts an untrusted unsigned file value to int64, clamping values
// past MaxInt64 (they never fit a file anyway).
func I64(v uint64) int64 {
	if v > 1<<63-1 {
		return 1<<63 - 1
	}
	return int64(v)
}

// U64 converts a non-negative offset or length to uint64; negatives give 0.
func U64(v int64) uint64 {
	if v < 0 {
		return 0
	}
	return uint64(v)
}

// Cut marks a value Clip cut short.
const Cut = "…"

// Clip cuts s to its first n characters and marks the cut with Cut; full
// is s's length in characters when it was cut, 0 when it is whole. The
// text is kept as it is: a control or hidden character stays in it, for
// the views to draw as an escape, so "a.exe\x00" and
// "a.exe" are two values.
func Clip(s string, n int) (v string, full int) {
	if len(s) <= n {
		return s, 0
	}
	if c := utf8.RuneCountInString(s); c > n {
		k := 0
		for i := range s {
			if k == n {
				return s[:i] + Cut, c
			}
			k++
		}
	}
	return s, 0
}

// L is a labelled span.
func L(off, n int64, label string) Loc { return Loc{Range: Range{off, n}, Label: label} }

// MaxAnomalies caps the anomalies kept per file; a hostile table can
// otherwise produce one per garbage entry. The last kept one is
// "too-many-anomalies".
const MaxAnomalies = 256

// Anomaly records a structural violation at off (-1 when not located).
func (f *File) Anomaly(code string, off int64, format string, args ...any) {
	switch n := len(f.Anomalies); {
	case n > MaxAnomalies:
		return
	case n == MaxAnomalies:
		code, off, format, args = "too-many-anomalies", -1, "more than %d", []any{MaxAnomalies}
	}
	f.Anomalies = append(f.Anomalies, Anomaly{Code: code, Detail: fmt.Sprintf(format, args...), Offset: off})
}

// Add records a feature, within the File's output budget (cost.go).
// Spans with no length are dropped.
func (f *File) Add(path, value, mirror string, spans ...Loc) {
	kept := spans[:0:0]
	for _, s := range spans {
		if s.Length > 0 && s.Offset >= 0 {
			kept = append(kept, s)
		}
	}
	n := len(path) + len(value) + len(mirror)
	for _, s := range kept {
		n += 16 + len(s.Label)
	}
	if !f.spend(n) {
		return
	}
	f.Features = append(f.Features, Feature{Path: path, Value: value, Mirror: mirror, Spans: kept})
}

// AddRegion records a region when it has bytes. Its name is cut to
// evidence.MaxRegionLabel characters: it is the sample's text, and only
// shown.
func (f *File) AddRegion(kind, name string, off, n int64) {
	if n > 0 && off >= 0 {
		name = evidence.ClipRegionLabel(name)
		if !f.spend(16 + len(kind) + len(name)) {
			return
		}
		f.Regions = append(f.Regions, Region{Kind: kind, Name: name, Range: Range{off, n}})
	}
}

// AddAnomalyFeatures records anomalies[from:] as path=<code> features, with
// a one-byte span at the anomaly's offset when that offset is inside the
// buffer (an anomaly often points at a table that is past the end).
func (f *File) AddAnomalyFeatures(path string, from int, size int64) {
	for _, a := range f.Anomalies[from:] {
		var spans []Loc
		if a.Offset >= 0 && a.Offset < size {
			spans = append(spans, L(a.Offset, 1, a.Detail))
		}
		f.Add(path, a.Code, "", spans...)
	}
}
