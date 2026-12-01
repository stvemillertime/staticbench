package evidence

// Span is a location in a buffer.
type Span struct {
	BufferID BufferID `json:"buffer"`
	Offset   int64    `json:"offset"` // file offset in that buffer
	Length   int64    `json:"length"`
	Label    string   `json:"label,omitempty"` // "$s1", "api call", "section .text"
}

// End is Offset+Length. Only meaningful for a Valid span.
func (s Span) End() int64 { return s.Offset + s.Length }

// Valid reports 0 <= Offset, 0 < Length and Offset+Length <= bufSize,
// without overflowing.
func (s Span) Valid(bufSize int64) bool {
	return s.Offset >= 0 && s.Length > 0 && bufSize >= 0 &&
		s.Offset <= bufSize && s.Length <= bufSize-s.Offset
}

// MaxRegionLabel is the most characters a region's name keeps as its
// value and its spans' labels. A region's name comes
// from the sample (a PE resource's type and name strings), and a hostile
// resource tree names 15,000 entries with 16,000-character strings: one
// label each was 700 MB of heap for a 353 KB file (33ab87d5…). The name
// is only shown; the region's key is the hash of its bytes.
const MaxRegionLabel = 80

// ClipRegionLabel cuts s to MaxRegionLabel characters and marks the cut
// with "…". A shorter s is returned as it is.
func ClipRegionLabel(s string) string {
	if len(s) <= MaxRegionLabel {
		return s
	}
	k := 0
	for i := range s {
		if k == MaxRegionLabel {
			return s[:i] + "…"
		}
		k++
	}
	return s
}
