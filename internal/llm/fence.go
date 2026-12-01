package llm

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Fence puts sample content in delimited data blocks.
// The boundary is random per request, so text
// in a sample cannot close a block it is in: it would have to know the
// boundary first. The fixed core tells the model that nothing between a
// BEGIN and its END is an instruction.
type Fence struct {
	Boundary string
}

// NewFence draws a boundary from r (crypto/rand when nil).
func NewFence(r io.Reader) (*Fence, error) {
	if r == nil {
		r = rand.Reader
	}
	var b [12]byte
	if _, err := io.ReadFull(r, b[:]); err != nil {
		return nil, fmt.Errorf("llm: fence boundary: %w", err)
	}
	return &Fence{Boundary: hex.EncodeToString(b[:])}, nil
}

// Begin and End are a block's delimiter lines.
func (f *Fence) Begin(label string) string {
	return "=====BEGIN DATA " + f.Boundary + " " + cleanLabel(label) + "====="
}

func (f *Fence) End() string { return "=====END DATA " + f.Boundary + "=====" }

// Block wraps content. A copy of the boundary inside content (which a
// sample could only hold by chance) is cut, so the block ends only where
// the host ends it. label is host text (a kind and where the data is
// from), never the sample's.
func (f *Fence) Block(label, content string) string {
	content = strings.ReplaceAll(content, f.Boundary, "[boundary removed]")
	var b strings.Builder
	b.WriteString(f.Begin(label))
	b.WriteByte('\n')
	b.WriteString(content)
	if !strings.HasSuffix(content, "\n") {
		b.WriteByte('\n')
	}
	b.WriteString(f.End())
	return b.String()
}

// Contains reports whether content is inside one of f's blocks in text.
func (f *Fence) Contains(text, content string) bool {
	begin := "=====BEGIN DATA " + f.Boundary
	for {
		i := strings.Index(text, begin)
		if i < 0 {
			return false
		}
		text = text[i:]
		j := strings.Index(text, f.End())
		if j < 0 {
			return false
		}
		if strings.Contains(text[:j], content) {
			return true
		}
		text = text[j:]
	}
}

// cleanLabel keeps a label on one line and out of the delimiter's way.
func cleanLabel(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, s)
	s = strings.ReplaceAll(s, "=", "-")
	if len(s) > 120 {
		s = s[:120]
	}
	return "(" + s + ")"
}

// Quote is a sample string as data: Go-quoted, so control bytes, invalid
// UTF-8 and line breaks are escapes and a string is always one line.
func Quote(s string) string {
	if !utf8.ValidString(s) {
		return strconv.QuoteToASCII(s)
	}
	return strconv.Quote(s)
}

// HexDump is b at off as hex and ASCII, 16 bytes a row.
func HexDump(b []byte, off int64) string {
	var sb strings.Builder
	for i := 0; i < len(b); i += 16 {
		row := b[i:min(i+16, len(b))]
		fmt.Fprintf(&sb, "%08x  ", off+int64(i))
		for j := range 16 {
			if j < len(row) {
				fmt.Fprintf(&sb, "%02x ", row[j])
			} else {
				sb.WriteString("   ")
			}
			if j == 7 {
				sb.WriteByte(' ')
			}
		}
		sb.WriteString(" |")
		for _, c := range row {
			if c >= 0x20 && c < 0x7f {
				sb.WriteByte(c)
			} else {
				sb.WriteByte('.')
			}
		}
		sb.WriteString("|\n")
	}
	return sb.String()
}
