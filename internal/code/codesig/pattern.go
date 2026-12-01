// Package codesig turns code into masked YARA-X hex patterns:
//
//   - The instruction normalizer keeps opcodes and registers and
//     wildcards what changes from one build or load address to the next:
//     displacements, immediates, relative branch targets, RIP-relative
//     offsets and relocated addresses.
//   - A function, or a set of its basic blocks, becomes a draft rule
//     as hex strings with ?? wildcards and bounded jumps over the
//     gaps between blocks, no import lines, compiled against the prelude.
//
// The package is pure: it reads bytes, a decoder, the function's graph
// and the xref index, and does no I/O. The prevalence scan and
// the code-reuse pivot run the rule through the wizard's corpus
// test (internal/ruletest) from the shell.
package codesig

import (
	"strconv"
	"strings"
)

// Pattern is a run of bytes with a nibble mask: Mask[i] is 0xFF for a
// fixed byte, 0x00 for a wildcard (??), 0xF0 when only the high nibble is
// fixed (A?) and 0x0F when only the low one is (?A). Bytes under a
// wildcard nibble are zero, so equal patterns compare equal.
type Pattern struct {
	Bytes []byte
	Mask  []byte
}

// Len is the pattern's length in bytes.
func (p Pattern) Len() int { return len(p.Bytes) }

// Fixed counts the fully fixed bytes.
func (p Pattern) Fixed() int {
	n := 0
	for _, m := range p.Mask {
		if m == 0xFF {
			n++
		}
	}
	return n
}

// LongestFixed is the longest run of fully fixed bytes: YARA-X picks its
// atoms from these.
func (p Pattern) LongestFixed() int {
	best, run := 0, 0
	for _, m := range p.Mask {
		if m == 0xFF {
			run++
			best = max(best, run)
		} else {
			run = 0
		}
	}
	return best
}

// fixed makes a pattern of b with every byte fixed.
func fixed(b []byte) Pattern {
	p := Pattern{Bytes: append([]byte(nil), b...), Mask: make([]byte, len(b))}
	for i := range p.Mask {
		p.Mask[i] = 0xFF
	}
	return p
}

// wild wildcards bytes [lo, hi) of p (clamped).
func (p Pattern) wild(lo, hi int) {
	lo, hi = max(lo, 0), min(hi, len(p.Bytes))
	for i := lo; i < hi; i++ {
		p.Mask[i], p.Bytes[i] = 0, 0
	}
}

// clear wildcards the bits of m at byte i, by nibble: any bit of a nibble
// in m wildcards the whole nibble.
func (p Pattern) clear(i int, m byte) {
	if i < 0 || i >= len(p.Bytes) {
		return
	}
	if m&0x0F != 0 {
		p.Mask[i] &^= 0x0F
	}
	if m&0xF0 != 0 {
		p.Mask[i] &^= 0xF0
	}
	p.Bytes[i] &= p.Mask[i]
}

// Append adds q's bytes after p's.
func (p *Pattern) Append(q Pattern) {
	p.Bytes = append(p.Bytes, q.Bytes...)
	p.Mask = append(p.Mask, q.Mask...)
}

// Slice is p's bytes [lo, hi).
func (p Pattern) Slice(lo, hi int) Pattern {
	return Pattern{Bytes: p.Bytes[lo:hi], Mask: p.Mask[lo:hi]}
}

// Trim drops the bytes that are not fully fixed from both ends: a YARA-X
// hex pattern cannot start or end with a wildcard. It returns the
// trimmed pattern and how many bytes were dropped at the front.
func (p Pattern) Trim() (Pattern, int) {
	lo, hi := 0, len(p.Mask)
	for lo < hi && p.Mask[lo] != 0xFF {
		lo++
	}
	for hi > lo && p.Mask[hi-1] != 0xFF {
		hi--
	}
	return p.Slice(lo, hi), lo
}

// maxQuestion is the longest run of ?? written out; longer runs are a
// fixed jump [n], which YARA-X treats the same.
const maxQuestion = 4

const hexUpper = "0123456789ABCDEF"

// Hex writes p as YARA-X hex tokens, without braces: "55 48 8B ?? ?5".
func (p Pattern) Hex() string {
	var b strings.Builder
	b.Grow(3 * len(p.Bytes))
	writeHex(&b, p)
	return b.String()
}

func writeHex(b *strings.Builder, p Pattern) {
	sep := func() {
		if b.Len() > 0 {
			b.WriteByte(' ')
		}
	}
	for i := 0; i < len(p.Bytes); i++ {
		m, v := p.Mask[i], p.Bytes[i]
		if m == 0 {
			j := i
			for j < len(p.Bytes) && p.Mask[j] == 0 {
				j++
			}
			if n := j - i; n > maxQuestion {
				sep()
				b.WriteString("[" + strconv.Itoa(n) + "]")
				i = j - 1
				continue
			}
		}
		sep()
		if m&0xF0 != 0 {
			b.WriteByte(hexUpper[v>>4])
		} else {
			b.WriteByte('?')
		}
		if m&0x0F != 0 {
			b.WriteByte(hexUpper[v&0x0F])
		} else {
			b.WriteByte('?')
		}
	}
}

// Match reports whether p matches data at its start (tests, and the
// shell's check that a pattern still matches the bytes it came from).
func (p Pattern) Match(data []byte) bool {
	if len(data) < len(p.Bytes) {
		return false
	}
	for i, m := range p.Mask {
		if data[i]&m != p.Bytes[i] {
			return false
		}
	}
	return true
}

// Join writes stretches of masked code that lie apart in the file as
// one hex pattern, without braces: gaps[i] is how many bytes lie between
// ps[i-1] and ps[i] (gaps[0] is not read), written as a bounded jump
// (jumpBounds), as Build writes the gap between two blocks of a
// signature, so a cart item and the rule of the same code are the same
// pattern. A stretch's own wildcards stay as they are beside the jump
// (YARA-X 1.23.0 takes wildcards beside a jump and two jumps in a row:
// checked); at the pattern's ends they are dropped. It returns the
// pattern's bytes (jumps at their low bound), how many are fixed and
// the longest fixed run (MinFixed, MinAtom); hex is "" when nothing
// fixed is left.
func Join(ps []Pattern, gaps []int) (hex string, bytes, fixed, atom int) {
	var t []tok
	for i, p := range ps {
		if i > 0 && i < len(gaps) && gaps[i] > 0 {
			lo, hi := jumpBounds(gaps[i])
			t = append(t, tok{jump: true, jlo: lo, jhi: hi})
		}
		for k := range p.Bytes {
			t = append(t, tok{b: p.Bytes[k], m: p.Mask[k]})
		}
	}
	if t, _ = trimToks(t); len(t) == 0 {
		return "", 0, 0, 0
	}
	bytes, fixed, atom = measure(t)
	return strings.Join(strings.Fields(render(t)), " "), bytes, fixed, atom
}
