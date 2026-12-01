package strx

import (
	"sync"
	"unicode"
	"unicode/utf8"
)

// This file is the Unicode half of strx (Options.Unicode): UTF-16LE runs
// that hold characters beyond ASCII, and UTF-8 runs with at least one
// multibyte character. Both use the same character classes and the same
// acceptance rule (accept), which exists because random, compressed and
// encrypted bytes decode as plausible text: a random UTF-16 code unit is a
// CJK ideograph or a Hangul syllable half the time, and a random two-byte
// UTF-8 sequence is a Greek, Cyrillic, Hebrew or Arabic letter almost half
// the time. unicode_test.go measures the rule (TestUnicodeNoise,
// TestUnicodeRecall).
//
// A run is a maximal stretch of allowed characters: printable ASCII plus
// the letters of Latin (Latin-1 Supplement, Extended-A, the Vietnamese,
// pinyin and Romanian letters of Extended-B and Additional), Greek,
// Cyrillic, Armenian, Hebrew, Arabic, CJK (Han, Kana) and Hangul, the
// accents decomposed Latin uses, and the usual non-ASCII punctuation and
// spaces (Latin-1 symbols, General Punctuation, currency, letterlike,
// arrows, CJK punctuation, fullwidth forms, and the invisible format
// characters the views show as escapes). Never controls,
// surrogates, private use or characters outside the BMP. A run is cut
// where its letters change script, and each piece is judged alone:
//
//   - at least MinLen characters, one of them not ASCII; two in three of
//     them letters, digits or spaces;
//   - no table: no seven characters in a row each one more than the last,
//     no five non-ASCII in a row that climb or repeat by steps of 0 to 2,
//     under one in three non-ASCII characters a repeat of one of the
//     two before it, and, with no ASCII letter, not six letters or more
//     (Armenian: five) that only rise or only fall;
//   - in UTF-8, a control byte (a NUL, a newline) or the buffer's edge on
//     both sides; in UTF-16, not a lone non-ASCII character in front of an
//     ASCII string (a size field before it);
//   - accent marks only after a Latin letter;
//   - Latin: every accented letter touches another letter, no more of them
//     than ASCII letters, their words cased as words are (lower,
//     Capitalized, UPPER) with no letter three times in a row, and half of
//     those words three letters long or more;
//   - Greek, Cyrillic, Armenian: the same casing; Greek, Cyrillic,
//     Armenian, Hebrew, Arabic: a word of three letters or more, three in
//     four letters in everyday use (common);
//   - CJK and Hangul: two ideographs, kana or syllables side by side, four
//     in five in the common tiers of GB 2312, JIS X 0208, Big5 and KS X
//     1001 (common_cjk.go), not all in one block of 256 code points; in
//     UTF-16, a code unit with a zero high byte (a NUL, a length, a
//     control) or the buffer's edge on both sides, and not ASCII read one
//     byte off (units of two printable bytes, or a printable and a NUL);
//   - punctuation only (no non-ASCII letter): only the usual symbols, at
//     least three ASCII letters, at most one non-ASCII character in four.

// Three rules more are the wide lanes' own (strx.go), Unicode or not: no
// Wide string starts in a range the caller bars (Options.NoWide, the code
// sections); where the caller asks (Options.WideNUL, an ELF or a Mach-O)
// a zero code unit or the end of the input follows it; and a
// printable-ASCII wide run that is a table of numbers is not one
// (risingTable). And no UTF-8 string starts in a range barred to it
// (Options.NoUTF8, the code of an ELF or a native PE).
//
// Plain ASCII runs keep coming from the ASCII and wide passes unchanged, so
// a Unicode string is reported besides the ASCII pieces those passes find
// inside it, never instead of them: an existing string, and its evidence
// key, never disappears.

// Character class bits.
const (
	cAllowed = 1 << 7 // may be part of a run
	cText    = 1 << 6 // a letter, a mark, a digit or a space
	cLetter  = 1 << 5 // a letter or a mark
	cNeutral = 1 << 4 // not a letter: a usual symbol, may be a run's only non-ASCII
	cCommon  = 1 << 4 // a letter: in everyday use (common, below)
	cScript  = 0x0f   // the script of a letter or its block's punctuation
)

// Scripts, in a class's cScript bits.
const (
	scNone uint8 = iota
	scLatin
	scGreek
	scCyrillic
	scArmenian
	scHebrew
	scArabic
	scCJK
	scHangul
)

// classes is the class of every BMP code point, built on first use (about
// a millisecond) so a process that never asks for Unicode strings never
// pays for it.
var classes = sync.OnceValue(func() *[1 << 16]uint8 {
	var t [1 << 16]uint8
	for r := range rune(1 << 16) {
		t[r] = classify(r)
	}
	return &t
})

// scriptBlocks are the blocks whose letters count for a script.
var scriptBlocks = []struct {
	lo, hi rune
	script uint8
}{
	{0x00C0, 0x017F, scLatin}, // Latin-1 letters, Extended-A
	{0x01A0, 0x01A1, scLatin}, // Vietnamese horned o and u: of Extended-B,
	{0x01AF, 0x01B0, scLatin}, // mostly noise, only these, pinyin and Romanian
	{0x01CE, 0x01CE, scLatin}, // pinyin tones, lower case
	{0x01D0, 0x01D0, scLatin},
	{0x01D2, 0x01D2, scLatin},
	{0x01D4, 0x01D4, scLatin},
	{0x01D6, 0x01D6, scLatin},
	{0x01D8, 0x01D8, scLatin},
	{0x01DA, 0x01DA, scLatin},
	{0x01DC, 0x01DC, scLatin},
	{0x0218, 0x021B, scLatin}, // Romanian comma below
	{0x1EA0, 0x1EF9, scLatin}, // Vietnamese
	{0x0370, 0x03FF, scGreek},
	{0x1F00, 0x1FFF, scGreek},
	{0x0400, 0x052F, scCyrillic},
	{0x0530, 0x058F, scArmenian},
	{0x0590, 0x05FF, scHebrew},
	{0x0600, 0x06FF, scArabic},
	{0x0750, 0x077F, scArabic},
	{0x3040, 0x30FF, scCJK}, // Hiragana, Katakana
	{0x31F0, 0x31FF, scCJK},
	{0x3400, 0x4DBF, scCJK},
	{0x4E00, 0x9FFF, scCJK},
	{0xF900, 0xFAFF, scCJK},
	{0xFF66, 0xFF9F, scCJK}, // halfwidth Katakana
	{0x1100, 0x11FF, scHangul},
	{0x3130, 0x318F, scHangul},
	{0xAC00, 0xD7A3, scHangul},
}

// neutralBlocks are non-ASCII punctuation, symbols and spaces that may sit
// in a run of any script.
var neutralBlocks = [][2]rune{
	{0x00A0, 0x00BF}, // Latin-1 punctuation and symbols
	{0x00D7, 0x00D7}, // multiplication sign
	{0x00F7, 0x00F7}, // division sign
	{0x2010, 0x2027}, // dashes, quotes, bullets, ellipsis
	{0x2030, 0x205E},
	{0x20A0, 0x20C0}, // currency
	{0x2100, 0x214F}, // letterlike: numero, trade mark
	{0x2190, 0x21FF}, // arrows
	{0x3000, 0x303F}, // CJK punctuation
	{0xFF01, 0xFF65}, // fullwidth ASCII, halfwidth CJK punctuation
}

// usualNeutral are the symbols a run with no non-ASCII letter may hold:
// "Copyright © 2024", "50 °C", "10 €", “quotes”.
var usualNeutral = [][2]rune{
	{0x00A0, 0x00A0}, {0x00A9, 0x00A9}, {0x00AB, 0x00AB}, {0x00AE, 0x00AE}, {0x00B0, 0x00B1},
	{0x00B7, 0x00B7}, {0x00BB, 0x00BB}, {0x00A3, 0x00A3}, {0x00A5, 0x00A5},
	{0x2013, 0x2014}, {0x2018, 0x201D}, {0x2022, 0x2022}, {0x2026, 0x2026},
	{0x20AC, 0x20AC}, {0x2116, 0x2116}, {0x2122, 0x2122},
	{0x200B, 0x200F}, {0x202A, 0x202E}, {0x2060, 0x2060}, {0x2066, 0x2069},
}

// accentMarks are the combining marks decomposed (NFD) Latin text uses:
// grave to macron, breve to diaeresis, ring to caron, dot below, cedilla,
// ogonek (macOS file names are NFD).
var accentMarks = [][2]rune{{0x0300, 0x0304}, {0x0306, 0x0308}, {0x030A, 0x030C}, {0x0323, 0x0323}, {0x0327, 0x0328}}

// anchorChars are the non-ASCII characters anchored ASCII text may hold
// freely (piece): Latin-1 (symbols, punctuation and letters), General
// Punctuation, currency, and of the letterlike symbols only numero and
// trade mark: U+2100 and U+2101 (bytes 00 21, 01 21) are separators in
// tables of wide strings ("Links℀Number of blocks"), not text.
var anchorChars = [][2]rune{{0x00A0, 0x00FF}, {0x2010, 0x205E}, {0x20A0, 0x20C0}, {0x2116, 0x2116}, {0x2122, 0x2122}}

// hiddenFormat are the invisible format characters a run may hold (a
// right-to-left override in a file name is worth seeing); the views draw
// them as escapes.
var hiddenFormat = [][2]rune{{0x200B, 0x200F}, {0x202A, 0x202E}, {0x2060, 0x2060}, {0x2066, 0x2069}}

func inRanges(r rune, rs [][2]rune) bool {
	for _, b := range rs {
		if r >= b[0] && r <= b[1] {
			return true
		}
	}
	return false
}

func classify(r rune) uint8 {
	switch {
	case r == '\t' || r == ' ' || r >= '0' && r <= '9':
		return cAllowed | cText
	case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z':
		return cAllowed | cText | cLetter | cCommon
	case r > 0x20 && r < 0x7f:
		return cAllowed
	case r < 0xA0, r >= 0xD800 && r <= 0xF8FF, r == 0xFEFF, r >= 0xFFF0:
		return 0 // controls, surrogates, private use, BOM, specials
	case inRanges(r, accentMarks):
		return cAllowed | cText | cLetter | cCommon // decomposed accents, of any script
	case r >= 0x0300 && r <= 0x036F:
		return 0 // the other combining marks are noise far more often than text
	case inRanges(r, hiddenFormat):
		return cAllowed | cNeutral
	case !unicode.IsGraphic(r):
		return 0 // unassigned, or a format character not listed
	}
	for _, b := range scriptBlocks {
		if r < b.lo || r > b.hi {
			continue
		}
		if unicode.IsLetter(r) || unicode.IsMark(r) || unicode.IsNumber(r) {
			c := cAllowed | cText | cLetter | b.script
			if common(r, b.script) {
				c |= cCommon
			}
			return c
		}
		return cAllowed | b.script // the block's punctuation belongs to its script
	}
	switch {
	case inRanges(r, neutralBlocks) && unicode.IsSpace(r):
		return cAllowed | cText | cNeutral
	case inRanges(r, usualNeutral):
		return cAllowed | cNeutral
	case inRanges(r, neutralBlocks):
		return cAllowed
	}
	return 0
}

// common reports whether a letter of script is in everyday use: for CJK
// and Hangul the common tiers (common_cjk.go) and kana; for Greek the
// modern monotonic letters; for Cyrillic the basic block (Russian,
// Ukrainian, Belarusian, Serbian, Macedonian, Bulgarian) and Ґ; for Hebrew
// the letters and vowel points; for Arabic the letters, vowel marks and
// digits of Arabic, Persian and Urdu. Historic, liturgical and rare
// national letters are not: 16-bit tables in a binary decode as them far
// more often than text does ("үӋӛҫһӫ", "ἐἔἜἑἝἓἛ").
func common(r rune, script uint8) bool {
	switch script {
	case scLatin, scArmenian:
		return true
	case scGreek:
		return r >= 0x0386 && r <= 0x03CE
	case scCyrillic:
		return r >= 0x0410 && r <= 0x044F || inRanges(r, cyrillicExtra)
	case scHebrew:
		return r >= 0x05B0 && r <= 0x05C7 || r >= 0x05D0 && r <= 0x05EA
	case scArabic:
		return r >= 0x0621 && r <= 0x063A || r >= 0x0641 && r <= 0x0652 || r >= 0x0660 && r <= 0x0669 ||
			r >= 0x06F0 && r <= 0x06F9 || inRanges(r, arabicExtra)
	case scCJK, scHangul:
		switch {
		case r >= 0x4E00 && r <= 0x9FFF:
			o := r - 0x4E00
			return commonHan[o>>3]&(1<<(o&7)) != 0
		case r >= 0xAC00 && r <= 0xD7A3:
			o := r - 0xAC00
			return commonHangul[o>>3]&(1<<(o&7)) != 0
		case r >= 0x3040 && r <= 0x30FF:
			return true
		}
	}
	return false
}

// cyrillicExtra are the letters beyond А-я that are frequent in their
// languages: Ё, Ukrainian Є, І, Ї, Ґ, Belarusian Ў. The other national
// letters (Ђ, Ѓ, Ѕ, Ј, Љ, ...) sit at 0x0400-0x040F, where tables of
// small numbers land, so they count as rare.
var cyrillicExtra = [][2]rune{
	{0x0401, 0x0401}, {0x0451, 0x0451}, {0x0404, 0x0404}, {0x0454, 0x0454}, {0x0406, 0x0407},
	{0x0456, 0x0457}, {0x040E, 0x040E}, {0x045E, 0x045E}, {0x0490, 0x0491},
}

// arabicExtra are the Persian and Urdu letters beyond the Arabic ones.
var arabicExtra = [][2]rune{
	{0x0679, 0x0679}, {0x067E, 0x067E}, {0x0686, 0x0686}, {0x0688, 0x0688}, {0x0691, 0x0691},
	{0x0698, 0x0698}, {0x06A9, 0x06A9}, {0x06AF, 0x06AF}, {0x06BA, 0x06BA}, {0x06BE, 0x06BE},
	{0x06C1, 0x06C1}, {0x06CC, 0x06CC}, {0x06D2, 0x06D2},
}

// urun is a Unicode run in progress: its first byte, the byte just past
// its last character (UTF-8), and its length in characters. non is set
// once a non-ASCII character joined, alpha once one below U+3000 did (not
// CJK, Hangul or their punctuation); split while the run goes on from
// one that MaxLen cut, so its left edge is no boundary to judge.
type urun struct {
	start, end, n     int
	non, alpha, split bool
}

// scanUni is scan with the Unicode lanes: the same fused pass, with each
// lane's common case written in line (a call per lane per byte cost more
// than the lanes themselves).
func (s *scanner) scanUni(from, to int) {
	d, cls := s.data, s.cls
	for i := from; i < to; i++ {
		c := d[i]
		pc := printable[c]
		// The UTF-8 lane goes first: a lead byte takes the ASCII run in
		// progress as its prefix before the ASCII lane ends it.
		switch r := &s.u8; {
		case s.need > 0 || c >= 0xC2 && c <= 0xEF:
			s.scanUTF8(i)
		case r.n == 0 && !r.split && s.ascii:
			// Dormant: no multibyte character yet, so the run is the
			// ASCII lane's.
		case pc:
			if r.n == 0 {
				r.start = i
			}
			r.n++
			r.end = i + 1
			if r.n == s.max {
				s.flushUTF8(true)
			}
		default:
			s.breakUTF8()
		}
		if s.ascii {
			if pc {
				if s.a.n == 0 {
					s.a.start = i
				}
				s.a.n++
				if s.a.n == s.max {
					s.flushASCII()
					s.aSplit = true
				}
			} else {
				if s.a.n > 0 {
					s.flushASCII()
				}
				s.aSplit = false
			}
		}
		if s.wide {
			// One class lookup serves both UTF-16LE lanes: a printable
			// ASCII unit extends both, another allowed one only the
			// Unicode lane, and the rest end both.
			p := i & 1
			var cl uint8
			var u uint16
			if i+1 < len(d) {
				u = uint16(c) | uint16(d[i+1])<<8
				cl = cls[u]
			}
			w, r := &s.w[p], &s.u[p]
			if cl&cAllowed != 0 {
				if r.n == 0 {
					r.start = i
				}
				r.n++
				if u < 0x80 {
					if w.n == 0 {
						w.start = i
					}
					if w.n++; w.n == s.max {
						s.flushWide(p)
					}
				} else {
					if w.n > 0 {
						s.flushWide(p)
					}
					r.non = true
					r.alpha = r.alpha || u < 0x3000
				}
				if r.n == s.max {
					s.flushWide16(p, true)
				}
			} else {
				if w.n > 0 {
					s.flushWide(p)
				}
				if r.n > 0 {
					s.flushWide16(p, false)
				} else if r.split {
					s.segs = s.segs[:0]
					s.settle(&s.pendW[p], s.cutW[p]) // the tail of a cut run
					s.cutW[p] = s.cutW[p][:0]
				}
				r.split = false
			}
		}
	}
}

// flushWide16 judges lane p's run; cut says MaxLen ended it.
func (s *scanner) flushWide16(p int, cut bool) {
	r := s.u[p]
	s.u[p] = urun{split: cut}
	s.segs = s.segs[:0]
	prev := s.cutW[p]
	defer func() {
		s.settle(&s.pendW[p], prev)
		s.cutW[p] = s.cutW[p][:0]
		if cut {
			s.cutW[p] = append(s.cutW[p], s.segs...)
		}
	}()
	if r.n < s.min || !r.non {
		return
	}
	d := s.data
	end := r.start + 2*r.n
	left := r.split || r.start < 2 || d[r.start-1] == 0
	right := cut || end+1 >= len(d) || d[end+1] == 0
	if !r.alpha && !(left && right) {
		return // all its pieces are CJK or Hangul, and need both edges
	}
	s.rs = s.rs[:0]
	for k := r.start; k < end; k += 2 {
		s.rs = append(s.rs, rune(d[k])|rune(d[k+1])<<8)
	}
	s.accept(left, right, false, func(lo, hi int) {
		if barred(s.noWide, int64(r.start+2*lo)) {
			return
		}
		if s.wideNUL && !(cut && hi == len(s.rs)) && !terminated(d, r.start+2*hi) {
			return
		}
		st := String{
			Offset: int64(r.start + 2*lo),
			Len:    int64(2 * (hi - lo)),
			Kind:   Wide,
			Value:  string(s.rs[lo:hi]),
		}
		s.out = append(s.out, st)
		s.segs = append(s.segs, [2]int64{st.Offset, st.End()})
	})
}

// scanUTF8 advances the UTF-8 lane over byte i.
func (s *scanner) scanUTF8(i int) {
	c := s.data[i]
	r := &s.u8
	if s.need > 0 {
		if c&0xC0 == 0x80 {
			s.cp = s.cp<<6 | rune(c&0x3F)
			if s.need--; s.need > 0 {
				return
			}
			// An overlong three-byte form (below U+0800) and every code
			// point a run may not hold get a zero class.
			var cl uint8
			if s.cp >= 0x800 || i-s.seq == 1 {
				cl = s.cls[s.cp]
			}
			if cl&cAllowed == 0 {
				s.breakUTF8()
				return
			}
			switch {
			case s.dormant && s.pre.n > 0:
				r.start, r.n, r.split = s.pre.start, s.pre.n, s.pre.split
			case s.dormant:
				r.start, r.split = s.seq, s.pre.split
			case r.n == 0:
				r.start = s.seq
			}
			r.n++
			r.end = i + 1
			r.non = true
			if r.n == s.max {
				s.flushUTF8(true)
			}
			return
		}
		s.need = 0 // a broken sequence ends the run; c starts afresh
		s.breakUTF8()
	}
	dormant := r.n == 0 && !r.split && s.ascii
	switch {
	case printable[c]:
		if dormant {
			return // the ASCII lane's
		}
		if r.n == 0 {
			r.start = i
		}
		r.n++
		r.end = i + 1
		if r.n == s.max {
			s.flushUTF8(true)
		}
	case c >= 0xC2 && c <= 0xDF:
		s.need, s.cp, s.seq = 1, rune(c&0x1F), i
		s.lead(dormant)
	case c >= 0xE0 && c <= 0xEF:
		s.need, s.cp, s.seq = 2, rune(c&0x0F), i
		s.lead(dormant)
	default:
		s.breakUTF8()
	}
}

// lead notes, at a lead byte, whether the UTF-8 lane is dormant and, if
// it is, the ASCII run in progress that a completed character extends.
func (s *scanner) lead(dormant bool) {
	s.dormant = dormant
	if dormant {
		s.pre = urun{start: s.a.start, n: s.a.n, split: s.aSplit}
	}
}

// breakUTF8 ends the UTF-8 run at a byte or a sequence it may not hold.
func (s *scanner) breakUTF8() {
	if s.u8.n > 0 {
		s.flushUTF8(false)
	} else {
		if s.u8.split && s.a.n > 0 {
			s.flushASCII() // the byte ends the ASCII run too: hold it first
		}
		s.segs = s.segs[:0]
		s.settle(&s.pend8, s.cut8) // a lead byte that came to nothing, or a cut run's tail
		s.cut8 = s.cut8[:0]
	}
	s.u8.split = false
}

// settle releases the held plain strings that no Unicode string in segs
// holds, and drops the rest: one command is one row, not the Unicode
// string and its ASCII pieces besides it.
func (s *scanner) settle(pend *[]String, cut [][2]int64) {
	for _, p := range *pend {
		inside := false
		for _, gs := range [2][][2]int64{s.segs, cut} {
			for _, g := range gs {
				inside = inside || p.Offset >= g[0] && p.End() <= g[1]
			}
		}
		if !inside {
			s.out = append(s.out, p)
		}
	}
	*pend = (*pend)[:0]
}

// flushUTF8 judges the UTF-8 run; cut says MaxLen ended it. A sequence in
// progress is no part of the run and is left to finish.
func (s *scanner) flushUTF8(cut bool) {
	if !cut && s.a.n > 0 && s.a.start+s.a.n == s.u8.end {
		// The byte that ends the run ends the ASCII run at its tail too:
		// flush that first, so it is held for settle.
		s.flushASCII()
	}
	r := s.u8
	s.u8 = urun{split: cut}
	s.segs = s.segs[:0]
	prev := s.cut8
	defer func() {
		s.settle(&s.pend8, prev)
		s.cut8 = s.cut8[:0]
		if cut {
			s.cut8 = append(s.cut8, s.segs...)
		}
	}()
	if r.n < s.min || !r.non {
		return
	}
	d := s.data
	left := r.split || r.start == 0 || d[r.start-1] < 0x20
	right := cut || r.end == len(d) || d[r.end] < 0x20
	s.rs, s.offs = s.rs[:0], s.offs[:0]
	for k := r.start; k < r.end; {
		ch, n := utf8.DecodeRune(d[k:r.end])
		s.rs = append(s.rs, ch)
		s.offs = append(s.offs, k)
		k += n
	}
	s.offs = append(s.offs, r.end)
	s.accept(left, right, true, func(lo, hi int) {
		a, b := s.offs[lo], s.offs[hi]
		if barred(s.noUTF8, int64(a)) {
			return // its ASCII strings are released (settle)
		}
		s.out = append(s.out, String{Offset: int64(a), Len: int64(b - a), Kind: UTF8, Value: string(d[a:b])})
		s.segs = append(s.segs, [2]int64{int64(a), int64(b)})
	})
}

// accept cuts s.rs where its letters change script and calls emit with
// each piece [lo, hi) that passes the rule. left and right say whether the
// run's edges are boundaries; a cut is none. edges asks for both
// boundaries whatever the script (UTF-8); otherwise only CJK and Hangul
// need them.
func (s *scanner) accept(left, right, edges bool, emit func(lo, hi int)) {
	rs := s.rs
	lo, script := 0, scNone
	for i, r := range rs {
		sc := s.cls[r] & cScript
		if sc == scNone || sc == script {
			continue
		}
		if script != scNone {
			if s.piece(rs[lo:i], script, lo == 0 && left, false, edges) {
				emit(lo, i)
			}
			lo = i
		}
		script = sc
	}
	if s.piece(rs[lo:], script, lo == 0 && left, right, edges) {
		emit(lo, len(rs))
	}
}

// piece applies the rule (the top of this file) to one piece of a run,
// whose letters are all of script.
func (s *scanner) piece(rs []rune, script uint8, left, right, edges bool) bool {
	if len(rs) < s.min || edges && !(left && right) {
		return false
	}
	var non, odd, text, asciiLetters, letters, commons, misread, word, maxWord, isolated, climb, repeats int
	var asciiWord, asciiWords, foreign int // ASCII words of 3+ letters; non-ASCII beyond anchorChars
	lastNon := [2]rune{-1, -1}             // the last two non-ASCII characters
	prev, lowBlock, highBlock := rune(-1), rune(0xFF), rune(0)
	alphabet := 0 // characters in a row, each one more than the last
	lastLetter, rising, falling := rune(-1), true, true
	for i, r := range rs {
		c := s.cls[r]
		if i > 0 && r == rs[i-1]+1 {
			if alphabet++; alphabet >= 7 {
				return false // a character table: "ghijklmnop", ")*+,-./012"
			}
		} else {
			alphabet = 0
		}
		if c&cText != 0 {
			text++
		}
		if r < 0x80 {
			if c&cLetter != 0 {
				asciiLetters++
				asciiWord++
			} else {
				asciiWord = 0
			}
			if asciiWord == 3 {
				asciiWords++
			}
			word, prev, climb = 0, -1, 0
			continue
		}
		asciiWord = 0
		if !inRanges(r, anchorChars) {
			foreign++
		}
		non++
		if r == lastNon[0] || r == lastNon[1] {
			repeats++
		}
		lastNon = [2]rune{r, lastNon[0]}
		if d := r - prev; prev >= 0 && d >= 0 && d <= 2 {
			if climb++; climb >= 4 {
				return false
			}
		} else {
			climb = 0
		}
		prev = r
		switch {
		case c&cLetter != 0 && c&cScript == scNone: // an accent mark, after a Latin letter
			if script != scNone && script != scLatin || !s.letterAt(rs, i-1) {
				return false
			}
			continue
		case c&cLetter == 0:
			if c&cNeutral == 0 {
				odd++
			}
			word = 0
			continue
		}
		letters++
		if lastLetter >= 0 {
			rising, falling = rising && r > lastLetter, falling && r < lastLetter
		}
		lastLetter = r
		word++
		maxWord = max(maxWord, word)
		if script == scLatin && !s.letterAt(rs, i-1) && !s.letterAt(rs, i+1) {
			isolated++
		}
		if c&cCommon != 0 {
			commons++
		}
		if script == scCJK || script == scHangul {
			hi, lo := byte(r>>8), byte(r) //nolint:gosec // the two bytes of a BMP code unit
			if printable[hi] && (printable[lo] || lo == 0) {
				misread++
			}
			lowBlock, highBlock = min(lowBlock, r>>8), max(highBlock, r>>8)
		}
	}
	if non == 0 || 3*text < 2*len(rs) {
		return false
	}
	if ordered := 6; asciiLetters == 0 && (rising || falling) {
		// A sorted table of 16-bit numbers: its letters only rise, or only
		// fall, and no ASCII letter sits among them ("ԱԳԵԷԹ", "ЂЄІЈЊЌ").
		// Five letters of a word do that by chance ("Вверх"), six hardly
		// ever; Armenian, where tables of numbers near 0x0540 land and
		// text in a binary is rare, is asked five.
		if script == scArmenian {
			ordered = 5
		}
		if letters >= ordered {
			return false
		}
	}
	if !edges && non == 1 && rs[0] >= 0x80 {
		// A UTF-16 field (a size, an offset) before a wide ASCII string:
		// "ąpowershell.exe", "»WindowsPowerShell" in LNK shell items.
		return false
	}
	if foreign == 0 && asciiWords >= 3 && asciiLetters >= 2*non {
		// Anchored: ASCII text of three words or more, with a few Latin-1
		// or punctuation characters in it, is text whatever those are,
		// mojibake included ('§±§Ú§ã§î.pdf', a Russian name read as
		// Latin-1, in a PowerShell command). Noise gives no such words.
		return true
	}
	if 3*repeats >= non {
		return false
	}
	switch script {
	case scNone:
		return odd == 0 && asciiLetters >= 3 && 4*non <= len(rs) && s.words(rs, false)
	case scLatin:
		return isolated == 0 && letters <= asciiLetters && s.words(rs, true)
	case scGreek, scCyrillic, scArmenian:
		if !s.words(rs, false) {
			return false
		}
	case scCJK, scHangul:
		// In UTF-16, ASCII text read one byte off is ideographs, each
		// unit two printable bytes ("_t" is U+745F), and so is wide
		// ASCII ("P\0a\0" from its NUL is U+5000 U+6100); real CJK text
		// has about one in five such units. Real text spreads over the
		// blocks of 256 code points; a table does not.
		return maxWord >= 2 && 5*commons >= 4*letters && left && right && (edges || misread < letters-1) &&
			(letters < 3 || lowBlock != highBlock)
	}
	return maxWord >= 3 && 4*commons >= 3*letters
}

// words reports whether every word holding a non-ASCII letter (or an
// accent mark) is cased as words are, lower, Capitalized or UPPER
// ("größe", "Größe", "GRÖSSE", not "gRöSe", which random bytes give), and
// has no letter three times in a row ("Ǐpppp", "ЕЇЅЅЅЅ" in tables); and,
// with long, whether at least half of those words have three letters or
// more (a table of numbers gives "Cđ.Kğ").
func (s *scanner) words(rs []rune, long bool) bool {
	var n, upper, lower, repeat, words, longWords int
	accented, firstLower, tripled := false, false, false
	for i := 0; i <= len(rs); i++ {
		if i < len(rs) && s.cls[rs[i]]&cLetter != 0 {
			switch {
			case n == 0:
				firstLower, repeat = unicode.IsLower(rs[i]), 1
			case unicode.IsUpper(rs[i]):
				upper++
			case unicode.IsLower(rs[i]):
				lower++
			}
			if n > 0 {
				if rs[i] == rs[i-1] {
					repeat++
				} else {
					repeat = 1
				}
			}
			tripled = tripled || repeat >= 3
			accented = accented || rs[i] >= 0x80
			n++
			continue
		}
		if accented {
			if tripled || upper > 0 && (lower > 0 || firstLower) {
				return false
			}
			words++
			if n >= 3 {
				longWords++
			}
		}
		n, upper, lower, accented, tripled = 0, 0, 0, false, false
	}
	return !long || words > 0 && 2*longWords >= words
}

func (s *scanner) letterAt(rs []rune, i int) bool {
	return i >= 0 && i < len(rs) && s.cls[rs[i]]&cLetter != 0
}
