package termsafe

import "fmt"

// Class is a kind of hidden character, by what it does.
type Class int

const (
	NotHidden Class = iota
	C0              // a C0 control or DEL: ESC starts a terminal escape, BEL ends one
	C1              // a C1 control: an 8-bit escape (U+009B is a CSI, U+009D an OSC)
	Bidi            // a bidi control: it reorders the text drawn after it
	Invisible       // a character that draws nothing, or breaks a line
	BadByte         // a byte that is not UTF-8 (0x9b is an 8-bit CSI in an 8-bit terminal)
)

// ClassOf is r's class.
func ClassOf(r rune) Class {
	switch {
	case !Hidden(r):
		return NotHidden
	case r < 0x80:
		return C0
	case r <= 0x9f:
		return C1
	case r == 0x200e, r == 0x200f, r == 0x061c, r >= 0x202a && r <= 0x202e, r >= 0x2066 && r <= 0x2069:
		return Bidi
	}
	return Invisible
}

// About is what a class of hidden character does, in a sentence.
func (c Class) About() string {
	switch c {
	case C0:
		return "A control character (C0). A terminal acts on it instead of drawing it: ESC starts an escape sequence that can move the cursor, change colours, set the clipboard (OSC 52) or make a link (OSC 8); BEL ends one. staticbench draws it as an escape, so it does nothing."
	case C1:
		return "An 8-bit control character (C1, U+0080 to U+009F). Some terminals act on it as on an ESC sequence: U+009B starts a CSI, U+009D an OSC and U+009C ends one. staticbench draws it as an escape, so it does nothing."
	case Bidi:
		return "A bidirectional-text control. It changes the order the text after it is drawn in, so a name can read as something it is not: x.exe U+202E exe.txt reads as x.exetxt.exe in Finder and Explorer. It is a common trick to hide an executable's extension. staticbench draws it as an escape, so the text is shown in its real order."
	case Invisible:
		return "A character that draws nothing (a zero-width space or joiner, a word joiner, a soft hyphen, a byte-order mark) or that breaks a line (the line and paragraph separators). A name that holds one looks like another name. staticbench draws it as an escape, so it can be seen."
	case BadByte:
		return "A byte that is not part of any UTF-8 character. In an 8-bit terminal 0x9b is a CSI, the start of an escape sequence. staticbench draws it as an escape, so it does nothing."
	}
	return ""
}

// names are the hidden characters with names of their own.
var names = map[rune]string{
	0x00: "NUL", 0x07: "BEL (bell)", 0x08: "BS (backspace)", 0x0b: "VT (vertical tab)", 0x0c: "FF (form feed)",
	0x0d: "CR (carriage return)", 0x1b: "ESC (escape)", 0x7f: "DEL",
	0x84: "IND", 0x85: "NEL (next line)", 0x88: "HTS", 0x8d: "RI (reverse index)", 0x8e: "SS2", 0x8f: "SS3",
	0x90: "DCS (8-bit device control string)", 0x98: "SOS", 0x9a: "DECID",
	0x9b: "CSI (8-bit control sequence introducer)", 0x9c: "ST (8-bit string terminator)",
	0x9d: "OSC (8-bit operating system command)", 0x9e: "PM", 0x9f: "APC",
	0x061c: "ALM (Arabic letter mark)", 0x200e: "LRM (left-to-right mark)", 0x200f: "RLM (right-to-left mark)",
	0x202a: "LRE (left-to-right embedding)", 0x202b: "RLE (right-to-left embedding)", 0x202c: "PDF (pop directional formatting)",
	0x202d: "LRO (left-to-right override)", 0x202e: "RLO (right-to-left override)",
	0x2066: "LRI (left-to-right isolate)", 0x2067: "RLI (right-to-left isolate)", 0x2068: "FSI (first strong isolate)", 0x2069: "PDI (pop directional isolate)",
	0x00ad: "SHY (soft hyphen)", 0x180e: "MVS (Mongolian vowel separator)", 0x200b: "ZWSP (zero-width space)",
	0x200c: "ZWNJ (zero-width non-joiner)", 0x200d: "ZWJ (zero-width joiner)", 0x2028: "LS (line separator)",
	0x2029: "PS (paragraph separator)", 0x2060: "WJ (word joiner)", 0x2061: "function application (invisible)",
	0x2062: "invisible times", 0x2063: "invisible separator", 0x2064: "invisible plus", 0xfeff: "BOM (zero-width no-break space)",
}

// Name is a hidden character's name: "U+202E RLO (right-to-left
// override)", "U+0001 C0 control".
func Name(r rune) string {
	n, ok := names[r]
	if !ok {
		switch ClassOf(r) {
		case C0:
			n = "C0 control"
		case C1:
			n = "C1 control"
		case Bidi:
			n = "bidi control"
		default:
			n = "hidden character"
		}
	}
	return fmt.Sprintf("U+%04X %s", r, n)
}

// ByteName is a byte that is not UTF-8, named: "byte 0x9B (not UTF-8)".
func ByteName(c byte) string { return fmt.Sprintf("byte 0x%02X (not UTF-8)", c) }
