package mutate

import (
	"fmt"
	"strconv"
	"strings"
)

// The catalogue, in Cerebro's order (cerebro.html "MUTATIONS"), less
// single-byte XOR and case: xor, xor_wide, nocase, ascii_wide and
// fullword are YARA-X modifiers on the plaintext the wizard already has.

const (
	gMods    = "YARA-X modifiers"
	gRearr   = "Rearrange"
	gSubst   = "Substitution"
	gCaesar  = "Caesar shifts"
	gArith   = "Byte arithmetic"
	gNumbers = "Hex & numbers"
	gWeb     = "Web & escapes"
	gScript  = "Script obfuscation"
	gBase    = "Base-N"
	gStack   = "Stack strings (x86/x64)"
)

// B64 is the standard base64 alphabet; B64URL the URL-safe one.
const (
	B64    = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
	B64URL = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	B32    = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
)

func init() {
	// YARA-X modifiers: the engine expands these itself, the cheapest.
	min3 := func(b []byte, m string) []Out {
		if len(b) < 3 { // YARA-X's base64 minimum
			return nil
		}
		return mods(b, m)
	}
	add(gMods, "wide", "wide (UTF-16LE)", "the string as UTF-16LE, as Windows keeps it", func(s string, b []byte) []Out { return mods(b, "wide") })
	add(gMods, "b64mod", "base64", "the string base64-encoded, at any of the three alignments", func(s string, b []byte) []Out { return min3(b, "base64") })
	add(gMods, "b64widemod", "base64wide", "the string base64-encoded, then widened to UTF-16LE", func(s string, b []byte) []Out { return min3(b, "base64wide") })
	add(gMods, "wide_b64mod", "wide base64 (PowerShell -enc)", "the UTF-16LE string base64-encoded: PowerShell's -EncodedCommand", func(s string, b []byte) []Out { return min3(b, "wide base64") })
	add(gMods, "b64url", "base64url", "the string base64-encoded with the URL-safe alphabet (- and _)", func(s string, b []byte) []Out {
		return min3(b, "base64("+strconv.Quote(B64URL)+")")
	})
	add(gMods, "b64rev", "base64 of reversed", "the reversed string base64-encoded", func(s string, b []byte) []Out { return min3(reversed(b), "base64") })

	// Rearrangements.
	add(gRearr, "reverse", "reverse", "the string backwards", func(s string, b []byte) []Out { return text(reversed(b)) })
	add(gRearr, "flipflop", "flipflop (swap byte pairs)", "every two bytes swapped, as in Nobelium's FLIPFLOP", func(s string, b []byte) []Out { return text(swapChunks(b, 2)) })
	add(gRearr, "swap4", "reverse each 4 bytes", "each four bytes reversed: the string as little-endian dwords", func(s string, b []byte) []Out { return text(swapChunks(b, 4)) })
	add(gRearr, "swap8", "reverse each 8 bytes", "each eight bytes reversed: the string as little-endian qwords", func(s string, b []byte) []Out { return text(swapChunks(b, 8)) })
	add(gRearr, "reverse_wide", "reverse, wide", "the string backwards, as UTF-16LE", func(s string, b []byte) []Out { return mods(reversed(b), "wide") })
	add(gRearr, "utf16be", "UTF-16BE", "the string as big-endian UTF-16", func(s string, b []byte) []Out { return text(wide(s, true)) })
	add(gRearr, "halves", "swap halves", "the second half of the string before the first", func(s string, b []byte) []Out {
		h := len(b) / 2
		return text(append(append([]byte{}, b[h:]...), b[:h]...))
	})

	// Letter substitutions.
	add(gSubst, "rot13", "ROT13", "letters rotated by 13", func(s string, b []byte) []Out { return text(shiftLetters(b, 13)) })
	add(gSubst, "rot47", "ROT47", "printable ASCII rotated by 47", func(s string, b []byte) []Out {
		return text(mapBytes(b, func(c byte) byte {
			if c >= '!' && c <= '~' {
				return 33 + (c+14)%94
			}
			return c
		}))
	})
	add(gSubst, "atbash", "Atbash", "the alphabet mirrored: a for z, b for y", func(s string, b []byte) []Out {
		return text(mapBytes(b, func(c byte) byte {
			switch {
			case c >= 'a' && c <= 'z':
				return 'a' + 'z' - c
			case c >= 'A' && c <= 'Z':
				return 'A' + 'Z' - c
			}
			return c
		}))
	})
	add(gSubst, "fallchill", "FALLCHILL (lowercase atbash)", "Lazarus FALLCHILL's encoding: lowercase letters mirrored (0xDB - c)", func(s string, b []byte) []Out {
		return text(mapBytes(b, func(c byte) byte {
			if c >= 'a' && c <= 'z' {
				return 0xdb - c
			}
			return c
		}))
	})
	for k := byte(1); k < 26; k++ {
		if k == 13 {
			continue
		}
		add(gCaesar, fmt.Sprintf("caesar%d", k), fmt.Sprintf("Caesar +%d", k), fmt.Sprintf("letters shifted by %d", k), func(s string, b []byte) []Out { return text(shiftLetters(b, k)) }).Off = true
	}

	// Per-byte arithmetic (XOR is the xor modifier).
	for k := byte(1); k <= 8; k++ {
		add(gArith, fmt.Sprintf("add%d", k), fmt.Sprintf("byte + %d", k), fmt.Sprintf("every byte plus %d", k), func(s string, b []byte) []Out {
			return text(mapBytes(b, func(c byte) byte { return c + k }))
		}).Off = true
	}
	for k := byte(1); k <= 8; k++ {
		add(gArith, fmt.Sprintf("sub%d", k), fmt.Sprintf("byte - %d", k), fmt.Sprintf("every byte minus %d", k), func(s string, b []byte) []Out {
			return text(mapBytes(b, func(c byte) byte { return c - k }))
		}).Off = true
	}
	for k := 1; k <= 7; k++ {
		add(gArith, fmt.Sprintf("rol%d", k), fmt.Sprintf("rotate left %d", k), fmt.Sprintf("every byte's bits rotated left by %d", k), func(s string, b []byte) []Out {
			return text(mapBytes(b, func(c byte) byte { return c<<k | c>>(8-k) }))
		}).Off = true
	}
	add(gArith, "not", "bitwise NOT", "every byte's bits inverted", func(s string, b []byte) []Out {
		return text(mapBytes(b, func(c byte) byte { return ^c }))
	}).Off = true

	// Text encodings.
	dec := func(c byte) string { return strconv.Itoa(int(c)) }
	add(gNumbers, "hex", "hex (lower)", "the bytes as lowercase hex digits", func(s string, b []byte) []Out { return textS(joinBytes(b, hex2, "")) })
	add(gNumbers, "hexup", "HEX (upper)", "the bytes as uppercase hex digits", func(s string, b []byte) []Out { return textS(strings.ToUpper(joinBytes(b, hex2, ""))) })
	add(gNumbers, "hexrev", "hex of reversed", "the reversed bytes as hex digits", func(s string, b []byte) []Out { return textS(joinBytes(reversed(b), hex2, "")) })
	add(gNumbers, "hexsp", "hex, spaced", "the bytes as hex, a space between them", func(s string, b []byte) []Out { return textS(joinBytes(b, hex2, " ")) })
	add(gNumbers, "xesc", `\x escapes`, `the bytes as \xNN escapes`, func(s string, b []byte) []Out {
		return textS(joinBytes(b, func(c byte) string { return `\x` + hex2(c) }, ""))
	})
	add(gNumbers, "hex0x", "0x.., comma", "the bytes as 0xNN, comma-separated", func(s string, b []byte) []Out {
		return textS(joinBytes(b, func(c byte) string { return "0x" + hex2(c) }, ","))
	})
	add(gNumbers, "hex0xsp", "0x.., comma space (C array)", "the bytes as a C array: 0xNN, 0xNN", func(s string, b []byte) []Out {
		return textS(joinBytes(b, func(c byte) string { return "0x" + hex2(c) }, ", "))
	})
	add(gNumbers, "dec", "decimal, comma", "the bytes as decimal numbers, comma-separated", func(s string, b []byte) []Out { return textS(joinBytes(b, dec, ",")) })
	add(gNumbers, "decsp", "decimal, comma space", "the bytes as decimal numbers: 86, 105", func(s string, b []byte) []Out { return textS(joinBytes(b, dec, ", ")) })
	add(gNumbers, "decspace", "decimal, space", "the bytes as decimal numbers, a space between them", func(s string, b []byte) []Out { return textS(joinBytes(b, dec, " ")) })
	add(gNumbers, "oct", `octal \NNN`, `the bytes as \NNN octal escapes`, func(s string, b []byte) []Out {
		return textS(joinBytes(b, func(c byte) string { return fmt.Sprintf(`\%03o`, c) }, ""))
	})
	add(gNumbers, "bin", "binary, spaced", "the bytes as eight binary digits each", func(s string, b []byte) []Out {
		return textS(joinBytes(b, func(c byte) string { return fmt.Sprintf("%08b", c) }, " "))
	})

	perUnit := func(s string, f func(uint16) string) []Out {
		var o strings.Builder
		for _, u := range units(s) {
			o.WriteString(f(u))
		}
		return textS(o.String())
	}
	add(gWeb, "url", "%XX every byte", "every byte percent-encoded", func(s string, b []byte) []Out {
		return textS(joinBytes(b, func(c byte) string { return "%" + strings.ToUpper(hex2(c)) }, ""))
	})
	add(gWeb, "urllow", "%xx every byte (lower)", "every byte percent-encoded, lowercase hex", func(s string, b []byte) []Out {
		return textS(joinBytes(b, func(c byte) string { return "%" + hex2(c) }, ""))
	})
	add(gWeb, "percentu", "%uXXXX", "every character as %uXXXX (IIS / JScript escape)", func(s string, b []byte) []Out {
		return perUnit(s, func(u uint16) string { return fmt.Sprintf("%%u%04x", u) })
	})
	add(gWeb, "uesc", `\uXXXX`, `every character as a \uXXXX escape`, func(s string, b []byte) []Out {
		return perUnit(s, func(u uint16) string { return fmt.Sprintf(`\u%04x`, u) })
	})
	add(gWeb, "htmldec", "HTML &#NN;", "every character as an HTML decimal entity", func(s string, b []byte) []Out {
		return perUnit(s, func(u uint16) string { return fmt.Sprintf("&#%d;", u) })
	})
	add(gWeb, "htmlhex", "HTML &#xNN;", "every character as an HTML hex entity", func(s string, b []byte) []Out {
		return perUnit(s, func(u uint16) string { return fmt.Sprintf("&#x%x;", u) })
	})

	add(gScript, "fromcharcode", "String.fromCharCode(..)", "JavaScript building the string from character codes", func(s string, b []byte) []Out {
		return textS("String.fromCharCode(" + joinBytes(b, dec, ",") + ")")
	})
	add(gScript, "vbachr", "VBA Chr(..) & ..", "VBA building the string with Chr()", func(s string, b []byte) []Out {
		return textS(joinBytes(b, func(c byte) string { return "Chr(" + dec(c) + ")" }, " & "))
	})
	add(gScript, "pschar", "PowerShell [char]..+", "PowerShell building the string from [char] casts", func(s string, b []byte) []Out {
		return textS(joinBytes(b, func(c byte) string { return "[char]" + dec(c) }, "+"))
	})
	split := func(q string) func(s string, b []byte) []Out {
		return func(s string, b []byte) []Out {
			u := []rune(s)
			if len(u) < 2 {
				return nil
			}
			h := len(u) / 2
			return textS(string(u[:h]) + q + "+" + q + string(u[h:]))
		}
	}
	add(gScript, "split_dq", `concat split "..."+"..."`, "the string cut in two and joined with + in double quotes", split(`"`))
	add(gScript, "split_sq", "concat split '...'+'...'", "the string cut in two and joined with + in single quotes", split(`'`))
	add(gScript, "caret", "cmd caret ^ insertion", "cmd.exe's ^ escape between every character", func(s string, b []byte) []Out {
		r := []rune(s)
		parts := make([]string, len(r))
		for i, c := range r {
			parts[i] = string(c)
		}
		return textS(strings.Join(parts, "^"))
	})
	add(gScript, "backtick", "PowerShell backtick insertion", "PowerShell's ` escape after every character it does not change", func(s string, b []byte) []Out {
		r := []rune(s)
		var o strings.Builder
		for i, c := range r {
			o.WriteRune(c)
			// ` before 0 a b f n r t v makes an escape sequence: not there.
			if i+1 < len(r) && !strings.ContainsRune("0abfnrtvABFNRTV", r[i+1]) {
				o.WriteByte('`')
			}
		}
		return textS(o.String())
	})

	// Base-N, written out. Each alignment keeps only the characters the
	// string fully determines, so a pattern matches inside a longer
	// encoded blob.
	add(gBase, "revb64", "reversed base64", "the base64 text written backwards", func(s string, b []byte) []Out {
		var o []Out
		for _, v := range bitOffsets(b, 6, 3, B64) {
			v.Bytes = reversed(v.Bytes)
			o = append(o, v)
		}
		return o
	})
	add(gBase, "b32", "base32", "the string base32-encoded, at each of the five alignments", func(s string, b []byte) []Out { return bitOffsets(b, 5, 5, B32) })
	add(gBase, "b58", "base58", "the string as one base58 number (Bitcoin alphabet)", func(s string, b []byte) []Out { return textS(b58(b)) })
	add(gBase, "a85", "ascii85", "the string's whole four-byte groups in ascii85", func(s string, b []byte) []Out { return textS(a85(b)) })

	stackStrings()
}

// bitOffsets is b in a base-2^bits alphabet at each of its group
// alignments: b after o unknown bytes, o = 0…groupBytes-1, keeping only
// the characters no unknown byte reaches. An alignment with fewer than
// four such characters is left out.
func bitOffsets(b []byte, bits, groupBytes int, alphabet string) []Out {
	var o []Out
	for off := range groupBytes {
		first := (8*off + bits - 1) / bits // first character free of the prefix
		last := 8 * (off + len(b)) / bits  // characters wholly inside prefix+b
		if last-first < 4 {
			continue
		}
		var out []byte
		for i := first; i < last; i++ {
			v := 0
			for k := range bits {
				bit := i*bits + k
				byteIdx := bit/8 - off
				if byteIdx >= 0 && b[byteIdx]>>(7-bit%8)&1 == 1 {
					v |= 1 << (bits - 1 - k)
				}
			}
			out = append(out, alphabet[v])
		}
		o = append(o, Out{Kind: Text, Bytes: out, Variant: fmt.Sprintf("o%d", off)})
	}
	return o
}

func b58(b []byte) string {
	const a = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
	var digits []int
	for _, c := range b {
		carry := int(c)
		for i := range digits {
			carry += digits[i] << 8
			digits[i] = carry % 58
			carry /= 58
		}
		for carry > 0 {
			digits = append(digits, carry%58)
			carry /= 58
		}
	}
	var o strings.Builder
	for _, c := range b {
		if c != 0 {
			break
		}
		o.WriteByte('1')
	}
	for i := len(digits) - 1; i >= 0; i-- {
		o.WriteByte(a[digits[i]])
	}
	return o.String()
}

// a85 is ascii85 of b's whole four-byte groups: a partial last group
// depends on the bytes that follow.
func a85(b []byte) string {
	var o strings.Builder
	for i := 0; i+4 <= len(b); i += 4 {
		v := uint32(b[i])<<24 | uint32(b[i+1])<<16 | uint32(b[i+2])<<8 | uint32(b[i+3])
		if v == 0 {
			o.WriteByte('z')
			continue
		}
		var g [5]byte
		for j := 4; j >= 0; j-- {
			g[j] = byte(33 + v%85)
			v /= 85
		}
		o.Write(g[:])
	}
	return o.String()
}
