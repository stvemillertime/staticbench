package transform

import (
	"bytes"
	"encoding/ascii85"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"html"
	"unicode/utf16"
	"unicode/utf8"
)

func registerEncode() {
	alphabet := func(n string) Param {
		return Param{Name: "alphabet", Kind: Bytes, Help: "a custom alphabet of " + n + " characters, as \"text\""}
	}
	width := Param{Name: "width", Kind: Int, Help: "word size in bytes: 2 (default), 4 or 8"}
	register(
		Spec{Name: "base64", Help: "Base64 decode (standard or URL-safe; padding and whitespace are optional)", Params: []Param{alphabet("64 (a 65th is the padding)")}, Fn: base64Fn},
		Spec{Name: "base32", Help: "Base32 decode", Params: []Param{alphabet("32 (a 33rd is the padding)")}, Fn: base32Fn},
		Spec{Name: "base85", Help: "Base85 decode (Ascii85 by default)", Params: []Param{alphabet("85")}, Fn: base85Fn},
		Spec{Name: "hex", Help: "hex digits to bytes (whitespace, commas, 0x and \\x are skipped; > ends the data, as in a PDF's ASCIIHexDecode)", Fn: hexFn},
		Spec{Name: "url", Help: "URL percent-decoding (%41)", Fn: urlFn},
		Spec{Name: "html", Help: "HTML entity decoding (&amp; &#x41;)", Fn: func(in []byte, _ Params) ([]byte, error) { return []byte(html.UnescapeString(string(in))), nil }},
		Spec{
			Name: "unicode", Help: "unescape \\uXXXX, %uXXXX, \\UXXXXXXXX and \\xNN",
			Params: []Param{{Name: "as", Kind: Word, Values: []string{"utf8", "utf16le"}, Help: "utf16le writes each \\uXXXX as two bytes (%u9090 shellcode)"}},
			Fn:     unicodeFn,
		},
		Spec{Name: "utf16", Help: "UTF-16LE to UTF-8", Fn: utf16Fn},
		Spec{Name: "reverse", Help: "reverse the bytes", Fn: func(in []byte, _ Params) ([]byte, error) {
			out := make([]byte, len(in))
			for i, b := range in {
				out[len(in)-1-i] = b
			}
			return out, nil
		}},
		Spec{Name: "swap", Help: "reverse the byte order of every word", Params: []Param{width}, Fn: swapFn},
		Spec{Name: "nibble", Help: "swap the two nibbles of every byte", Fn: func(in []byte, _ Params) ([]byte, error) {
			out := make([]byte, len(in))
			for i, b := range in {
				out[i] = b<<4 | b>>4
			}
			return out, nil
		}},
		Spec{
			Name: "slice", Help: "the bytes [offset, offset+len); without len, to the end",
			Params: []Param{{Name: "offset", Kind: Int, Required: true}, {Name: "len", Kind: Int}},
			Fn:     sliceFn,
		},
		Spec{Name: "skip", Help: "drop the first n bytes", Params: []Param{{Name: "n", Kind: Int, Required: true}}, Fn: func(in []byte, p Params) ([]byte, error) {
			return sliceFn(in, Params{"offset": p["n"]})
		}},
		Spec{Name: "take", Help: "keep the first n bytes (all of them when there are fewer)", Params: []Param{{Name: "n", Kind: Int, Required: true}}, Fn: func(in []byte, p Params) ([]byte, error) {
			n := p.num("n", 0)
			if n < 0 {
				return nil, paramErr("n is %d", n)
			}
			return bytes.Clone(in[:min(n, int64(len(in)))]), nil
		}},
	)
}

// Span is the range a slice step with these parameters reads from a
// buffer of size bytes: what the transform itself checks.
func Span(size int64, p Params) (off, n int64, err error) {
	off = p.num("offset", 0)
	n = size - off
	if v, ok := p["len"]; ok {
		n = v.N
	}
	if off < 0 || n < 0 || off > size || n > size-off {
		return 0, 0, inputErr("%#x+%#x is not inside %#x bytes", off, n, size)
	}
	return off, n, nil
}

func sliceFn(in []byte, p Params) ([]byte, error) {
	off, n, err := Span(int64(len(in)), p)
	if err != nil {
		return nil, err
	}
	return bytes.Clone(in[off : off+n]), nil
}

// strip drops ASCII whitespace.
func strip(in []byte) []byte {
	out := make([]byte, 0, len(in))
	for _, b := range in {
		switch b {
		case ' ', '\t', '\r', '\n', '\v', '\f':
		default:
			out = append(out, b)
		}
	}
	return out
}

// trimPad drops trailing padding bytes (pad < 0: there is none).
func trimPad(s []byte, pad int) []byte {
	for pad >= 0 && len(s) > 0 && int(s[len(s)-1]) == pad {
		s = s[:len(s)-1]
	}
	return s
}

// customAlphabet checks a custom alphabet of n distinct bytes, with an
// optional padding byte after them ("=" when none is given and the
// alphabet does not use it).
func customAlphabet(a []byte, n int) (alpha []byte, pad int, err error) {
	if len(a) != n && len(a) != n+1 {
		return nil, 0, paramErr("the alphabet has %d characters, not %d", len(a), n)
	}
	var seen [256]bool
	for _, c := range a {
		if seen[c] || c == '\r' || c == '\n' {
			return nil, 0, paramErr("the alphabet repeats %q or holds a line break", c)
		}
		seen[c] = true
	}
	switch {
	case len(a) == n+1:
		pad = int(a[n])
	case seen['=']:
		pad = -1 // "=" is a digit here, and no padding was named
	default:
		pad = '='
	}
	return a[:n], pad, nil
}

func base64Fn(in []byte, p Params) ([]byte, error) {
	s, pad := strip(in), int('=')
	enc := base64.RawStdEncoding
	if a, ok := p["alphabet"]; ok {
		alpha, cp, err := customAlphabet(a.B, 64)
		if err != nil {
			return nil, err
		}
		enc, pad = base64.NewEncoding(string(alpha)).WithPadding(base64.NoPadding), cp
	} else {
		for i, c := range s { // URL-safe input decodes too
			switch c {
			case '-':
				s[i] = '+'
			case '_':
				s[i] = '/'
			}
		}
	}
	s = trimPad(s, pad)
	out, err := enc.DecodeString(string(s))
	if err != nil {
		return nil, inputErr("base64: %v", err)
	}
	return out, nil
}

func base32Fn(in []byte, p Params) ([]byte, error) {
	s, pad := strip(in), int('=')
	enc := base32.StdEncoding.WithPadding(base32.NoPadding)
	if a, ok := p["alphabet"]; ok {
		alpha, cp, err := customAlphabet(a.B, 32)
		if err != nil {
			return nil, err
		}
		enc, pad = base32.NewEncoding(string(alpha)).WithPadding(base32.NoPadding), cp
	} else {
		s = bytes.ToUpper(s)
	}
	s = trimPad(s, pad)
	out, err := enc.DecodeString(string(s))
	if err != nil {
		return nil, inputErr("base32: %v", err)
	}
	return out, nil
}

func base85Fn(in []byte, p Params) ([]byte, error) {
	a, ok := p["alphabet"]
	if !ok {
		// Adobe's framing: "<~" may open the data and "~>" ends it (a
		// PDF's ASCII85Decode stream has only the end marker); what
		// follows the end marker is not data.
		s := bytes.TrimSpace(in)
		s = bytes.TrimPrefix(s, []byte("<~"))
		if k := bytes.Index(s, []byte("~>")); k >= 0 {
			s = s[:k]
		}
		out := make([]byte, 4*len(s)) // "z" is four zero bytes
		n, _, err := ascii85.Decode(out, s, true)
		if err != nil {
			return nil, inputErr("base85: %v", err)
		}
		return out[:n], nil
	}
	alpha, _, err := customAlphabet(a.B, 85)
	if err != nil {
		return nil, err
	}
	if len(a.B) != 85 {
		return nil, paramErr("a base85 alphabet has 85 characters and no padding")
	}
	var val [256]int16
	for i := range val {
		val[i] = -1
	}
	for i, c := range alpha {
		val[c] = int16(i) //nolint:gosec // under 85
	}
	s := strip(in)
	out := make([]byte, 0, len(s)/5*4+4)
	for i := 0; i < len(s); i += 5 {
		group := s[i:min(i+5, len(s))]
		if len(group) == 1 {
			return nil, inputErr("base85: one character left over")
		}
		var v uint64
		for k := range 5 {
			d := int16(84) // a short last group is padded with the highest digit
			if k < len(group) {
				if d = val[group[k]]; d < 0 {
					return nil, inputErr("base85: %q is not in the alphabet", group[k])
				}
			}
			v = v*85 + uint64(d) //nolint:gosec // 0..84
		}
		if v > 0xFFFFFFFF {
			return nil, inputErr("base85: a group is over 32 bits")
		}
		var w [4]byte
		binary.BigEndian.PutUint32(w[:], uint32(v))
		out = append(out, w[:len(group)-1]...)
	}
	return out, nil
}

func unhex(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	}
	return 0, false
}

func hexFn(in []byte, _ Params) ([]byte, error) {
	out := make([]byte, 0, len(in)/2)
	hi, have := byte(0), false
	for i := 0; i < len(in); i++ {
		c := in[i]
		switch c {
		case ' ', '\t', '\r', '\n', '\v', '\f', ',', ':', '-', ';':
			continue
		case '\\':
			if i+1 < len(in) && (in[i+1] == 'x' || in[i+1] == 'X') && !have {
				i++
				continue
			}
		case '0':
			if i+1 < len(in) && (in[i+1] == 'x' || in[i+1] == 'X') && !have {
				i++
				continue
			}
		}
		if c == '>' {
			// ASCIIHexDecode's end-of-data marker:
			// what follows is not data, and a last digit without its
			// pair stands for that digit and a zero.
			if have {
				out = append(out, hi<<4)
			}
			return out, nil
		}
		v, ok := unhex(c)
		if !ok {
			return nil, inputErr("hex: %q at %#x is not a hex digit", c, i)
		}
		if have {
			out = append(out, hi<<4|v)
		}
		hi, have = v, !have
	}
	if have {
		return nil, inputErr("hex: an odd number of digits")
	}
	return out, nil
}

func urlFn(in []byte, _ Params) ([]byte, error) {
	out := make([]byte, 0, len(in))
	for i := 0; i < len(in); i++ {
		if in[i] == '%' && i+2 < len(in) {
			h, ok1 := unhex(in[i+1])
			l, ok2 := unhex(in[i+2])
			if ok1 && ok2 {
				out = append(out, h<<4|l)
				i += 2
				continue
			}
		}
		out = append(out, in[i]) // a stray % stays
	}
	return out, nil
}

// hexRun reads exactly n hex digits at in[i:].
func hexRun(in []byte, i, n int) (uint32, bool) {
	if i+n > len(in) {
		return 0, false
	}
	var v uint32
	for _, c := range in[i : i+n] {
		d, ok := unhex(c)
		if !ok {
			return 0, false
		}
		v = v<<4 | uint32(d)
	}
	return v, true
}

func unicodeFn(in []byte, p Params) ([]byte, error) {
	wide := p.word("as", "utf8") == "utf16le"
	out := make([]byte, 0, len(in))
	var units []uint16 // pending \u code units (utf8 mode), so surrogate pairs join
	flush := func() {
		if len(units) > 0 {
			out = append(out, string(utf16.Decode(units))...)
			units = units[:0]
		}
	}
	for i := 0; i < len(in); {
		c := in[i]
		if (c == '\\' || c == '%') && i+1 < len(in) {
			switch e := in[i+1]; {
			case e == 'u':
				if v, ok := hexRun(in, i+2, 4); ok {
					if wide {
						out = binary.LittleEndian.AppendUint16(out, uint16(v)) //nolint:gosec // four hex digits
					} else {
						units = append(units, uint16(v)) //nolint:gosec // four hex digits
					}
					i += 6
					continue
				}
			case e == 'U' && c == '\\':
				if v, ok := hexRun(in, i+2, 8); ok && v <= utf8.MaxRune {
					flush()
					if wide {
						for _, u := range utf16.Encode([]rune{rune(v)}) {
							out = binary.LittleEndian.AppendUint16(out, u)
						}
					} else {
						out = utf8.AppendRune(out, rune(v))
					}
					i += 10
					continue
				}
			case e == 'x' && c == '\\':
				if v, ok := hexRun(in, i+2, 2); ok {
					flush()
					out = append(out, byte(v)) //nolint:gosec // two hex digits
					i += 4
					continue
				}
			}
		}
		flush()
		out = append(out, c)
		i++
	}
	flush()
	return out, nil
}

func utf16Fn(in []byte, _ Params) ([]byte, error) {
	if len(in) >= 2 && in[0] == 0xFF && in[1] == 0xFE {
		in = in[2:] // the byte order mark
	}
	units := make([]uint16, len(in)/2) // an odd last byte is dropped
	for i := range units {
		units[i] = binary.LittleEndian.Uint16(in[2*i:])
	}
	return []byte(string(utf16.Decode(units))), nil
}

func swapFn(in []byte, p Params) ([]byte, error) {
	w := int(p.num("width", 2))
	if w != 2 && w != 4 && w != 8 {
		return nil, paramErr("width is 2, 4 or 8 bytes, not %d", w)
	}
	out := bytes.Clone(in) // bytes after the last whole word stay
	for i := 0; i+w <= len(in); i += w {
		for k := range w {
			out[i+k] = in[i+w-1-k]
		}
	}
	return out, nil
}
