package transform

// The PDF stream filters the other tables do not have:
// LZWDecode, RunLengthDecode and the predictors a /DecodeParms names.
// ASCIIHexDecode is hex, ASCII85Decode base85 and FlateDecode zlib_lax.
// The PDF parser calls the exported forms with its own, lower cap.

func registerFilters() {
	register(
		Spec{
			Name: "lzw", Help: "LZW decompress as PDF's LZWDecode and TIFF have it (9 to 12 bit codes, most significant bit first)",
			Params:  []Param{{Name: "early", Kind: Int, Help: "1 (the default): the code width grows one code early, as /EarlyChange 1 says; 0: it does not"}},
			Expands: true,
			Fn: func(in []byte, p Params) ([]byte, error) {
				return LZW(in, p.num("early", 1) != 0, MaxOutput)
			},
		},
		Spec{Name: "runlength", Help: "PDF's RunLengthDecode: a length byte, then that many bytes or one byte repeated; 128 ends the data", Expands: true,
			Fn: func(in []byte, _ Params) ([]byte, error) { return RunLength(in, MaxOutput) }},
		Spec{
			Name: "predictor", Help: "undo a PNG (10 to 15) or TIFF (2) predictor, as a PDF stream's /DecodeParms names it",
			Params: []Param{
				{Name: "predictor", Kind: Int, Required: true, Help: "/Predictor: 1 none, 2 TIFF, 10 to 15 PNG (each row says its own filter)"},
				{Name: "columns", Kind: Int, Help: "/Columns: samples in a row (default 1)"},
				{Name: "colors", Kind: Int, Help: "/Colors: components in a sample (default 1)"},
				{Name: "bits", Kind: Int, Help: "/BitsPerComponent (default 8)"},
			},
			Fn: func(in []byte, p Params) ([]byte, error) {
				return Unpredict(in, p.num("predictor", 1), p.num("columns", 1), p.num("colors", 1), p.num("bits", 8))
			},
		},
	)
}

// LZW decodes PDF and TIFF LZW: codes of 9 bits growing to 12, most
// significant bit first, 256 clearing the table and 257 ending the
// data. early is /EarlyChange 1 (the PDF default): the width grows when
// the table is one entry short of the next power of two. The output is
// capped at limit. Data that stops without an end code gives what was
// decoded; a code that is not in the table is an error.
func LZW(in []byte, early bool, limit int) ([]byte, error) {
	const (
		clear = 256
		eod   = 257
		first = 258
		most  = 4096
	)
	var (
		prefix [most]uint16
		last   [most]byte // an entry's final byte
		head   [most]byte // an entry's first byte
		size   [most]int32
	)
	for i := range 256 {
		last[i], head[i], size[i] = byte(i), byte(i), 1
	}
	e := 0
	if early {
		e = 1
	}
	out := make([]byte, 0, min(len(in)*3, limit))
	width, next, prev := 9, first, -1
	var acc uint32
	bits, pos := 0, 0
	// emit appends entry c, walking its prefix chain back from the end.
	emit := func(c int) error {
		n := int(size[c])
		if len(out)+n > limit {
			return ErrTooLarge
		}
		out = append(out, make([]byte, n)...)
		for k := len(out) - 1; n > 0; n-- {
			out[k] = last[c]
			k--
			c = int(prefix[c])
		}
		return nil
	}
	for {
		for bits < width && pos < len(in) {
			acc = acc<<8 | uint32(in[pos])
			pos++
			bits += 8
		}
		if bits < width {
			return out, nil // no end code: what was decoded
		}
		code := int(acc>>(bits-width)) & (1<<width - 1)
		bits -= width
		acc &= 1<<bits - 1
		switch {
		case code == clear:
			width, next, prev = 9, first, -1
			continue
		case code == eod:
			return out, nil
		case prev < 0:
			if code > 255 {
				return nil, inputErr("lzw: code %d before any entry", code)
			}
			if err := emit(code); err != nil {
				return nil, err
			}
			prev = code
			continue
		case code > next || code == next && next >= most:
			return nil, inputErr("lzw: code %d is not in the table (%d entries)", code, next)
		}
		lead := head[prev] //nolint:gosec // prev is a code under 4096: the entry being made is prev plus its own first byte
		if code < next {
			lead = head[code]
		}
		if next < most {
			prefix[next], last[next], head[next], size[next] = uint16(prev), lead, head[prev], size[prev]+1 //nolint:gosec // prev < 4096
			next++
		}
		if err := emit(code); err != nil {
			return nil, err
		}
		if next+e >= 1<<width && width < 12 {
			width++
		}
		prev = code
	}
}

// RunLength decodes PDF's RunLengthDecode: a length byte n of 0 to 127
// copies the next n+1 bytes, 129 to 255 repeats the next byte 257-n
// times, and 128 ends the data. Data cut off gives what was decoded.
func RunLength(in []byte, limit int) ([]byte, error) {
	out := make([]byte, 0, min(len(in)*2, limit))
	for i := 0; i < len(in); {
		n := int(in[i])
		i++
		switch {
		case n == 128:
			return out, nil
		case n < 128:
			k := min(n+1, len(in)-i)
			if len(out)+k > limit {
				return nil, ErrTooLarge
			}
			out = append(out, in[i:i+k]...)
			i += k
		default:
			if i >= len(in) {
				return out, nil
			}
			k := 257 - n
			if len(out)+k > limit {
				return nil, ErrTooLarge
			}
			for range k {
				out = append(out, in[i])
			}
			i++
		}
	}
	return out, nil
}

// Unpredict undoes a /DecodeParms predictor: 1 is none, 2 the TIFF
// horizontal difference (8 bits a component), 10 to 15 PNG, where each
// row starts with its own filter byte (none, sub, up, average, Paeth).
// A last row that is cut short is decoded as far as it goes. The output
// is never longer than the input.
func Unpredict(in []byte, predictor, columns, colors, bits int64) ([]byte, error) {
	switch {
	case predictor == 1:
		return append([]byte(nil), in...), nil
	case predictor != 2 && (predictor < 10 || predictor > 15):
		return nil, paramErr("predictor %d is not 1, 2 or 10 to 15", predictor)
	case columns < 1 || columns > 1<<24:
		return nil, paramErr("columns %d is not 1 to %d", columns, 1<<24)
	case colors < 1 || colors > 32:
		return nil, paramErr("colors %d is not 1 to 32", colors)
	case bits != 1 && bits != 2 && bits != 4 && bits != 8 && bits != 16:
		return nil, paramErr("bits %d is not 1, 2, 4, 8 or 16", bits)
	}
	bpp := int(max((colors*bits+7)/8, 1))     // bytes a sample, for the filters
	row := int((columns*colors*bits + 7) / 8) // bytes a row, without its filter byte
	if predictor == 2 {
		if bits != 8 {
			return nil, paramErr("the TIFF predictor is done here for 8-bit components only, not %d", bits)
		}
		out := append([]byte(nil), in...)
		for r := 0; r < len(out); r += row {
			line := out[r:min(r+row, len(out))]
			for i := bpp; i < len(line); i++ {
				line[i] += line[i-bpp]
			}
		}
		return out, nil
	}
	out := make([]byte, 0, len(in))
	prev := make([]byte, row)
	line := make([]byte, row)
	for r := 0; r < len(in); r += row + 1 {
		ft := in[r]
		src := in[r+1 : min(r+1+row, len(in))]
		line = line[:len(src)]
		for i, c := range src {
			var a, up, ul byte // left, up, up-left
			if i >= bpp {
				a, ul = line[i-bpp], prev[i-bpp]
			}
			up = prev[i]
			switch ft {
			case 0:
			case 1:
				c += a
			case 2:
				c += up
			case 3:
				c += byte((int(a) + int(up)) / 2) //nolint:gosec // under 256
			case 4:
				c += paeth(a, up, ul)
			default:
				return nil, inputErr("predictor: row %d has filter type %d", r/(row+1), ft)
			}
			line[i] = c
		}
		out = append(out, line...)
		copy(prev, line)
	}
	return out, nil
}

func paeth(a, b, c byte) byte {
	p := int(a) + int(b) - int(c)
	pa, pb, pc := absInt(p-int(a)), absInt(p-int(b)), absInt(p-int(c))
	switch {
	case pa <= pb && pa <= pc:
		return a
	case pb <= pc:
		return b
	}
	return c
}

func absInt(v int) int {
	if v < 0 {
		return -v
	}
	return v
}
