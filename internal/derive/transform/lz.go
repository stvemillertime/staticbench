package transform

import (
	"encoding/binary"
)

// The Windows and packer decompressors:
// LZNT1 and Xpress as RtlDecompressBuffer reads them ([MS-XCA]), aPLib as
// its depacker does, and LZ4 blocks and frames. All are hand-written in
// pure Go, bounds-checked at every read and capped at MaxOutput.

func registerLZ() {
	register(
		Spec{Name: "lznt1", Help: "LZNT1 (RtlDecompressBuffer COMPRESSION_FORMAT_LZNT1) decompress", Expands: true, Fn: func(in []byte, _ Params) ([]byte, error) { return lznt1(in) }},
		Spec{Name: "xpress", Help: "Xpress, plain LZ77 (COMPRESSION_FORMAT_XPRESS; not the Huffman variant) decompress", Expands: true, Fn: func(in []byte, _ Params) ([]byte, error) { return xpress(in) }},
		Spec{Name: "aplib", Help: "aPLib decompress (with or without the AP32 header)", Expands: true, Fn: func(in []byte, _ Params) ([]byte, error) { return aplib(in) }},
		Spec{Name: "lz4", Help: "LZ4 decompress: a frame when the data starts with its magic, else one raw block", Expands: true, Fn: func(in []byte, _ Params) ([]byte, error) { return lz4(in) }},
	)
}

// lznt1 decompresses a run of LZNT1 chunks. Each chunk has a 16-bit
// header (bit 15: compressed, bits 0-11: data size - 1) and decodes to at
// most 4096 bytes; a match reaches back only inside its own chunk.
func lznt1(src []byte) ([]byte, error) {
	const chunkMax = 4096
	var dst []byte
	for i := 0; i+2 <= len(src); {
		hdr := binary.LittleEndian.Uint16(src[i:])
		i += 2
		if hdr == 0 {
			break // the end mark
		}
		size := int(hdr&0xFFF) + 1
		if i+size > len(src) {
			return nil, errTruncated
		}
		chunk := src[i : i+size]
		i += size
		if len(dst)+chunkMax > MaxOutput {
			return nil, ErrTooLarge
		}
		if hdr&0x8000 == 0 {
			dst = append(dst, chunk...)
			continue
		}
		start := len(dst)
		for j := 0; j < len(chunk); {
			flags := chunk[j]
			j++
			for bit := 0; bit < 8 && j < len(chunk); bit, flags = bit+1, flags>>1 {
				pos := len(dst) - start
				if flags&1 == 0 {
					if pos >= chunkMax {
						return nil, inputErr("lznt1: a chunk decodes to more than 4096 bytes")
					}
					dst = append(dst, chunk[j])
					j++
					continue
				}
				if j+2 > len(chunk) {
					return nil, errTruncated
				}
				tok := int(binary.LittleEndian.Uint16(chunk[j:]))
				j += 2
				// The split between displacement and length bits moves
				// with the position in the chunk.
				lenBits := 12
				for p := pos - 1; p >= 0x10; p >>= 1 {
					lenBits--
				}
				n, dist := tok&(1<<lenBits-1)+3, tok>>lenBits+1
				if dist > pos || pos+n > chunkMax {
					return nil, inputErr("lznt1: a match of %d bytes %d back at %#x of its chunk", n, dist, pos)
				}
				var err error
				if dst, err = copyBack(dst, dist, n); err != nil {
					return nil, err
				}
			}
		}
	}
	return dst, nil
}

// xpress decompresses plain LZ77 Xpress ([MS-XCA] 2.4): 32-bit flag
// words read most significant bit first, 0 a literal and 1 a match of a
// 16-bit token (offset in the high 13 bits, length in the low 3, longer
// lengths in shared nibbles, a byte, then 16 or 32 bits).
func xpress(src []byte) ([]byte, error) {
	var (
		dst    []byte
		flags  uint32
		nflags int
		i      int
		nibble = -1 // the index of a byte whose high nibble is not used yet
	)
	for {
		if nflags == 0 {
			if i == len(src) {
				return dst, nil
			}
			if i+4 > len(src) {
				return nil, errTruncated
			}
			flags, nflags = binary.LittleEndian.Uint32(src[i:]), 32
			i += 4
		}
		nflags--
		if flags&(1<<nflags) == 0 {
			if i >= len(src) {
				return nil, errTruncated
			}
			if len(dst) >= MaxOutput {
				return nil, ErrTooLarge
			}
			dst = append(dst, src[i])
			i++
			continue
		}
		if i == len(src) {
			return dst, nil // a match flag at the end of the input is the end
		}
		if i+2 > len(src) {
			return nil, errTruncated
		}
		tok := int(binary.LittleEndian.Uint16(src[i:]))
		i += 2
		n, dist := tok&7, tok>>3+1
		if n == 7 {
			if nibble < 0 {
				if i >= len(src) {
					return nil, errTruncated
				}
				n, nibble = int(src[i]&15), i
				i++
			} else {
				n, nibble = int(src[nibble]>>4), -1
			}
			if n == 15 {
				if i >= len(src) {
					return nil, errTruncated
				}
				n = int(src[i])
				i++
				if n == 255 {
					if i+2 > len(src) {
						return nil, errTruncated
					}
					n = int(binary.LittleEndian.Uint16(src[i:]))
					i += 2
					if n == 0 {
						if i+4 > len(src) {
							return nil, errTruncated
						}
						v := binary.LittleEndian.Uint32(src[i:])
						i += 4
						if int64(v) > int64(MaxOutput) {
							return nil, ErrTooLarge
						}
						n = int(v)
					}
					if n < 15+7 {
						return nil, inputErr("xpress: a long match length of %d", n)
					}
					n -= 15 + 7
				}
				n += 15
			}
			n += 7
		}
		var err error
		if dst, err = copyBack(dst, dist, n+3); err != nil {
			return nil, err
		}
	}
}

// aplib decompresses aPLib data as its depacker does. The first byte is
// a literal; then tag bits pick a literal (0), a match with a gamma-coded
// offset and length (10), a short match in one byte (110, offset 0 ends
// the stream) or a single byte up to 15 back (111).
func aplib(src []byte) ([]byte, error) {
	if len(src) >= 24 && string(src[:4]) == "AP32" { // the "safe" header
		if h := int(binary.LittleEndian.Uint32(src[4:])); h >= 24 && h < len(src) {
			src = src[h:]
		}
	}
	if len(src) == 0 {
		return nil, errTruncated
	}
	var (
		dst    = []byte{src[0]}
		i      = 1
		tag    byte
		ntag   int
		last   int // the last match offset
		lwm    bool
		failed error
	)
	next := func() int {
		if i >= len(src) {
			failed = errTruncated
			return 0
		}
		i++
		return int(src[i-1])
	}
	bit := func() int {
		if ntag == 0 {
			tag, ntag = byte(next()), 8 //nolint:gosec // a byte
		}
		ntag--
		b := int(tag >> 7)
		tag <<= 1
		return b
	}
	gamma := func() int {
		v := 1
		for {
			v = v<<1 + bit()
			if bit() == 0 || failed != nil {
				return v
			}
			if v > MaxOutput {
				failed = ErrTooLarge
				return v
			}
		}
	}
	match := func(dist, n int) {
		if failed != nil {
			return
		}
		dst, failed = copyBack(dst, dist, n)
	}
	for failed == nil {
		if bit() == 0 {
			b := next()
			if failed == nil {
				if len(dst) >= MaxOutput {
					return nil, ErrTooLarge
				}
				dst = append(dst, byte(b)) //nolint:gosec // a byte
			}
			lwm = false
			continue
		}
		if bit() == 0 { // 10: a match
			offs := gamma()
			if !lwm && offs == 2 {
				match(last, gamma()) // the last offset again
			} else {
				if lwm {
					offs -= 2
				} else {
					offs -= 3
				}
				offs = offs<<8 + next()
				n := gamma()
				switch {
				case offs >= 32000:
					n += 2
				case offs >= 1280:
					n++
				case offs < 128:
					n += 2
				}
				match(offs, n)
				last = offs
			}
			lwm = true
			continue
		}
		if bit() == 0 { // 110: a short match, or the end
			b := next()
			offs := b >> 1
			if failed == nil && offs == 0 {
				return dst, nil
			}
			match(offs, 2+b&1)
			last, lwm = offs, true
			continue
		}
		offs := 0 // 111: one byte from up to 15 back, or a zero
		for range 4 {
			offs = offs<<1 + bit()
		}
		if failed != nil {
			break
		}
		if offs == 0 {
			if len(dst) >= MaxOutput {
				return nil, ErrTooLarge
			}
			dst = append(dst, 0)
		} else {
			match(offs, 1)
		}
		lwm = false
	}
	return nil, failed
}

// lz4Block appends one LZ4 block's decoding to dst. A match may reach
// into what dst already holds (a frame's linked blocks).
func lz4Block(dst, src []byte) ([]byte, error) {
	ext := func(n int, i *int) (int, error) { // a length's 255-continued extension
		if n != 15 {
			return n, nil
		}
		for {
			if *i >= len(src) {
				return 0, errTruncated
			}
			b := int(src[*i])
			*i++
			if n += b; n > MaxOutput {
				return 0, ErrTooLarge
			}
			if b != 255 {
				return n, nil
			}
		}
	}
	for i := 0; i < len(src); {
		tok := int(src[i])
		i++
		lit, err := ext(tok>>4, &i)
		if err != nil {
			return nil, err
		}
		if lit > len(src)-i {
			return nil, errTruncated
		}
		if len(dst)+lit > MaxOutput {
			return nil, ErrTooLarge
		}
		dst = append(dst, src[i:i+lit]...)
		if i += lit; i == len(src) {
			break // the last sequence is literals only
		}
		if i+2 > len(src) {
			return nil, errTruncated
		}
		dist := int(binary.LittleEndian.Uint16(src[i:]))
		i += 2
		n, err := ext(tok&15, &i)
		if err != nil {
			return nil, err
		}
		if dst, err = copyBack(dst, dist, n+4); err != nil {
			return nil, err
		}
	}
	return dst, nil
}

const (
	lz4Magic       = 0x184D2204
	lz4LegacyMagic = 0x184C2102
)

// lz4 decompresses an LZ4 frame (current or legacy) when src starts with
// its magic number, and otherwise one raw block. Frame checksums are
// skipped, not verified.
func lz4(src []byte) ([]byte, error) {
	if len(src) < 4 {
		return lz4Block(nil, src)
	}
	var dst []byte
	switch binary.LittleEndian.Uint32(src) {
	case lz4LegacyMagic:
		for i := 4; i+4 <= len(src); {
			n := int(binary.LittleEndian.Uint32(src[i:]))
			i += 4
			if n < 0 || n > len(src)-i {
				return nil, errTruncated
			}
			var err error
			if dst, err = lz4Block(dst, src[i:i+n]); err != nil {
				return nil, err
			}
			i += n
		}
		return dst, nil
	case lz4Magic:
	default:
		return lz4Block(nil, src)
	}
	if len(src) < 7 {
		return nil, errTruncated
	}
	flg := src[4]
	if flg>>6 != 1 {
		return nil, inputErr("lz4: frame version %d", flg>>6)
	}
	i := 6 // past the magic, FLG and BD
	if flg&0x08 != 0 {
		i += 8 // the content size
	}
	if flg&0x01 != 0 {
		i += 4 // the dictionary ID
	}
	i++ // the header checksum
	for {
		if i+4 > len(src) {
			return nil, errTruncated
		}
		word := binary.LittleEndian.Uint32(src[i:])
		i += 4
		if word == 0 {
			return dst, nil // the end mark
		}
		n := int(word &^ (1 << 31))
		if n > len(src)-i {
			return nil, errTruncated
		}
		if word>>31 != 0 { // stored
			if len(dst)+n > MaxOutput {
				return nil, ErrTooLarge
			}
			dst = append(dst, src[i:i+n]...)
		} else {
			var err error
			if dst, err = lz4Block(dst, src[i:i+n]); err != nil {
				return nil, err
			}
		}
		i += n
		if flg&0x10 != 0 {
			i += 4 // the block checksum
		}
	}
}
