package funcmap

import (
	"encoding/binary"
	"fmt"
	"staticbench/internal/deadline"
	"strings"
)

// DW_EH_PE pointer encodings (LSB "Exception Frames", and the GCC
// unwinder): the low nibble is the format, bits 4-6 how it applies.
const (
	pePtr     = 0x00
	peULEB    = 0x01
	peUdata2  = 0x02
	peUdata4  = 0x03
	peUdata8  = 0x04
	peSLEB    = 0x09
	peSdata2  = 0x0a
	peSdata4  = 0x0b
	peSdata8  = 0x0c
	pePCRel   = 0x10
	peDataRel = 0x30
	peAligned = 0x50
	peOmit    = 0xff
)

// ehFrame is one parse of an .eh_frame (or .debug_frame-shaped) section.
type ehFrame struct {
	sec     []byte
	va      uint64 // VA of sec[0]
	order   binary.ByteOrder
	ptr     int    // address size: 4 or 8
	dataRel uint64 // base for DW_EH_PE_datarel, when known
	cies    map[int]cie
	// emit gets each FDE's range; anomaly gets problems at sec-relative
	// offsets.
	emit    func(start, end uint64)
	anomaly func(code string, rel int, detail string)
	unsup   bool // an unsupported encoding was reported once
	tk      *deadline.Ticker
}

type cie struct {
	fdeEnc byte
	aug    bool // 'z' augmentation: FDEs carry an augmentation length
	ok     bool
}

// parseEHFrame walks every record of an .eh_frame: CIEs are parsed when an
// FDE first points at them, and each FDE's [pc_begin, pc_begin+pc_range)
// is emitted. A zero length ends the section, as the unwinder reads it.
// It returns the number of records read.
func (e *ehFrame) parse() int {
	e.cies = map[int]cie{}
	pos, n := 0, 0
	for ; pos+4 <= len(e.sec); n++ {
		if e.tk.Stop() { // the deadline
			break
		}
		if n == maxFDEs {
			e.anomaly("eh-frame-capped", pos, fmt.Sprintf("more than %d records", maxFDEs))
			return n
		}
		start := pos
		length := uint64(e.order.Uint32(e.sec[pos:]))
		pos += 4
		if length == 0 {
			return n
		}
		idSize := 4
		if length == 0xffffffff {
			if pos+8 > len(e.sec) {
				e.anomaly("eh-frame-truncated", start, "64-bit length")
				return n
			}
			length = e.order.Uint64(e.sec[pos:])
			pos += 8
			idSize = 8
		}
		if length > uint64(len(e.sec)-pos) || length < uint64(idSize) { //nolint:gosec // pos <= len(sec), idSize is 4 or 8
			e.anomaly("eh-frame-record-past-end", start, fmt.Sprintf("length %#x", length))
			return n
		}
		end := pos + int(length) //nolint:gosec // bounded by len(sec)
		idPos := pos
		var id uint64
		if idSize == 8 {
			id = e.order.Uint64(e.sec[pos:])
		} else {
			id = uint64(e.order.Uint32(e.sec[pos:]))
		}
		pos += idSize
		if id != 0 {
			e.fde(start, idPos, id, pos, end)
		}
		pos = end
	}
	return n
}

// fde parses the FDE at rec whose body is [pos, end); id is its CIE
// pointer, a distance back from idPos.
func (e *ehFrame) fde(rec, idPos int, id uint64, pos, end int) {
	if id > uint64(idPos) { //nolint:gosec // idPos >= 0
		e.anomaly("eh-frame-cie-pointer-invalid", rec, fmt.Sprintf("%#x", id))
		return
	}
	c := e.cie(idPos - int(id)) //nolint:gosec // id <= idPos
	if !c.ok {
		return
	}
	body := e.sec[:end]
	begin, n, ok := e.pointer(body, pos, c.fdeEnc)
	if !ok {
		return
	}
	pos += n
	rng, _, ok := e.pointer(body, pos, c.fdeEnc&0x0f) // a length: format only, no application
	if !ok {
		return
	}
	if begin == 0 || rng == 0 {
		return // a discarded function the linker zeroed
	}
	if e.ptr == 4 {
		begin &= 0xffffffff
	}
	e.emit(begin, begin+rng)
}

// cie parses (once) the CIE at rec.
func (e *ehFrame) cie(rec int) cie {
	if c, ok := e.cies[rec]; ok {
		return c
	}
	c := e.parseCIE(rec)
	e.cies[rec] = c
	return c
}

func (e *ehFrame) parseCIE(rec int) cie {
	bad := func(detail string) cie {
		e.anomaly("eh-frame-cie-invalid", rec, detail)
		return cie{}
	}
	if rec+4 > len(e.sec) {
		return bad("past end")
	}
	length := uint64(e.order.Uint32(e.sec[rec:]))
	pos, idSize := rec+4, 4
	if length == 0xffffffff {
		if pos+8 > len(e.sec) {
			return bad("past end")
		}
		length, pos, idSize = e.order.Uint64(e.sec[pos:]), pos+8, 8
	}
	if length > uint64(len(e.sec)-pos) || length < uint64(idSize)+1 { //nolint:gosec // pos <= len(sec), idSize is 4 or 8
		return bad("length")
	}
	b := e.sec[:pos+int(length)] //nolint:gosec // bounded
	for i := range idSize {
		if b[pos+i] != 0 {
			return bad("not a CIE")
		}
	}
	pos += idSize
	version := b[pos]
	pos++
	if version != 1 && version != 3 && version != 4 {
		return bad(fmt.Sprintf("version %d", version))
	}
	augEnd := pos
	for augEnd < len(b) && b[augEnd] != 0 {
		augEnd++
	}
	if augEnd == len(b) {
		return bad("augmentation unterminated")
	}
	aug := string(b[pos:augEnd])
	pos = augEnd + 1
	if strings.Contains(aug, "eh") {
		pos += e.ptr
	}
	if version == 4 {
		pos += 2 // address_size, segment_selector_size
	}
	var ok bool
	if _, pos, ok = uleb(b, pos); !ok { // code alignment
		return bad("code alignment")
	}
	if _, pos, ok = uleb(b, pos); !ok { // data alignment (sleb; skipped the same way)
		return bad("data alignment")
	}
	if version == 1 {
		pos++
	} else if _, pos, ok = uleb(b, pos); !ok {
		return bad("return register")
	}
	if pos > len(b) {
		return bad("past end")
	}
	c := cie{fdeEnc: pePtr, ok: true}
	if !strings.HasPrefix(aug, "z") {
		return c
	}
	c.aug = true
	var augLen uint64
	if augLen, pos, ok = uleb(b, pos); !ok || augLen > uint64(len(b)-pos) { //nolint:gosec // uleb leaves pos <= len(b)
		return bad("augmentation length")
	}
	data := b[:pos+int(augLen)] //nolint:gosec // bounded
	for _, ch := range aug[1:] {
		switch ch {
		case 'R':
			if pos >= len(data) {
				return bad("R")
			}
			c.fdeEnc = data[pos]
			pos++
		case 'L':
			pos++
		case 'P':
			if pos >= len(data) {
				return bad("P")
			}
			enc := data[pos]
			pos++
			_, n, ok := e.pointer(data, pos, enc)
			if !ok {
				return bad("personality")
			}
			pos += n
		case 'S', 'B', 'G':
		default:
			return c // unknown letters: the augmentation length covers them
		}
	}
	return c
}

// pointer decodes a DW_EH_PE-encoded value at b[pos:], returning it and
// the bytes it took. The field's VA is e.va+pos.
func (e *ehFrame) pointer(b []byte, pos int, enc byte) (uint64, int, bool) {
	if enc == peOmit || pos < 0 || pos > len(b) {
		return 0, 0, false
	}
	start := pos
	app := enc & 0x70
	if app == peAligned {
		pos = (pos + e.ptr - 1) &^ (e.ptr - 1)
		app, enc = 0, pePtr
	}
	if enc&0x80 != 0 { // indirect: the value is where the pointer is stored
		e.unsupported(start, "indirect")
		return 0, 0, false
	}
	fixed := func(n int) ([]byte, bool) {
		if pos < 0 || pos+n > len(b) {
			return nil, false
		}
		return b[pos : pos+n], true
	}
	var v uint64
	var n int
	switch enc & 0x0f {
	case pePtr:
		p, ok := fixed(e.ptr)
		if !ok {
			return 0, 0, false
		}
		if e.ptr == 8 {
			v = e.order.Uint64(p)
		} else {
			v = uint64(e.order.Uint32(p))
		}
		n = e.ptr
	case peUdata2, peSdata2:
		p, ok := fixed(2)
		if !ok {
			return 0, 0, false
		}
		v, n = uint64(e.order.Uint16(p)), 2
		if enc&0x0f == peSdata2 {
			v = uint64(int64(int16(v))) //nolint:gosec // sign extension
		}
	case peUdata4, peSdata4:
		p, ok := fixed(4)
		if !ok {
			return 0, 0, false
		}
		v, n = uint64(e.order.Uint32(p)), 4
		if enc&0x0f == peSdata4 {
			v = uint64(int64(int32(v))) //nolint:gosec // sign extension
		}
	case peUdata8, peSdata8:
		p, ok := fixed(8)
		if !ok {
			return 0, 0, false
		}
		v, n = e.order.Uint64(p), 8
	case peULEB:
		var end int
		var ok bool
		if v, end, ok = uleb(b, pos); !ok {
			return 0, 0, false
		}
		n = end - pos
	case peSLEB:
		var end int
		var ok bool
		if v, end, ok = sleb(b, pos); !ok {
			return 0, 0, false
		}
		n = end - pos
	default:
		e.unsupported(start, fmt.Sprintf("format %#x", enc&0x0f))
		return 0, 0, false
	}
	switch app {
	case 0:
	case pePCRel:
		v += e.va + uint64(pos) //nolint:gosec // pos >= 0
	case peDataRel:
		if e.dataRel == 0 {
			e.unsupported(start, "datarel")
			return 0, 0, false
		}
		v += e.dataRel
	default:
		e.unsupported(start, fmt.Sprintf("application %#x", app))
		return 0, 0, false
	}
	return v, pos + n - start, true
}

func (e *ehFrame) unsupported(rel int, what string) {
	if !e.unsup {
		e.unsup = true
		e.anomaly("eh-frame-encoding-unsupported", rel, what)
	}
}

// uleb reads an unsigned LEB128 at b[pos:]; at most 10 bytes are read.
func uleb(b []byte, pos int) (uint64, int, bool) {
	var v uint64
	for i := 0; i < 10; i++ {
		if pos < 0 || pos >= len(b) {
			return 0, pos, false
		}
		c := b[pos]
		pos++
		v |= uint64(c&0x7f) << (7 * i)
		if c&0x80 == 0 {
			return v, pos, true
		}
	}
	return 0, pos, false
}

// sleb reads a signed LEB128 at b[pos:].
func sleb(b []byte, pos int) (uint64, int, bool) {
	var v uint64
	for i := 0; i < 10; i++ {
		if pos < 0 || pos >= len(b) {
			return 0, pos, false
		}
		c := b[pos]
		pos++
		v |= uint64(c&0x7f) << (7 * i)
		if c&0x80 == 0 {
			if shift := 7 * (i + 1); shift < 64 && c&0x40 != 0 {
				v |= ^uint64(0) << shift
			}
			return v, pos, true
		}
	}
	return 0, pos, false
}
