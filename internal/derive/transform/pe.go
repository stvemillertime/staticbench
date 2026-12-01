package transform

import (
	"bytes"
	"encoding/binary"
)

// The PE repairs (strip PE overlay, fix MZ
// header). They read a few header fields with every offset checked; they
// do not use the PE parser, so a carved image too broken to parse can
// still be repaired until it does.

func registerPE() {
	register(
		Spec{Name: "strip_overlay", Help: "cut a PE at the end of its last section (drops the overlay)", Fn: stripOverlay},
		Spec{Name: "fix_mz", Help: "put back a wiped MZ or PE signature so a carved PE parses", Fn: fixMZ},
	)
}

var peSig = []byte("PE\x00\x00")

// peMachine reports whether m is a COFF machine a repair should trust.
func peMachine(m uint16) bool {
	switch m {
	case 0x014c, 0x8664, 0xaa64, 0x01c0, 0x01c4, 0x0200:
		return true
	}
	return false
}

// peHeader is the offset of the PE signature when in has one at e_lfanew.
func peHeader(in []byte) (int, bool) {
	if len(in) < 0x40 {
		return 0, false
	}
	off := int(binary.LittleEndian.Uint32(in[0x3c:]))
	if off < 0 || off > len(in)-24 || !bytes.Equal(in[off:off+4], peSig) {
		return 0, false
	}
	return off, true
}

func stripOverlay(in []byte, _ Params) ([]byte, error) {
	off, ok := peHeader(in)
	if !ok || in[0] != 'M' || in[1] != 'Z' {
		return nil, inputErr("not a PE (no MZ and PE signatures; fix_mz repairs wiped ones)")
	}
	nsec := int(binary.LittleEndian.Uint16(in[off+6:]))
	table := off + 24 + int(binary.LittleEndian.Uint16(in[off+20:]))
	end := int64(table) + int64(nsec)*40 // at least the headers
	for i := range nsec {
		s := table + i*40
		if s+40 > len(in) {
			return nil, inputErr("the section table runs past the end of the data")
		}
		size, ptr := int64(binary.LittleEndian.Uint32(in[s+16:])), int64(binary.LittleEndian.Uint32(in[s+20:]))
		if size > 0 && ptr > 0 {
			end = max(end, ptr+size)
		}
	}
	if end >= int64(len(in)) {
		return bytes.Clone(in), nil // no overlay (or a truncated image)
	}
	return bytes.Clone(in[:end]), nil
}

func fixMZ(in []byte, _ Params) ([]byte, error) {
	if len(in) < 0x40 {
		return nil, inputErr("%d bytes is too short for a DOS header", len(in))
	}
	out := bytes.Clone(in)
	out[0], out[1] = 'M', 'Z'
	if _, ok := peHeader(out); ok {
		return out, nil
	}
	plausible := func(off int) bool {
		return off >= 0x40 && off <= len(out)-24 && peMachine(binary.LittleEndian.Uint16(out[off+4:]))
	}
	// The signature is where e_lfanew says, wiped: the machine after it
	// still reads as one.
	if off := int(binary.LittleEndian.Uint32(out[0x3c:])); plausible(off) {
		copy(out[off:], peSig)
		return out, nil
	}
	// e_lfanew is wiped: the signature is somewhere in the first page.
	for off := 0x40; off < min(len(out)-24, 0x1000); off += 4 {
		if bytes.Equal(out[off:off+4], peSig) && plausible(off) {
			binary.LittleEndian.PutUint32(out[0x3c:], uint32(off)) //nolint:gosec // under 0x1000
			return out, nil
		}
	}
	return nil, inputErr("no PE header found to repair")
}
