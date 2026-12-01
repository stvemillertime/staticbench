package stackstr

import (
	"encoding/binary"
	"slices"
)

// A string of 16 bytes or more is often built from the file's data: the
// compiler loads its head into an SSE register from a constant
// (movdqa xmm1, [rip+X]), sometimes XORs it with a mask (pxor xmm1, xmm0)
// and stores the register to the frame (movdqu [rbp-0x50], xmm1), with
// the tail in immediate stores beside it. The load can be hundreds of
// bytes before the store, so what each register holds is kept across
// runs. Checked on gallium_tool 6f690ccf…:
// twelve names (NtQueryInformationProcess, RtlGetNtVersionNumbers …) have
// their first 16 bytes at .rdata 0x140027ad0…, XOR 0x55.
//
// Matched: movdqa/movdqu/movaps/movups/movapd/movupd (16 bytes) and
// movsd/movq (8), a register from [rip+disp32] (x86: [disp32]), register
// to register, and a register to [sp/bp+disp]; pxor/xorps/xorpd with a
// register or [rip+disp32]. VEX forms are not.

// maxXMMAge is how many code bytes after its load a register is still
// believed: something unmatched may have changed it since.
const maxXMMAge = 4096

// xval is what an SSE register holds, when it is the file's data.
type xval struct {
	ok    bool
	raw   []byte // the file's bytes, at src
	alt   []byte // after the XORs, nil when there were none
	src   int64
	at    int // where it was loaded, in the scanned bytes
	key   byte
	keyed bool
}

func (x *xval) cur() []byte {
	if x.alt != nil {
		return x.alt
	}
	return x.raw
}

// xor is x after an XOR with mask.
func (x xval) xor(mask []byte) xval {
	if !x.ok {
		return xval{}
	}
	cur := x.cur()
	n := min(len(cur), len(mask))
	if n == 0 {
		return xval{}
	}
	alt := make([]byte, n)
	uniform := true
	for i := range n {
		alt[i] = cur[i] ^ mask[i]
		uniform = uniform && mask[i] == mask[0]
	}
	// A second XOR leaves no one key between the file's bytes and these.
	x.keyed, x.key = x.alt == nil && uniform, mask[0]
	x.raw, x.alt = x.raw[:n], alt
	return x
}

const (
	xLoad = iota + 1
	xStore
	xXor
)

// matchXMM decodes one SSE move or XOR at i. A load, a register move and
// an XOR change what the registers hold and are a run's member that
// stores nothing; a store of a register holding the file's data to the
// frame is a data store.
func (s *scanner) matchXMM(i int) (store, bool) {
	b := s.data[i:]
	p := 0
	var pre, rex byte
	if p < len(b) && (b[p] == 0x66 || b[p] == 0xf2 || b[p] == 0xf3) {
		pre = b[p]
		p++
	}
	if s.mode == 64 && p < len(b) && b[p]&0xf0 == 0x40 {
		rex = b[p]
		p++
	}
	if p+2 >= len(b) || b[p] != 0x0f {
		return store{}, false
	}
	op := b[p+1]
	p += 2
	none66 := pre == 0 || pre == 0x66
	kind, size := 0, 16
	switch {
	case op == 0x6f && (pre == 0x66 || pre == 0xf3), (op == 0x28 || op == 0x10) && none66:
		kind = xLoad
	case op == 0x10 && pre == 0xf2, op == 0x7e && pre == 0xf3:
		kind, size = xLoad, 8
	case op == 0x7f && (pre == 0x66 || pre == 0xf3), (op == 0x29 || op == 0x11) && none66:
		kind = xStore
	case op == 0x11 && pre == 0xf2, op == 0xd6 && pre == 0x66:
		kind, size = xStore, 8
	case op == 0xef && pre == 0x66, op == 0x57 && none66:
		kind = xXor
	default:
		return store{}, false
	}
	m := b[p]
	mod, rm := m>>6, int(m&7)
	reg := int(m>>3&7) | int(rex&0x04)<<1
	member := func(end int) (store, bool) {
		return store{off: i, end: end, load: true, reg: -1, base: -1}, true
	}
	if mod == 3 { // register to register
		other := rm | int(rex&0x01)<<3
		switch kind {
		case xLoad:
			s.xmm[reg] = s.xmm[other]
		case xStore:
			s.xmm[other] = s.xmm[reg]
		case xXor:
			if src := s.xmm[other]; reg == other || !src.ok {
				s.xmm[reg] = xval{} // zeroed, or XORed with what is not known
			} else {
				s.xmm[reg] = s.xmm[reg].xor(src.cur())
			}
		}
		return member(i + p + 1)
	}
	if mod == 0 && rm == 5 { // [rip+disp32], or x86's [disp32]
		if p+5 > len(b) || kind == xStore {
			return store{}, false
		}
		end := i + p + 5
		data, src, ok := s.fileAt(binary.LittleEndian.Uint32(b[p+1:]), end, size)
		switch {
		case !ok:
			s.xmm[reg] = xval{}
		case kind == xLoad:
			s.xmm[reg] = xval{ok: true, raw: slices.Clone(data), src: src, at: i}
		default:
			s.xmm[reg] = s.xmm[reg].xor(data)
		}
		return member(end)
	}
	if kind != xStore {
		s.xmm[reg] = xval{} // loaded from, or XORed with, memory that is not the file's
		return store{}, false
	}
	if rex&0x03 != 0 {
		return store{}, false
	}
	base, disp, n, ok := modrm(b[p:], false)
	x := s.xmm[reg]
	if !ok || !x.ok || i < x.at || i-x.at > maxXMMAge {
		return store{}, false
	}
	st := store{off: i, end: i + p + n, base: base, disp: disp, reg: -1, data: true, src: x.src, key: x.key, keyed: x.keyed}
	st.val = x.raw[:min(size, len(x.raw))]
	if x.alt != nil {
		st.alt = x.alt[:min(size, len(x.alt))]
	}
	return st, true
}

// fileAt is the n bytes of the file a disp32 operand names, for the
// instruction ending at end (in the scanned bytes), and their offset.
func (s *scanner) fileAt(disp uint32, end, n int) ([]byte, int64, bool) {
	if s.toOff == nil || s.va == nil {
		return nil, 0, false
	}
	t := uint64(disp)
	if s.mode == 64 {
		v, ok := s.va(s.base + int64(end))
		if !ok {
			return nil, 0, false
		}
		t = v + uint64(int64(int32(disp))) //nolint:gosec // a signed disp32
	}
	off, ok := s.toOff(t)
	if !ok || off < 0 || off > int64(len(s.file)) || int64(n) > int64(len(s.file))-off {
		return nil, 0, false
	}
	return s.file[off : off+int64(n)], off, true
}
