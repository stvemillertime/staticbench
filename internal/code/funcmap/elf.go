package funcmap

import (
	"encoding/binary"
	"strings"

	"staticbench/internal/code"
	"staticbench/internal/code/a64"
	"staticbench/internal/disasm"
	"staticbench/internal/parsers/elf"
	"staticbench/internal/parsers/obj"
)

const (
	shtSymtab = 2
	shtRela   = 4
	shtRel    = 9
	shtDynsym = 11
)

func (b *builder) order() binary.ByteOrder {
	if b.f.Endian == "be" {
		return binary.BigEndian
	}
	return binary.LittleEndian
}

func (b *builder) ptrSize() int {
	if b.f.Bits == 64 {
		return 8
	}
	return 4
}

// ehFrame reads .eh_frame FDE ranges. Without section headers
// it finds .eh_frame through PT_GNU_EH_FRAME (.eh_frame_hdr's
// eh_frame_ptr) and reads until the terminator.
func (b *builder) ehFrame() {
	sec, va, hdrVA, at, ok := b.findEHFrame()
	if !ok {
		return
	}
	e := &ehFrame{sec: sec, va: va, order: b.order(), ptr: b.ptrSize(), dataRel: hdrVA, tk: b.tk,
		emit: func(start, end uint64) { b.addFunc(start, end, "", code.SrcFDE, -1) },
		anomaly: func(c string, rel int, detail string) {
			b.anomaly(c, at+int64(rel), "%s", detail)
		}}
	e.parse()
}

func (b *builder) findEHFrame() (sec []byte, va, hdrVA uint64, at int64, ok bool) {
	for _, s := range b.f.Sections {
		if s.Name == ".eh_frame" && s.Size > 0 && s.Addr != 0 {
			d, ok := obj.Bytes(b.data, obj.U64(s.Offset), obj.U64(s.Size))
			if !ok {
				return nil, 0, 0, 0, false
			}
			return d, s.Addr, 0, s.Offset, true
		}
	}
	if _, has := b.f.Section(".eh_frame"); has {
		return nil, 0, 0, 0, false // present but empty or unloaded
	}
	hdr, ok := elf.GNUEHFrame(b.data)
	if !ok {
		return nil, 0, 0, 0, false
	}
	hoff, ok := b.sp.VAToOffset(hdr)
	if !ok {
		b.anomaly("eh-frame-hdr-not-in-file", -1, "VA %#x", hdr)
		return nil, 0, 0, 0, false
	}
	h, ok := obj.Bytes(b.data, obj.U64(hoff), 4)
	if !ok || h[0] != 1 {
		b.anomaly("eh-frame-hdr-invalid", hoff, "")
		return nil, 0, 0, 0, false
	}
	e := &ehFrame{sec: b.data[hoff:], va: hdr, order: b.order(), ptr: b.ptrSize(), dataRel: hdr,
		anomaly: func(c string, rel int, detail string) { b.anomaly(c, hoff+int64(rel), "%s", detail) }}
	ptr, _, ok := e.pointer(e.sec, 4, h[1])
	if !ok {
		b.anomaly("eh-frame-hdr-invalid", hoff, "eh_frame_ptr encoding %#x", h[1])
		return nil, 0, 0, 0, false
	}
	off, ok := b.sp.VAToOffset(ptr)
	if !ok {
		b.anomaly("eh-frame-not-in-file", hoff, "VA %#x", ptr)
		return nil, 0, 0, 0, false
	}
	n := min(int64(len(b.data))-off, maxEHFrame)
	return b.data[off : off+n], ptr, hdr, off, true
}

// relocs reads the dynamic relocation tables: every relocation
// naming an undefined symbol is a GOT slot, and the PLT stubs are named
// from the JUMP_SLOT relocations they jump through.
func (b *builder) relocs() {
	f := b.f
	o := b.order()
	is64 := b.ptrSize() == 8
	got := map[uint64]string{} // slot VA -> symbol
	var pltOrder []string      // .rel[a].plt symbols, in table order
	total := 0
	for _, rs := range f.Sections {
		if (rs.Type != shtRela && rs.Type != shtRel) || rs.Size <= 0 || int(rs.Link) >= len(f.Sections) {
			continue
		}
		syms := f.Sections[rs.Link]
		if (syms.Type != shtDynsym && syms.Type != shtSymtab) || int(syms.Link) >= len(f.Sections) {
			continue
		}
		symData := b.secBytes(syms)
		strData := b.secBytes(f.Sections[syms.Link])
		ent := 8
		switch {
		case is64 && rs.Type == shtRela:
			ent = 24
		case is64:
			ent = 16
		case rs.Type == shtRela:
			ent = 12
		}
		symEnt := 16
		if is64 {
			symEnt = 24
		}
		rel := b.secBytes(rs)
		isPLT := strings.HasSuffix(rs.Name, ".plt")
		for i := 0; i+ent <= len(rel); i += ent {
			if b.tk.Stop() { // the deadline
				break
			}
			if total == maxRelocs {
				b.capped("relocations")
				break
			}
			total++
			var where, symIdx uint64
			if is64 {
				where, symIdx = o.Uint64(rel[i:]), o.Uint64(rel[i+8:])>>32
			} else {
				where, symIdx = uint64(o.Uint32(rel[i:])), uint64(o.Uint32(rel[i+4:])>>8)
			}
			if symIdx == 0 {
				continue
			}
			se, ok := obj.Bytes(symData, symIdx*uint64(symEnt), uint64(symEnt)) //nolint:gosec // symEnt > 0
			if !ok {
				b.anomaly("relocation-symbol-out-of-range", rs.Offset+int64(i), "%s: symbol %d", rs.Name, symIdx)
				continue
			}
			var shndx uint16
			if is64 {
				shndx = o.Uint16(se[6:])
			} else {
				shndx = o.Uint16(se[14:])
			}
			name, _ := obj.CString(strData, uint64(o.Uint32(se)), 1024)
			if name == "" || shndx != 0 {
				continue
			}
			if isPLT {
				pltOrder = append(pltOrder, name)
			}
			if _, dup := got[where]; dup {
				continue
			}
			got[where] = name
			off, ok := b.sp.VAToOffset(where)
			if !ok {
				off = -1
			}
			b.m.Slots = append(b.m.Slots, code.Slot{VA: where, Offset: off, Name: name})
		}
	}
	for _, s := range f.Sections {
		if s.Size > 0 && s.Addr != 0 && isPLTSection(s.Name) {
			b.plt(s, got, pltOrder)
		}
	}
}

func isPLTSection(name string) bool {
	switch name {
	case ".plt", ".plt.sec", ".plt.got", ".iplt":
		return true
	}
	return false
}

func (b *builder) secBytes(s obj.Section) []byte {
	if s.Size <= 0 {
		return nil
	}
	d, _ := obj.Bytes(b.data, obj.U64(s.Offset), obj.U64(s.Size))
	return d
}

// plt splits a PLT section into stubs and names each one: first from the
// GOT slot its indirect jump reads (decoded, so x86-64 [rip+X] and x86
// [abs] stubs name themselves), else by position against the
// .rel[a].plt order when the stub count matches.
func (b *builder) plt(s obj.Section, got map[uint64]string, order []string) {
	ent := int64(16)
	if s.EntSize >= 4 && s.EntSize <= 64 {
		ent = int64(s.EntSize) //nolint:gosec // bounded
	}
	data := b.secBytes(s)
	n := int64(len(data)) / ent
	// The header (PLT0) is one stub on x86, two on AArch64; .plt.sec and
	// .plt.got have none. With relocations, the count says which.
	hdr := int64(0)
	if s.Name == ".plt" {
		hdr = 1
		if b.f.Arch == "arm64" {
			hdr = 2
		}
		if k := n - int64(len(order)); len(order) > 0 && k >= 0 && k <= 2 {
			hdr = k
		}
	}
	positional := len(order) > 0 && n-hdr == int64(len(order))
	d, hasDec := disasm.For(disasm.Key(b.f.Arch, b.f.Endian))
	for i := hdr; i < n; i++ {
		if b.tk.Stop() { // the deadline
			break
		}
		if i-hdr == maxPLTStubs {
			b.capped("plt stubs")
			return
		}
		va := s.Addr + uint64(i*ent) //nolint:gosec // i, ent >= 0
		name := ""
		switch {
		case b.f.Arch == "arm64":
			name = got[StubSlotARM64(data[i*ent:(i+1)*ent], va)]
		case hasDec:
			name = stubTarget(d, data[i*ent:(i+1)*ent], va, got)
		}
		if name == "" && positional {
			name = order[i-hdr]
		}
		if name != "" {
			name += "@plt"
		}
		b.addFunc(va, va+uint64(ent), name, code.SrcPLT, s.Offset+i*ent) //nolint:gosec // ent > 0
	}
}

// StubSlotARM64 is the slot an AArch64 import stub jumps through: the
// address its ADRP and the LDR off the same register form, when a BR
// through the loaded register follows (an ELF PLT entry: adrp x16; ldr
// x17, [x16, #lo]; add x16, x16, #lo; br x17; a Mach-O __stubs entry:
// adrp x16; ldr x16, [x16, #lo]; br x16). 0 when stub is not one.
func StubSlotARM64(stub []byte, va uint64) uint64 {
	page, preg, slot, sreg := uint64(0), -1, uint64(0), -1
	for k := 0; k+4 <= len(stub) && k < 32; k += 4 {
		w, _ := a64.Word(stub[k:])
		pc := va + uint64(k) //nolint:gosec // k >= 0
		if rd, p, ok := a64.ADRP(w, pc); ok {
			page, preg = p, rd
			continue
		}
		if l, ok := a64.LdStUimm(w); ok && preg >= 0 && l.Rn == preg && l.Op == a64.Load && !l.SIMD && l.Size == 8 {
			slot, sreg = page+uint64(l.Off), l.Rt //nolint:gosec // unsigned offset
			continue
		}
		if rn, ok := a64.BR(w); ok {
			if sreg >= 0 && rn == sreg {
				return slot
			}
			return 0
		}
		if _, rn, _, ok := a64.AddImm(w); ok && rn == preg {
			continue
		}
		if w == 0xd503201f || w&0xfffff01f == 0xd503201f { // nop, bti and other hints
			continue
		}
		return 0
	}
	return 0
}

// stubTarget decodes one PLT stub and returns the symbol of the first GOT
// slot an operand names.
func stubTarget(d disasm.Decoder, stub []byte, va uint64, got map[uint64]string) string {
	for pos := 0; pos < len(stub); {
		in, _ := d.Decode(stub[pos:], va+uint64(pos)) //nolint:gosec // pos >= 0
		for _, op := range in.Operands {
			if op.HasRef {
				if name, ok := got[op.Ref]; ok {
					return name
				}
			}
		}
		if in.Flow == disasm.Indirect || in.Flow == disasm.Invalid || in.Len <= 0 {
			return ""
		}
		pos += in.Len
	}
	return ""
}
