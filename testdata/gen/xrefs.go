package gen

import "encoding/binary"

// XrefInfo says where XrefPE put things, as VAs.
type XrefInfo struct {
	Base               uint64
	Text, Rdata, Data  uint64 // section starts
	F0, F1, Thunk      uint64 // .pdata functions (PE32+), or prologue-less starts (PE32)
	Loose              uint64 // a function only a pointer in .data names
	Str, Str2, Wide    uint64 // "krnl32.dll", "second.str", u"cfgdata"
	SlotAlloc, SlotGPA uint64 // IAT slots of kernel32.dll!VirtualAlloc and GetProcAddress
	GData              uint64 // a .data global f0 loads
	VTable, StrTable   uint64 // tables in .rdata (3 entries each)
	DataPtr            uint64 // the pointer to Loose in .data
	// Refs are the code reference sites (instruction VAs), in order:
	// f0's string, f0's import call, f0's load, f1's string, f1's call to
	// the thunk, the thunk's jmp through its slot.
	Refs []uint64
	// PE32 only: F2 holds pointer immediates that no relocation covers,
	// for the no-.reloc string pass. StrImms are the
	// sites that land on a string's start (mov ecx, Str2; push Wide);
	// Decoys are the ones that must stay unreferenced (push Str+3, inside
	// a string; push F0, code; push GData, data that is not a string).
	F2              uint64
	StrImms, Decoys []uint64
}

// XrefPE builds an inert PE (PE32+ x64 for bits 64, PE32 x86 for 32)
// with code that references a string, an import slot, a global and an
// import thunk, a vtable and a string table in .rdata, a code pointer in
// .data, and a .reloc for every absolute pointer. The code is only
// decoded and scanned, never run.
//
// Layout: .text 0x1000, .rdata 0x2000, .data 0x3000, then .pdata and
// .xdata (PE32+), .idata and .reloc.
func XrefPE(bits int) ([]byte, XrefInfo) { return xrefPE(bits, true) }

// XrefPE32NoReloc is XrefPE(32) without a .reloc section, as many 32-bit
// EXEs ship: every absolute operand is then only a pattern.
func XrefPE32NoReloc() ([]byte, XrefInfo) { return xrefPE(32, false) }

func xrefPE(bits int, withRelocs bool) ([]byte, XrefInfo) {
	is64 := bits == 64
	base := peImageBase(is64, false)
	in := XrefInfo{Base: base, Text: base + 0x1000, Rdata: base + 0x2000, Data: base + 0x3000}
	in.F0, in.F1, in.Thunk, in.Loose = in.Text, in.Text+0x40, in.Text+0x80, in.Text+0xa0
	in.Str, in.Str2, in.Wide = in.Rdata, in.Rdata+0x10, in.Rdata+0x20
	in.VTable, in.StrTable = in.Rdata+0x40, in.Rdata+0x80
	in.GData, in.DataPtr = in.Data, in.Data+0x10
	idataRVA := uint32(0x4000)
	if is64 {
		idataRVA = 0x6000 // after .pdata and .xdata
	}
	imps := []importDLL{{dll: "kernel32.dll", funcs: []string{"VirtualAlloc", "GetProcAddress"}}}
	_, _, iat := buildIdata(idataRVA, is64, imps)
	thunk := uint64(4)
	if is64 {
		thunk = 8
	}
	in.SlotAlloc = base + uint64(iat.VirtualAddress)
	in.SlotGPA = in.SlotAlloc + thunk

	le := binary.LittleEndian
	text := make([]byte, 0x100)
	for i := range text {
		text[i] = 0xcc
	}
	var relocs []uint32
	rva := func(va uint64) uint32 { return uint32(va - base) }                                                   //nolint:gosec // inside the image
	rel32 := func(at, next, to uint64) { le.PutUint32(text[at-in.Text:], uint32(int32(int64(to)-int64(next)))) } //nolint:gosec // small
	abs32 := func(at, to uint64) {
		le.PutUint32(text[at-in.Text:], uint32(to)) //nolint:gosec // PE32 VAs fit
		relocs = append(relocs, rva(at))
	}
	put := func(va uint64, b ...byte) { copy(text[va-in.Text:], b) }
	if is64 {
		put(in.F0, 0x48, 0x8d, 0x0d, 0, 0, 0, 0) // lea rcx, [rip+Str]
		rel32(in.F0+3, in.F0+7, in.Str)
		put(in.F0+7, 0xff, 0x15, 0, 0, 0, 0) // call [rip+SlotAlloc]
		rel32(in.F0+9, in.F0+13, in.SlotAlloc)
		put(in.F0+13, 0x48, 0x8b, 0x05, 0, 0, 0, 0) // mov rax, [rip+GData]
		rel32(in.F0+16, in.F0+20, in.GData)
		put(in.F0+20, 0xc3)
		put(in.F1, 0x48, 0x8d, 0x15, 0, 0, 0, 0) // lea rdx, [rip+Str]
		rel32(in.F1+3, in.F1+7, in.Str)
		put(in.F1+7, 0xe8, 0, 0, 0, 0) // call Thunk
		rel32(in.F1+8, in.F1+12, in.Thunk)
		put(in.F1+12, 0xc3)
		put(in.Thunk, 0xff, 0x25, 0, 0, 0, 0) // jmp [rip+SlotGPA]
		rel32(in.Thunk+2, in.Thunk+6, in.SlotGPA)
		in.Refs = []uint64{in.F0, in.F0 + 7, in.F0 + 13, in.F1, in.F1 + 7, in.Thunk}
	} else {
		put(in.F0, 0x55, 0x89, 0xe5, 0x68, 0, 0, 0, 0) // push ebp; mov ebp, esp; push offset Str
		abs32(in.F0+4, in.Str)
		put(in.F0+8, 0xff, 0x15, 0, 0, 0, 0) // call [SlotAlloc]
		abs32(in.F0+10, in.SlotAlloc)
		put(in.F0+14, 0xa1, 0, 0, 0, 0) // mov eax, [GData]
		abs32(in.F0+15, in.GData)
		put(in.F0+19, 0x5d, 0xc3)                      // pop ebp; ret
		put(in.F1, 0x55, 0x89, 0xe5, 0x68, 0, 0, 0, 0) // push ebp; mov ebp, esp; push offset Str
		abs32(in.F1+4, in.Str)
		put(in.F1+8, 0xe8, 0, 0, 0, 0) // call Thunk
		rel32(in.F1+9, in.F1+13, in.Thunk)
		put(in.F1+13, 0x5d, 0xc3)
		put(in.Thunk, 0xff, 0x25, 0, 0, 0, 0) // jmp [SlotGPA]
		abs32(in.Thunk+2, in.SlotGPA)
		in.Refs = []uint64{in.F0 + 3, in.F0 + 8, in.F0 + 14, in.F1 + 3, in.F1 + 8, in.Thunk}
		in.F2 = in.Text + 0xc0
		imm := func(at uint64, op byte, to uint64) { // never relocated
			put(at, op)
			le.PutUint32(text[at+1-in.Text:], uint32(to)) //nolint:gosec // PE32 VAs fit
		}
		imm(in.F2, 0xb9, in.Str2)     // mov ecx, offset Str2
		imm(in.F2+5, 0x68, in.Wide)   // push offset Wide
		imm(in.F2+10, 0x68, in.Str+3) // push Str+3: inside a string
		imm(in.F2+15, 0x68, in.F0)    // push F0: code
		imm(in.F2+20, 0x68, in.GData) // push GData: not a string
		put(in.F2+25, 0xc3)
		in.StrImms = []uint64{in.F2, in.F2 + 5}
		in.Decoys = []uint64{in.F2 + 10, in.F2 + 15, in.F2 + 20}
	}
	put(in.Loose, 0x31, 0xc0, 0xc3) // xor eax, eax; ret

	ptr := func(b []byte, at uint64, sec uint64, to uint64) {
		if is64 {
			le.PutUint64(b[at-sec:], to)
		} else {
			le.PutUint32(b[at-sec:], uint32(to)) //nolint:gosec // PE32 VAs fit
		}
		relocs = append(relocs, rva(at))
	}
	rdata := make([]byte, 0xa0)
	copy(rdata, "krnl32.dll\x00")
	copy(rdata[0x10:], "second.str\x00")
	for i, c := range "cfgdata" {
		rdata[0x20+2*i] = byte(c)
	}
	for i, to := range []uint64{in.F0, in.F1, in.Thunk} {
		ptr(rdata, in.VTable+uint64(i)*thunk, in.Rdata, to) //nolint:gosec // i < 3
	}
	for i, to := range []uint64{in.Str, in.Str2, in.Wide} {
		ptr(rdata, in.StrTable+uint64(i)*thunk, in.Rdata, to) //nolint:gosec // i < 3
	}
	data := make([]byte, 0x40)
	copy(data, "\x2a\x00\x00\x00")
	ptr(data, in.DataPtr, in.Data, in.Loose)

	opts := []Option{Section(".text", text), Section(".rdata", rdata), Section(".data", data),
		Imports("kernel32.dll", "VirtualAlloc", "GetProcAddress")}
	if withRelocs {
		opts = append(opts, Relocs(relocs...))
	}
	if is64 {
		opts = append(opts, Functions(Func{Off: 0, Size: 0x30}, Func{Off: 0x40, Size: 0x20}, Func{Off: 0x80, Size: 0x8}))
	} else {
		opts = append(opts, PE32)
	}
	return PE(opts...), in
}
