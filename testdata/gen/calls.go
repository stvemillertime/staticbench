package gen

import "encoding/binary"

// CallsInfo says where CallsPE32 put things, as VAs.
type CallsInfo struct {
	Base        uint64
	Text, Rdata uint64
	// A is the entry point; B, C, D and E are functions nothing but a
	// direct call names: B (called from A and D, int3 before it), C and D
	// (one call each, int3 before them), E (two calls, right after D's
	// last instruction with no padding).
	A, B, C, D, E uint64
	StrB, StrC    uint64 // "calls.fixture.b" (pushed by B), "calls.fixture.c" (by C)
	// Decoy is where the e8 inside A's mov eax, imm32 would land: the
	// middle of B, after a byte that ends nothing. Self is the target of
	// A's call $+5.
	Decoy, Self uint64
}

// CallsPE32 builds an inert PE32 x86 with no .pdata, no exports and no
// code pointer in data, as most 32-bit malware ships: only the entry
// point is a start the file states, and every other function is known
// only as the target of a direct call (call rel32). The code is only
// decoded and scanned, never run.
//
// Layout: .text 0x1000, .rdata 0x2000, then .reloc.
func CallsPE32() ([]byte, CallsInfo) {
	base := peImageBase(false, false)
	in := CallsInfo{Base: base, Text: base + 0x1000, Rdata: base + 0x2000}
	in.A, in.B, in.C, in.D, in.E = in.Text, in.Text+0x30, in.Text+0x40, in.Text+0x50, in.Text+0x55
	in.StrB, in.StrC = in.Rdata, in.Rdata+0x20
	in.Decoy, in.Self = in.B+6, in.A+0x28
	le := binary.LittleEndian
	text := make([]byte, 0x80)
	for i := range text {
		text[i] = 0xcc
	}
	var relocs []uint32
	put := func(va uint64, b ...byte) { copy(text[va-in.Text:], b) }
	call := func(va, to uint64) {
		put(va, 0xe8)
		le.PutUint32(text[va+1-in.Text:], uint32(int32(int64(to)-int64(va+5)))) //nolint:gosec // small
	}
	push := func(va, to uint64) { // push offset to; pop eax; ret
		put(va, 0x68)
		le.PutUint32(text[va+1-in.Text:], uint32(to)) //nolint:gosec // PE32 VAs fit
		relocs = append(relocs, uint32(va+1-base))    //nolint:gosec // inside the image
		put(va+5, 0x58, 0xc3)
	}
	put(in.A, 0x55, 0x89, 0xe5) // push ebp; mov ebp, esp
	call(in.A+0x03, in.B)
	call(in.A+0x08, in.C)
	call(in.A+0x0d, in.D)
	call(in.A+0x12, in.E)
	call(in.A+0x17, in.E)
	put(in.A+0x1c, 0xb8)             // mov eax, 0x000014e8: its e8 reads as a call to Decoy
	call(in.A+0x1d, in.Decoy)        // (the immediate, and the first byte of the next instruction)
	put(in.A+0x22, 0xc0)             // 00 c0: add al, al
	call(in.A+0x23, in.Self)         // call $+5
	put(in.A+0x28, 0x58, 0x5d, 0xc3) // pop eax; pop ebp; ret
	push(in.B, in.StrB)
	push(in.C, in.StrC)
	call(in.D, in.B)            // D ends in a call that does not return
	put(in.E, 0x31, 0xc0, 0xc3) // xor eax, eax; ret

	rdata := make([]byte, 0x40)
	copy(rdata, "calls.fixture.b\x00")
	copy(rdata[0x20:], "calls.fixture.c\x00")
	return PE(PE32, Section(".text", text), Section(".rdata", rdata), Relocs(relocs...)), in
}
