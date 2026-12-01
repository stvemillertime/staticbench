package gen

import (
	"encoding/binary"
	"hash/crc32"
	"math/bits"
)

// DetectInfo says where DetectPE put things, as VAs (offsets where
// marked).
type DetectInfo struct {
	Base, Text, Rdata         uint64
	Entry, Cookie, Main, Fill uint64 // the functions (.pdata); Entry is an MSVC-style CRT stub
	Crypt                     uint64
	Sbox, CRC                 uint64 // the AES S-box and the CRC32 table in .rdata
	// TEA, Ror13 and FNV are the VAs of Main's immediates 0x9e3779b9,
	// ror13("LoadLibraryA") and 0x811c9dc5; Murmur is Crypt's 0x5bd1e995.
	TEA, Ror13, FNV, Murmur uint64
	// Stack are the stack strings Main builds.
	Stack []string
	// PayloadOff is the file offset of the PE embedded in the overlay.
	PayloadOff int64
}

// DetectStack are DetectPE's stack strings, in the order Main builds
// them; "kernel32" is UTF-16LE.
var DetectStack = []string{"cmd.exe /c whoami", "VirtualAlloc", "kernel32", "secret!"}

// DetectPE builds an inert PE32+ x64 for the quick detectors:
// an MSVC-style entry stub (sub rsp, 28h; call cookie; add rsp,
// 28h; jmp main), a main that builds four stack strings (dword stores
// off rsp, movabs pairs, UTF-16 dword stores off rbp, byte stores) and
// loads three hash constants as immediates and references an AES S-box
// and a CRC32 table in .rdata, a second function referencing the CRC
// table, compiler-shaped filler code, a high-entropy .ndata section and
// a PE32 embedded in the overlay. The code is only decoded and scanned,
// never run.
func DetectPE() ([]byte, DetectInfo) {
	le := binary.LittleEndian
	var lay Layout
	build := func(rdataRVA uint64) ([]byte, DetectInfo) {
		base := peImageBase(true, false)
		in := DetectInfo{Base: base, Text: base + 0x1000, Rdata: base + rdataRVA}
		in.Entry, in.Cookie, in.Main, in.Crypt, in.Fill = in.Text, in.Text+0x20, in.Text+0x40, in.Text+0x1c0, in.Text+0x200
		in.Sbox, in.CRC = in.Rdata, in.Rdata+0x100
		text := CodeX64(0x2000, 11)
		for i := range 0x200 {
			text[i] = 0xcc
		}
		at := uint64(0)
		emit := func(fn uint64, b ...byte) uint64 {
			if fn != 0 {
				at = fn
			}
			va := at
			copy(text[at-in.Text:], b)
			at += uint64(len(b))
			return va
		}
		rel := func(va uint64, n int, to uint64) { // the rel32/disp32 ends the n-byte instruction
			next := va + uint64(n)                                                    //nolint:gosec // small
			le.PutUint32(text[next-4-in.Text:], uint32(int32(int64(to)-int64(next)))) //nolint:gosec // small
		}
		u32 := func(v uint32) []byte { var b [4]byte; le.PutUint32(b[:], v); return b[:] }
		// Entry: the MSVC x64 mainCRTStartup shape.
		emit(in.Entry, 0x48, 0x83, 0xec, 0x28)
		rel(emit(0, 0xe8, 0, 0, 0, 0), 5, in.Cookie)
		emit(0, 0x48, 0x83, 0xc4, 0x28)
		rel(emit(0, 0xe9, 0, 0, 0, 0), 5, in.Main)
		// Cookie: references a string, so its neighborhood scores (and the
		// Fns view has a boilerplate row to collapse).
		rel(emit(in.Cookie, 0x48, 0x8d, 0x0d, 0, 0, 0, 0), 7, in.Rdata+0x500) // lea rcx, [rip+str]
		emit(0, 0x31, 0xc0, 0xc3)
		// Main: "cmd.exe /c whoami" as dword stores off rsp, a xor between.
		emit(in.Main, 0x48, 0x83, 0xec, 0x68)
		for i, w := range []string{"cmd.", "exe ", "/c w", "hoam"} {
			emit(0, append([]byte{0xc7, 0x44, 0x24, byte(0x20 + 4*i)}, w...)...)
			if i == 1 {
				emit(0, 0x31, 0xc0)
			}
		}
		emit(0, 0x66, 0xc7, 0x44, 0x24, 0x30, 'i', 0)
		// "VirtualAlloc" as movabs rax / mov [rsp+X], rax pairs.
		emit(0, append([]byte{0x48, 0xb8}, "VirtualA"...)...)
		emit(0, 0x48, 0x89, 0x44, 0x24, 0x40)
		emit(0, append([]byte{0x48, 0xb8}, "lloc\x00\x00\x00\x00"...)...)
		emit(0, 0x48, 0x89, 0x44, 0x24, 0x48)
		// u"kernel32" as dword stores off rbp.
		for i, w := range []string{"k\x00e\x00", "r\x00n\x00", "e\x00l\x00", "3\x002\x00"} {
			emit(0, append([]byte{0xc7, 0x45, byte(0xd0 + 4*i)}, w...)...)
		}
		emit(0, 0x66, 0xc7, 0x45, 0xe0, 0, 0)
		// "secret!" as byte stores off rbp.
		for i, c := range []byte("secret!\x00") {
			emit(0, 0xc6, 0x45, byte(0xc0+i), c)
		}
		// Hash constants as immediates.
		in.TEA = emit(0, append([]byte{0xb8}, u32(0x9e3779b9)...)...)              // mov eax, 0x9e3779b9
		in.Ror13 = emit(0, append([]byte{0xb9}, u32(ror13("LoadLibraryA"))...)...) // mov ecx, ror13(LoadLibraryA)
		in.FNV = emit(0, append([]byte{0xba}, u32(0x811c9dc5)...)...)              // mov edx, 0x811c9dc5
		in.TEA, in.Ror13, in.FNV = in.TEA+1, in.Ror13+1, in.FNV+1
		rel(emit(0, 0x48, 0x8d, 0x0d, 0, 0, 0, 0), 7, in.Sbox) // lea rcx, [rip+Sbox]
		rel(emit(0, 0x48, 0x8d, 0x15, 0, 0, 0, 0), 7, in.CRC)  // lea rdx, [rip+CRC]
		emit(0, 0x48, 0x83, 0xc4, 0x68, 0xc3)
		// Crypt: the CRC table and a MurmurHash2 multiply.
		rel(emit(in.Crypt, 0x48, 0x8d, 0x0d, 0, 0, 0, 0), 7, in.CRC)
		in.Murmur = emit(0, append([]byte{0x69, 0xc0}, u32(0x5bd1e995)...)...) + 2 // imul eax, eax, 0x5bd1e995
		emit(0, 0xc3)

		rdata := make([]byte, 0x600)
		sb := aesSbox()
		copy(rdata, sb[:])
		tab := crc32.MakeTable(crc32.IEEE)
		for i, v := range tab {
			le.PutUint32(rdata[0x100+4*i:], v)
		}
		copy(rdata[0x500:], "Software\\Microsoft\\Windows\\CurrentVersion\\Run\x00")
		img := PE(PE64, Section(".text", text), Section(".rdata", rdata), Section(".ndata", Random(8192, 21)),
			Functions(Func{Off: 0, Size: 0x20}, Func{Off: 0x20, Size: 0x10}, Func{Off: 0x40, Size: 0x180},
				Func{Off: 0x1c0, Size: 0x40}, Func{Off: 0x200, Size: 0x200}),
			Record(&lay))
		in.Stack = DetectStack
		return img, in
	}
	build(0x3000)
	rd, _ := lay.Section(".rdata")
	img, in := build(rd.Addr)
	img = append(img, make([]byte, 512)...)
	in.PayloadOff = int64(len(img))
	img = append(img, PE(PE32, Section(".text", CodeX64(2048, 3)))...)
	return img, in
}

func ror13(name string) uint32 {
	var h uint32
	for i := 0; i < len(name); i++ {
		h = bits.RotateLeft32(h, -13) + uint32(name[i])
	}
	return h
}

func aesSbox() [256]byte {
	var s [256]byte
	p, q := byte(1), byte(1)
	for {
		p = p ^ (p << 1) ^ (((p >> 7) & 1) * 0x1b)
		q ^= q << 1
		q ^= q << 2
		q ^= q << 4
		if q&0x80 != 0 {
			q ^= 0x09
		}
		x := q ^ bits.RotateLeft8(q, 1) ^ bits.RotateLeft8(q, 2) ^ bits.RotateLeft8(q, 3) ^ bits.RotateLeft8(q, 4)
		s[p] = x ^ 0x63
		if p == 1 {
			break
		}
	}
	s[0] = 0x63
	return s
}
