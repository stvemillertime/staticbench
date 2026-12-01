package gen

import (
	"encoding/binary"
	"math/rand/v2"
)

// CodeX64 is n bytes of compiler-shaped x86-64 code: functions with a
// frame prologue, loads and stores off rbp/rsp, lea of rip-relative data,
// calls, compares and conditional branches, an epilogue, then int3
// padding to 16. It is only decoded and scanned (the region classifier),
// never run; branch and call targets are arbitrary.
func CodeX64(n int, seed uint64) []byte {
	code, _ := CodeX64Items(n, seed)
	return code
}

// CodeX64Items is CodeX64 with the offset of every item it wrote (an
// instruction, or a compare and its branch), for a fixture that
// rewrites operands where a compiler would.
func CodeX64Items(n int, seed uint64) (code []byte, items []int) {
	r := rand.New(rand.NewPCG(seed, 0x636f6465)) //nolint:gosec // fixture filler, not crypto
	le := binary.LittleEndian
	out := make([]byte, 0, n+64)
	u32 := func(v uint32) []byte { var b [4]byte; le.PutUint32(b[:], v); return b[:] }
	reg := func() byte { return byte(r.IntN(8)) }
	for len(out) < n {
		out = append(out, 0x55, 0x48, 0x89, 0xe5)                    // push rbp; mov rbp, rsp
		out = append(out, 0x48, 0x83, 0xec, byte(0x20+16*r.IntN(4))) // sub rsp, N
		body := 6 + r.IntN(18)
		for range body {
			items = append(items, len(out))
			switch r.IntN(10) {
			case 0, 1: // mov reg, [rbp-x]
				out = append(out, 0x48, 0x8b, 0x45|reg()<<3, byte(0x100-8*(1+r.IntN(8))))
			case 2: // mov [rbp-x], reg
				out = append(out, 0x48, 0x89, 0x45|reg()<<3, byte(0x100-8*(1+r.IntN(8))))
			case 3: // lea rcx, [rip-disp32]: below the image, so it references nothing
				out = append(out, 0x48, 0x8d, 0x0d)
				out = append(out, u32(uint32(0xf0000000+r.IntN(0x8000)))...)
			case 4: // call rel32
				out = append(out, 0xe8)
				out = append(out, u32(uint32(0xffff0000+r.IntN(0x8000)))...)
			case 5: // test eax, eax; jne rel8
				out = append(out, 0x85, 0xc0, 0x75, byte(4+r.IntN(40)))
			case 6: // cmp reg, imm8; je rel8
				out = append(out, 0x48, 0x83, 0xf8|reg(), byte(r.IntN(16)), 0x74, byte(2+r.IntN(30)))
			case 7: // xor eax, eax / mov eax, imm32
				if r.IntN(2) == 0 {
					out = append(out, 0x31, 0xc0)
				} else {
					out = append(out, 0xb8)
					out = append(out, u32(uint32(r.IntN(256)))...)
				}
			case 8: // mov rdx, rax / add rax, rcx
				out = append(out, 0x48, 0x89, 0xc0|reg()<<3|reg())
			default: // mov dword [rsp+x], imm32
				out = append(out, 0xc7, 0x44, 0x24, byte(4*r.IntN(16)))
				out = append(out, u32(uint32(r.IntN(4)))...)
			}
		}
		out = append(out, 0x48, 0x89, 0xec, 0x5d, 0xc3) // mov rsp, rbp; pop rbp; ret
		for len(out)%16 != 0 {
			out = append(out, 0xcc)
		}
	}
	for len(items) > 0 && items[len(items)-1] >= n {
		items = items[:len(items)-1]
	}
	return out[:n], items
}

// CodeARM64 is n bytes (rounded down to 4) of compiler-shaped ARM64
// code: stp/mov frame setup, loads and stores off sp, adrp+add, bl,
// cmp and b.cond, then the epilogue and ret. Never run.
func CodeARM64(n int, seed uint64) []byte {
	r := rand.New(rand.NewPCG(seed, 0x61726d36)) //nolint:gosec // fixture filler
	le := binary.LittleEndian
	out := make([]byte, 0, n+64)
	w := func(v uint32) { var b [4]byte; le.PutUint32(b[:], v); out = append(out, b[:]...) }
	for len(out) < n {
		w(0xa9bf7bfd) // stp x29, x30, [sp, #-16]!
		w(0x910003fd) // mov x29, sp
		for range 6 + r.IntN(18) {
			rd := uint32(r.IntN(16))
			switch r.IntN(8) {
			case 0, 1:
				w(0xf94003e0 | uint32(r.IntN(16))<<10 | rd) // ldr xd, [sp, #imm]
			case 2:
				w(0xf90003e0 | uint32(r.IntN(16))<<10 | rd) // str xd, [sp, #imm]
			case 3:
				w(0x90000000 | rd)                                    // adrp xd, page
				w(0x91000000 | rd<<5 | rd | uint32(r.IntN(4096))<<10) // add xd, xd, #lo12
			case 4:
				w(0x94000000 | uint32(r.IntN(1<<20))) // bl
			case 5:
				w(0xf100001f | rd<<5 | uint32(r.IntN(64))<<10) // cmp xd, #imm
				w(0x54000001 | uint32(r.IntN(64))<<5)          // b.ne
			case 6:
				w(0xd2800000 | uint32(r.IntN(256))<<5 | rd) // movz xd, #imm
			default:
				w(0xaa0003e0 | uint32(r.IntN(16))<<16 | rd) // mov xd, xm
			}
		}
		w(0xa8c17bfd) // ldp x29, x30, [sp], #16
		w(0xd65f03c0) // ret
	}
	return out[:n/4*4]
}
