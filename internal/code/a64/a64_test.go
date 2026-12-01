package a64

import (
	"encoding/binary"
	"math/rand/v2"
	"strings"
	"testing"

	"staticbench/third_party/arm64asm"
)

func word(w uint32) []byte {
	b := make([]byte, 4)
	binary.LittleEndian.PutUint32(b, w)
	return b
}

// check decodes w with x/arch and returns the instruction, or false when
// x/arch rejects it.
func xdecode(w uint32) (arm64asm.Inst, bool) {
	in, err := arm64asm.Decode(word(w))
	return in, err == nil && in.Op != 0
}

// TestAgainstXArch checks every bit decoder against arm64asm on random
// words: whenever a64 accepts a word, x/arch must decode it as the same
// instruction with the same registers and address.
func TestAgainstXArch(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	const pc = 0x100004000
	counts := map[string]int{}
	for range 4_000_000 {
		w := r.Uint32()
		in, ok := xdecode(w)
		if rd, page, hit := ADRP(w, pc); hit {
			counts["adrp"]++
			if !ok || in.Op != arm64asm.ADRP {
				t.Fatalf("%#08x: a64 ADRP, x/arch %v", w, in)
			}
			want := pc&^0xfff + uint64(int64(in.Args[1].(arm64asm.PCRel)))
			if page != want || rd != int(in.Args[0].(arm64asm.Reg)-arm64asm.X0) {
				t.Fatalf("%#08x: adrp x%d, %#x; x/arch %v (%#x)", w, rd, page, in, want)
			}
		}
		if _, to, hit := ADR(w, pc); hit {
			counts["adr"]++
			if !ok || in.Op != arm64asm.ADR || to != pc+uint64(int64(in.Args[1].(arm64asm.PCRel))) {
				t.Fatalf("%#08x: a64 ADR %#x, x/arch %v", w, to, in)
			}
		}
		if to, link, hit := Branch(w, pc); hit {
			counts["b"]++
			op := arm64asm.B
			if link {
				op = arm64asm.BL
			}
			if !ok || in.Op != op || to != pc+uint64(int64(in.Args[0].(arm64asm.PCRel))) {
				t.Fatalf("%#08x: a64 B/BL %#x, x/arch %v", w, to, in)
			}
		}
		if rt, to, _, hit := LdrLit(w, pc); hit && ok {
			counts["ldr-lit"]++
			var rel arm64asm.PCRel
			found := false
			for _, a := range in.Args {
				if p, isP := a.(arm64asm.PCRel); isP {
					rel, found = p, true
				}
			}
			if !found || to != pc+uint64(int64(rel)) {
				t.Fatalf("%#08x: a64 LDR literal x%d %#x, x/arch %v", w, rt, to, in)
			}
		}
		if rd, rn, imm, hit := AddImm(w); hit && ok {
			counts["add"]++
			s := strings.ToLower(arm64asm.GNUSyntax(in))
			if !strings.HasPrefix(s, "add ") && !strings.HasPrefix(s, "mov ") {
				t.Fatalf("%#08x: a64 ADD x%d, x%d, #%#x; x/arch %q", w, rd, rn, imm, s)
			}
		}
		if l, hit := LdStUimm(w); hit && ok {
			counts["ldst"]++
			mi, isMem := in.Args[len(argsOf(in))-1].(arm64asm.MemImmediate)
			if !isMem || int(mi.Base-arm64asm.RegSP(arm64asm.X0)) != l.Rn {
				t.Fatalf("%#08x: a64 ldst %+v; x/arch %v", w, l, in)
			}
			if got := memOff(mi); got != l.Off {
				t.Fatalf("%#08x: a64 ldst off %d; x/arch %v (%d)", w, l.Off, in, got)
			}
		}
		if m, hit := MovWide(w); hit && ok {
			counts["mov"]++
			s := strings.ToLower(arm64asm.GNUSyntax(in))
			if !strings.HasPrefix(s, "mov") {
				t.Fatalf("%#08x: a64 mov %+v; x/arch %q", w, m, s)
			}
		}
	}
	for _, k := range []string{"adrp", "adr", "b", "ldr-lit", "add", "ldst", "mov"} {
		if counts[k] < 1000 {
			t.Errorf("%s: only %d random hits", k, counts[k])
		}
	}
}

func argsOf(in arm64asm.Inst) []arm64asm.Arg {
	var out []arm64asm.Arg
	for _, a := range in.Args {
		if a == nil {
			break
		}
		out = append(out, a)
	}
	return out
}

// memOff reads the offset back out of x/arch's text: MemImmediate keeps
// its immediate unexported.
func memOff(m arm64asm.MemImmediate) int64 {
	s := m.String()
	i := strings.Index(s, "#")
	if i < 0 {
		return 0
	}
	t := strings.TrimRight(s[i+1:], "]!")
	var v int64
	neg := strings.HasPrefix(t, "-")
	t = strings.TrimPrefix(t, "-")
	base := int64(10)
	if strings.HasPrefix(t, "0x") {
		base, t = 16, t[2:]
	}
	for _, c := range t {
		var d int64
		switch {
		case c >= '0' && c <= '9':
			d = int64(c - '0')
		case c >= 'a' && c <= 'f':
			d = int64(c-'a') + 10
		default:
			return v
		}
		v = v*base + d
	}
	if neg {
		v = -v
	}
	return v
}

func TestEncodings(t *testing.T) {
	const pc = 0x401000
	// adrp x0, 0x412000
	if rd, page, ok := ADRP(0xb0000080, pc); !ok || rd != 0 || page != 0x412000 {
		t.Errorf("adrp: x%d %#x %v", rd, page, ok)
	}
	// add x0, x0, #0x123
	if rd, rn, imm, ok := AddImm(0x91048c00); !ok || rd != 0 || rn != 0 || imm != 0x123 {
		t.Errorf("add: %d %d %#x %v", rd, rn, imm, ok)
	}
	// ldr x17, [x16, #0x18]
	if l, ok := LdStUimm(0xf9400e11); !ok || l.Rt != 17 || l.Rn != 16 || l.Off != 0x18 || l.Op != Load || l.Size != 8 {
		t.Errorf("ldr: %+v %v", l, ok)
	}
	// br x17
	if rn, ok := BR(0xd61f0220); !ok || rn != 17 {
		t.Errorf("br: %d %v", rn, ok)
	}
	// bl .+8
	if to, link, ok := Branch(0x94000002, pc); !ok || !link || to != pc+8 {
		t.Errorf("bl: %#x %v %v", to, link, ok)
	}
	if !Ends(0xd65f03c0) || !Ends(0x14000001) || !Ends(0xd61f0220) || Ends(0xd63f0100) || Ends(0x94000001) {
		t.Error("Ends: ret, b, br end; blr, bl do not")
	}
	// movz w8, #0x4e8e; movk w8, #0xec0e, lsl #16
	var tr Tracker
	tr.Step(0x5289d1c8, 0)
	tr.Step(0x72bd81c8, 1)
	if v, steps, start, ok := tr.Known(8); !ok || v != 0xec0e4e8e || steps != 2 || start != 0 {
		t.Errorf("tracker: %#x %d %d %v", v, steps, start, ok)
	}
	tr.Step(0x94000001, 2) // bl: w8 is caller-saved
	if _, _, _, ok := tr.Known(8); ok {
		t.Error("bl must clobber w8")
	}
	// movn x1, #0 is -1.
	tr.Step(0x92800001, 3)
	if v, _, _, ok := tr.Known(1); !ok || v != ^uint64(0) {
		t.Errorf("movn: %#x %v", v, ok)
	}
	// add x1, x1, #1 writes x1.
	tr.Step(0x91000421, 4)
	if _, _, _, ok := tr.Known(1); ok {
		t.Error("add must forget x1")
	}
	// str w8, [sp, #8] does not write w8; ldr w8, [sp] does.
	if Writes(0xb9000be8, 8) || !Writes(0xb94003e8, 8) {
		t.Error("Writes: str reads Rt, ldr writes it")
	}
	// stp x29, x30, [sp, #-16]! writes sp (writeback), not x29.
	if !Writes(0xa9bf7bfd, 31) || Writes(0xa9bf7bfd, 29) {
		t.Error("Writes: stp pre-index writes sp only")
	}
}

func FuzzWord(f *testing.F) {
	for _, w := range []uint32{0xb0000080, 0x91048c00, 0xf9400e11, 0xd61f0220, 0x94000002, 0x5289d1c8, 0xa9bf7bfd, 0x58000041, 0} {
		f.Add(w, uint64(0x401000))
	}
	f.Fuzz(func(t *testing.T, w uint32, pc uint64) {
		// Nothing panics, and every decoded register is a register.
		reg := func(r int) {
			if r < 0 || r > 31 {
				t.Fatalf("%#08x: register %d", w, r)
			}
		}
		if rd, _, ok := ADRP(w, pc); ok {
			reg(rd)
		}
		if rd, _, ok := ADR(w, pc); ok {
			reg(rd)
		}
		if rd, rn, _, ok := AddImm(w); ok {
			reg(rd)
			reg(rn)
		}
		for _, dec := range []func(uint32) (LdSt, bool){LdStUimm, LdStImm9, LdStPair} {
			if l, ok := dec(w); ok {
				reg(l.Rt)
				reg(l.Rn)
				reg(l.Rt2)
				if l.Size < 1 || l.Size > 16 {
					t.Fatalf("%#08x: size %d", w, l.Size)
				}
			}
		}
		if rt, _, _, ok := LdrLit(w, pc); ok {
			reg(rt)
		}
		if to, _, ok := Branch(w, pc); ok && (to-pc)%4 != 0 {
			t.Fatalf("%#08x: branch to %#x from %#x", w, to, pc)
		}
		if rn, ok := BR(w); ok {
			reg(rn)
		}
		_ = Ends(w) || Call(w)
		for r := range 32 {
			_ = Writes(w, r)
		}
		var tr Tracker
		tr.Step(w, 0)
		tr.Step(w, 1)
		for r := range 32 {
			tr.Known(r)
		}
	})
}
