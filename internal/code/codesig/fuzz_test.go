package codesig

import (
	"math/rand/v2"
	"testing"
)

// FuzzNormalize runs the normalizer over arbitrary bytes on every
// architecture at every level: it never panics, covers every byte, and
// the pattern always matches the bytes it came from.
func FuzzNormalize(f *testing.F) {
	f.Add(unhex(f, fnHex))
	f.Add(unhex(f, "C4 E2 79 18 05 10 00 00 00 62 F1 7C 48 10 44 24 01 0F 0F C1 B4 67 8B 46 08"))
	f.Add(unhex(f, "FD 7B BF A9 01 00 00 90 21 40 0D 91 10 00 00 94"))
	f.Fuzz(func(t *testing.T, b []byte) {
		for _, arch := range []string{"x86", "x86_64", "arm64"} {
			for _, lvl := range []Level{MaskOperands, MaskAddresses, MaskFrame} {
				n := Normalizer{Arch: arch, Level: lvl, IsAddr: func(v uint64) bool { return v&0xFFF == 0 },
					Refs: func(lo, hi uint64) []Range { return []Range{{lo + 1, lo + 3}} }}
				p, _ := n.Linear(b, 0x401000)
				if p.Len() != len(b) || len(p.Mask) != len(b) {
					t.Fatalf("%s: %d bytes for %d", arch, p.Len(), len(b))
				}
				if !p.Match(b) {
					t.Fatalf("%s: pattern does not match its bytes", arch)
				}
				if bp, _ := n.BuildPattern(b, 0x401000); bp.Len() != len(b) || !bp.Match(b) {
					t.Fatalf("%s: build pattern of %d bytes for %d, or no match", arch, bp.Len(), len(b))
				}
			}
		}
	})
}

// TestLayoutAgreesOnRandomCode measures how often the x86 layout cannot
// be confirmed against x86asm on random bytes: a gap in the ModRM tables
// would show up here as a high fallback rate.
func TestLayoutAgreesOnRandomCode(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	for _, arch := range []string{"x86", "x86_64"} {
		b := make([]byte, 1<<18)
		for i := range b {
			b[i] = byte(r.Uint32())
		}
		n := Normalizer{Arch: arch}
		_, st := n.Linear(b, 0x401000)
		rate := float64(st.Fallback) / float64(st.Insts)
		t.Logf("%s: %d insts, %d invalid bytes, %d fallbacks (%.3f%%)", arch, st.Insts, st.Invalid, st.Fallback, 100*rate)
		if rate > 0.002 {
			t.Errorf("%s: fallback rate %.3f%%", arch, 100*rate)
		}
	}
}

// TestLayoutCheckBites breaks one table entry and checks the self-check
// notices: the instructions using it fall back instead of masking the
// wrong bytes.
func TestLayoutCheckBites(t *testing.T) {
	for _, op := range []byte{0x8B, 0x69, 0xC7} {
		oneByteModRM[op] = !oneByteModRM[op]
		n := Normalizer{Arch: "x86_64"}
		var st Stats
		for _, in := range []string{"8B 45 F8", "69 C0 10 00 00 00", "C7 45 FC 00 01 00 00"} {
			_, s := n.Inst(unhex(t, in), 0x1000)
			st.Add(s)
		}
		oneByteModRM[op] = !oneByteModRM[op]
		if st.Fallback != 1 {
			t.Errorf("opcode %#x broken: %d fallbacks", op, st.Fallback)
		}
	}
	twoByteModRM[0xB6] = false
	_, st := (&Normalizer{Arch: "x86_64"}).Inst(unhex(t, "0F B6 44 24 08"), 0)
	twoByteModRM[0xB6] = true
	if st.Fallback != 1 {
		t.Errorf("0F B6 broken: %d fallbacks", st.Fallback)
	}
}
