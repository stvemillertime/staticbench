package cryptoconst

import (
	"testing"

	"staticbench/internal/parsers"
	"staticbench/testdata/gen"
)

// FuzzFind: any file, and any bytes as a PE's x64 code or an ELF's
// AArch64 code, never fault; hits lie in the file.
func FuzzFind(f *testing.F) {
	data, _ := gen.DetectPE()
	f.Add(data, false)
	arm, _ := gen.DetectARM64()
	f.Add(arm, false)
	f.Add([]byte{0xb8, 0xb9, 0x79, 0x37, 0x9e, 0x69, 0xc0, 0x95, 0xe9, 0xd1, 0x5b}, true)
	f.Fuzz(func(t *testing.T, b []byte, asCode bool) {
		if asCode {
			// The bytes as x64 code in a PE, and as AArch64 code in an ELF.
			a := gen.ELF(gen.ELF64, gen.AArch64, gen.Section(".text", b))
			check(t, a)
			b = gen.PE(gen.PE64, gen.Section(".text", b))
		}
		check(t, b)
	})
}

func check(t *testing.T, b []byte) {
	pf, _ := parsers.Parse(b)
	for _, h := range Find(b, pf, nil, nil).Hits {
		if h.Off < 0 || h.Len <= 0 || h.Off+h.Len > int64(len(b)) {
			t.Fatalf("hit outside the file: %+v", h)
		}
	}
}
