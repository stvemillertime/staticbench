package stackstr

import (
	"testing"

	"staticbench/internal/parsers"
	"staticbench/testdata/gen"
)

// FuzzFind: any bytes as a PE's x64 code or an ELF's AArch64 code, and
// any file, never fault; every string lies in the file.
func FuzzFind(f *testing.F) {
	data, _ := gen.DetectPE()
	f.Add(data, false)
	arm, _ := gen.DetectARM64()
	f.Add(arm, false)
	f.Add([]byte{0xc7, 0x44, 0x24, 0x20, 'a', 'b', 'c', 'd', 0x48, 0xb8, 1, 2, 3, 4, 5, 6, 7, 8, 0x48, 0x89, 0x44, 0x24, 0x28}, true)
	f.Add([]byte{0x66, 0x48, 0xc7, 0x44, 0x24, 0x20, 'a', 'b', 'c', 0x80, 0x66, 0x48, 0xc7, 0x44, 0x24, 0x28, 'd', 'e'}, true)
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
	for _, s := range Find(b, pf, nil).Strings {
		if s.Off < 0 || s.Len <= 0 || s.Off+s.Len > int64(len(b)) {
			t.Fatalf("string outside the file: %+v", s)
		}
	}
}
