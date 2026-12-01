package format

import (
	"slices"
	"testing"

	"staticbench/internal/evidence"
	"staticbench/testdata/gen"
)

func TestSniffFixtures(t *testing.T) {
	cases := []struct {
		name string
		data []byte
		want evidence.FormatInfo
	}{
		{"pe32", gen.PE(gen.PE32), evidence.FormatInfo{Format: PE, Arch: "x86", Bits: 32, Endian: "le"}},
		{"pe32-arm", gen.PE(gen.PE32, gen.ARM), evidence.FormatInfo{Format: PE, Arch: "arm", Bits: 32, Endian: "le"}},
		{"pe64-dll", gen.PE(gen.PE64, gen.DLL), evidence.FormatInfo{Format: PE, Arch: "x86_64", Bits: 64, Endian: "le"}},
		{"pe64-arm64", gen.PE(gen.PE64, gen.AArch64), evidence.FormatInfo{Format: PE, Arch: "arm64", Bits: 64, Endian: "le"}},
		{"elf32", gen.ELF(gen.ELF32), evidence.FormatInfo{Format: ELF, Arch: "x86", Bits: 32, Endian: "le"}},
		{"elf32-arm", gen.ELF(gen.ELF32, gen.ARM), evidence.FormatInfo{Format: ELF, Arch: "arm", Bits: 32, Endian: "le"}},
		{"elf64", gen.ELF(gen.ELF64), evidence.FormatInfo{Format: ELF, Arch: "x86_64", Bits: 64, Endian: "le"}},
		{"elf64-aarch64", gen.ELF(gen.ELF64, gen.AArch64, gen.DLL), evidence.FormatInfo{Format: ELF, Arch: "arm64", Bits: 64, Endian: "le"}},
		{"macho-x86_64", gen.MachO(gen.X86_64), evidence.FormatInfo{Format: MachO, Arch: "x86_64", Bits: 64, Endian: "le"}},
		{"macho-arm64", gen.MachO(gen.ARM64), evidence.FormatInfo{Format: MachO, Arch: "arm64", Bits: 64, Endian: "le"}},
		{"fat", gen.Fat(gen.MachO(gen.X86_64), gen.MachO(gen.ARM64)), evidence.FormatInfo{Format: MachOFat, Endian: "be"}},
		{"fat-1", gen.Fat(gen.MachO(gen.ARM64)), evidence.FormatInfo{Format: MachOFat, Arch: "arm64", Endian: "be"}},

		{"dex", gen.DEX("Lsb/A;"), evidence.FormatInfo{Format: DEX, Endian: "le"}},
		{"lnk", gen.LNK("sb", 1_700_000_000), evidence.FormatInfo{Format: LNK, Endian: "le"}},

		// Documents and containers.
		{"ole", gen.OLEMacros(), evidence.FormatInfo{Format: OLE, Endian: "le"}},
		{"ole-msi", gen.OLEMSI(), evidence.FormatInfo{Format: OLE, Endian: "le"}},
		{"pdf", gen.PDF(), evidence.FormatInfo{Format: PDF}},
		{"pdf-behind-junk", append([]byte("junk, then the header\n"), gen.PDF()...), evidence.FormatInfo{Format: PDF}},
		{"rtf", gen.RTF(), evidence.FormatInfo{Format: RTF}},
		{"rtf-short-header", []byte(`{\rt{\object}}`), evidence.FormatInfo{Format: RTF}},
		{"jar", gen.JAR(), evidence.FormatInfo{Format: Zip}},
		{"apk", gen.APK(), evidence.FormatInfo{Format: Zip}},
		{"shellcode", gen.Shellcode().Data, evidence.FormatInfo{Format: Unknown}},
		{"ole-magic-only", []byte("\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1 and nothing else"), evidence.FormatInfo{Format: Unknown}},
		{"pdf-no-version", []byte("%PDF-x.y is not a header at all"), evidence.FormatInfo{Format: Unknown}},
		{"pdf-past-the-window", append(make([]byte, 1024), gen.PDF()...), evidence.FormatInfo{Format: Unknown}},
		{"rtf-not-first", []byte(` {\rtf1}`), evidence.FormatInfo{Format: Unknown}},

		// Hand-made blobs.
		{"dex-bad-version", []byte("dex\n0x5\x00"), evidence.FormatInfo{Format: Unknown}},
		{"lnk-short", []byte(lnkHeader[:19]), evidence.FormatInfo{Format: Unknown}},
		{"zip", []byte("PK\x03\x04\x14\x00"), evidence.FormatInfo{Format: Zip}},
		{"zip-empty", []byte("PK\x05\x06" + string(make([]byte, 18))), evidence.FormatInfo{Format: Zip}},
		{"elf-be-mips", []byte("\x7fELF\x01\x02\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x02\x00\x08"),
			evidence.FormatInfo{Format: ELF, Arch: "mips", Bits: 32, Endian: "be"}},
		{"macho-be-ppc", []byte{0xfe, 0xed, 0xfa, 0xce, 0, 0, 0, 18}, evidence.FormatInfo{Format: MachO, Arch: "ppc", Bits: 32, Endian: "be"}},
		{"java-class", []byte{0xca, 0xfe, 0xba, 0xbe, 0, 0, 0, 52}, evidence.FormatInfo{Format: Unknown}},
		{"dos-only", append([]byte("MZ"), make([]byte, 0x40)...), evidence.FormatInfo{Format: Unknown}},
		{"empty", nil, evidence.FormatInfo{Format: Unknown}},
		{"one-byte", []byte{'M'}, evidence.FormatInfo{Format: Unknown}},
		{"text", []byte("hello, world\n"), evidence.FormatInfo{Format: Unknown}},
	}
	for _, tc := range cases {
		if got := Sniff(tc.data); got != tc.want {
			t.Errorf("%s: got %+v, want %+v", tc.name, got, tc.want)
		}
	}
}

func TestSniffWellformedVariants(t *testing.T) {
	for _, v := range gen.Wellformed() {
		if got := Sniff(v.Data).Format; got != v.Format {
			t.Errorf("%s: sniffed %q, want %q", v.Name, got, v.Format)
		}
	}
}

// TestSniffDocuments: Sniff names every document fixture, and a JAR, an
// APK and an OOXML package are "zip" (the zip parser says which).
func TestSniffDocuments(t *testing.T) {
	for _, v := range gen.Documents() {
		if got := Sniff(v.Data).Format; got != v.Format {
			t.Errorf("%s: sniffed %q, want %q", v.Name, got, v.Format)
		}
	}
	for _, v := range gen.MalformedDocuments() {
		checkInvariants(t, v.Data, Sniff(v.Data))
	}
}

// The header checks the carver and the parsers share with Sniff.
func TestDocumentHeaders(t *testing.T) {
	pdf := gen.PDF()
	if n, ok := PDFLen(pdf); !ok || n != int64(len(pdf)) {
		t.Errorf("PDFLen = %d %v, want %d", n, ok, len(pdf))
	}
	if at := PDFStart(append([]byte("%PDF-junk "), pdf...)); at != 10 {
		t.Errorf("PDFStart skips a false header to %d, want 10", at)
	}
	ole := gen.OLEMacros()
	if ss, ok := OLEHeader(ole); !ok || ss != 512 {
		t.Errorf("OLEHeader = %d %v", ss, ok)
	}
	if n, ok := OLELen(append(ole, "tail"...)); !ok || n != int64(len(ole)) {
		t.Errorf("OLELen = %d %v, want %d", n, ok, len(ole))
	}
	for _, d := range [][]byte{nil, []byte("{"), []byte(`{\r`), ole[:511], pdf[:15]} {
		_, o := OLEHeader(d)
		if o || PDFHeader(d) || RTFHeader(d) && len(d) < 5 {
			t.Errorf("a header read from %q", d[:min(len(d), 8)])
		}
	}
}

func TestSniffMalformedNoPanic(t *testing.T) {
	for _, v := range gen.Malformed() {
		checkInvariants(t, v.Data, Sniff(v.Data))
	}
	// e_lfanew pointing anywhere must not read out of bounds.
	b := gen.PE(gen.PE32)
	for _, off := range []uint32{0, 0x3c, uint32(len(b)) - 26, uint32(len(b)) - 25, uint32(len(b)), 0x7fffffff, 0xffffffff} {
		c := slices.Clone(b)
		c[0x3c], c[0x3d], c[0x3e], c[0x3f] = byte(off), byte(off>>8), byte(off>>16), byte(off>>24)
		checkInvariants(t, c, Sniff(c))
	}
}

var formats = []string{PE, ELF, MachO, MachOFat, Zip, DEX, LNK, OLE, PDF, RTF, Unknown}

func checkInvariants(t *testing.T, data []byte, fi evidence.FormatInfo) {
	t.Helper()
	if !slices.Contains(formats, fi.Format) {
		t.Fatalf("format %q not in the allowed set (input %x)", fi.Format, head(data))
	}
	if fi.Bits != 0 && fi.Bits != 32 && fi.Bits != 64 {
		t.Fatalf("bits %d (input %x)", fi.Bits, head(data))
	}
	if fi.Endian != "" && fi.Endian != "le" && fi.Endian != "be" {
		t.Fatalf("endian %q", fi.Endian)
	}
	if fi.Format == Unknown && fi != (evidence.FormatInfo{Format: Unknown}) {
		t.Fatalf("unknown with details %+v", fi)
	}
}

func head(b []byte) []byte { return b[:min(len(b), 32)] }

func FuzzSniff(f *testing.F) {
	for _, v := range gen.Wellformed() {
		f.Add(v.Data)
	}
	for _, v := range gen.Malformed() {
		f.Add(v.Data)
	}
	f.Add([]byte{})
	f.Add([]byte("PK\x03\x04"))
	f.Add([]byte{0xca, 0xfe, 0xba, 0xbe, 0, 0, 0, 1})
	for _, v := range gen.Documents() {
		f.Add(v.Data)
	}
	for _, v := range gen.MalformedDocuments() {
		f.Add(v.Data)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		fi := Sniff(data)
		checkInvariants(t, data, fi)
		// Sniff only looks at headers: it is a pure function of the bytes.
		if again := Sniff(slices.Clone(data)); again != fi {
			t.Fatalf("not deterministic: %+v vs %+v", fi, again)
		}
	})
}
