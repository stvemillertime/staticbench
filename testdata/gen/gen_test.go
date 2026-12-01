package gen

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"debug/elf"
	"debug/macho"
	"debug/pe"
	"encoding/binary"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"unicode/utf16"
)

var testStrs = Strings(
	[]string{"sbgen test ascii one", "http://example.invalid/sbgen"},
	[]string{"sbgen test wide", "C:\\sbgen\\wide.txt"})

func TestPEParses(t *testing.T) {
	cases := []struct {
		name    string
		opts    []Option
		machine uint16
		is64    bool
		dll     bool
	}{
		{"pe32", []Option{PE32}, pe.IMAGE_FILE_MACHINE_I386, false, false},
		{"pe32-arm-dll", []Option{PE32, ARM, DLL}, pe.IMAGE_FILE_MACHINE_ARMNT, false, true},
		{"pe64", []Option{PE64}, pe.IMAGE_FILE_MACHINE_AMD64, true, false},
		{"pe64-dll", []Option{PE64, DLL}, pe.IMAGE_FILE_MACHINE_AMD64, true, true},
		{"pe64-arm64", []Option{PE64, AArch64}, pe.IMAGE_FILE_MACHINE_ARM64, true, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var lay Layout
			opts := append(slices.Clone(tc.opts), Section(".rdata", testStrs.Data), Section(".data", Random(3000, 7)),
				Imports("kernel32.dll", "GetLastError", "VirtualAlloc"), Imports("user32.dll", "MessageBoxW"),
				Overlay(100), Seed(3), Record(&lay))
			b := PE(opts...)
			f, err := pe.NewFile(bytes.NewReader(b))
			if err != nil {
				t.Fatal(err)
			}
			if f.Machine != tc.machine {
				t.Errorf("machine %#x, want %#x", f.Machine, tc.machine)
			}
			if got := f.Characteristics&pe.IMAGE_FILE_DLL != 0; got != tc.dll {
				t.Errorf("dll = %v", got)
			}
			var entry uint32
			switch oh := f.OptionalHeader.(type) {
			case *pe.OptionalHeader64:
				entry = oh.AddressOfEntryPoint
				if !tc.is64 {
					t.Error("got PE32+")
				}
			case *pe.OptionalHeader32:
				entry = oh.AddressOfEntryPoint
				if tc.is64 {
					t.Error("got PE32")
				}
			}
			names := []string{}
			for _, s := range f.Sections {
				names = append(names, s.Name)
			}
			if want := []string{".text", ".rdata", ".data", ".idata"}; !slices.Equal(names, want) {
				t.Fatalf("sections %v, want %v", names, want)
			}
			if f.Sections[0].VirtualAddress != entry {
				t.Errorf("entry %#x not at .text", entry)
			}
			if b[lay.EntryOffset] != 0xCC {
				t.Errorf("entry byte %#x, want int3", b[lay.EntryOffset])
			}
			rd, _ := f.Section(".rdata").Data()
			if !bytes.HasPrefix(rd, testStrs.Data) {
				t.Error(".rdata contents differ")
			}
			for _, s := range f.Sections {
				li, ok := lay.Section(s.Name)
				if !ok || li.Offset != int64(s.Offset) || li.Addr != uint64(s.VirtualAddress) {
					t.Errorf("layout %s = %+v, header off %#x va %#x", s.Name, li, s.Offset, s.VirtualAddress)
				}
			}
			syms, err := f.ImportedSymbols()
			if err != nil {
				t.Fatal(err)
			}
			want := []string{"GetLastError:kernel32.dll", "VirtualAlloc:kernel32.dll", "MessageBoxW:user32.dll"}
			if !slices.Equal(syms, want) {
				t.Errorf("imports %v, want %v", syms, want)
			}
			last := f.Sections[len(f.Sections)-1]
			if end := int64(last.Offset + last.Size); lay.OverlayOffset != end || lay.OverlaySize != 100 || int64(len(b)) != end+100 {
				t.Errorf("overlay at %d+%d, sections end %d, file %d", lay.OverlayOffset, lay.OverlaySize, end, len(b))
			}
		})
	}
}

func TestELFParses(t *testing.T) {
	cases := []struct {
		name    string
		opts    []Option
		class   elf.Class
		machine elf.Machine
		typ     elf.Type
	}{
		{"elf32", []Option{ELF32}, elf.ELFCLASS32, elf.EM_386, elf.ET_EXEC},
		{"elf32-arm", []Option{ELF32, ARM}, elf.ELFCLASS32, elf.EM_ARM, elf.ET_EXEC},
		{"elf64", []Option{ELF64}, elf.ELFCLASS64, elf.EM_X86_64, elf.ET_EXEC},
		{"elf64-aarch64", []Option{ELF64, AArch64}, elf.ELFCLASS64, elf.EM_AARCH64, elf.ET_EXEC},
		{"elf64-so", []Option{ELF64, DLL}, elf.ELFCLASS64, elf.EM_X86_64, elf.ET_DYN},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var lay Layout
			b := ELF(append(slices.Clone(tc.opts), Section(".rodata", testStrs.Data), Overlay(33), Record(&lay))...)
			f, err := elf.NewFile(bytes.NewReader(b))
			if err != nil {
				t.Fatal(err)
			}
			if f.Class != tc.class || f.Machine != tc.machine || f.Type != tc.typ || f.Data != elf.ELFDATA2LSB {
				t.Errorf("got %v %v %v %v", f.Class, f.Machine, f.Type, f.Data)
			}
			ro := f.Section(".rodata")
			if ro == nil {
				t.Fatal("no .rodata")
			}
			d, err := ro.Data()
			if err != nil || !bytes.Equal(d, testStrs.Data) {
				t.Errorf(".rodata differs (%v)", err)
			}
			text := f.Section(".text")
			if text == nil || f.Entry != text.Addr || b[lay.EntryOffset] != 0xCC {
				t.Errorf("entry %#x, .text %+v", f.Entry, text)
			}
			if len(f.Progs) != 1 || f.Progs[0].Type != elf.PT_LOAD {
				t.Errorf("progs %v", f.Progs)
			}
			if li, _ := lay.Section(".rodata"); li.Offset != int64(ro.Offset) {
				t.Errorf("layout .rodata %d, header %d", li.Offset, ro.Offset)
			}
			if lay.OverlaySize != 33 || lay.Size != int64(len(b)) {
				t.Errorf("layout %+v", lay)
			}
		})
	}
}

func TestMachOParses(t *testing.T) {
	for _, tc := range []struct {
		arch Arch
		cpu  macho.Cpu
		dll  bool
	}{{X86_64, macho.CpuAmd64, false}, {ARM64, macho.CpuArm64, false}, {ARM64, macho.CpuArm64, true}} {
		t.Run(fmt.Sprintf("%v-dll=%v", tc.arch, tc.dll), func(t *testing.T) {
			var lay Layout
			opts := []Option{tc.arch, Section(".cstring", testStrs.Data), Record(&lay)}
			if tc.dll {
				opts = append(opts, DLL)
			}
			b := MachO(opts...)
			f, err := macho.NewFile(bytes.NewReader(b))
			if err != nil {
				t.Fatal(err)
			}
			wantType := macho.TypeExec
			if tc.dll {
				wantType = macho.TypeDylib
			}
			if f.Cpu != tc.cpu || f.Magic != macho.Magic64 || f.Type != wantType {
				t.Errorf("cpu %v magic %#x type %v", f.Cpu, f.Magic, f.Type)
			}
			cs := f.Section("__cstring")
			if cs == nil {
				t.Fatal("no __cstring")
			}
			if d, _ := cs.Data(); !bytes.Equal(d, testStrs.Data) {
				t.Error("__cstring differs")
			}
			txt := f.Section("__text")
			if txt == nil || b[txt.Offset] != 0xCC || int64(txt.Offset) != lay.EntryOffset {
				t.Errorf("__text %+v entry %d", txt, lay.EntryOffset)
			}
			if f.Segment("__TEXT") == nil {
				t.Error("no __TEXT")
			}
		})
	}
}

func TestFatParses(t *testing.T) {
	a := MachO(X86_64, Section(".cstring", testStrs.Data))
	b := MachO(ARM64)
	ff, err := macho.NewFatFile(bytes.NewReader(Fat(a, b)))
	if err != nil {
		t.Fatal(err)
	}
	if len(ff.Arches) != 2 || ff.Arches[0].Cpu != macho.CpuAmd64 || ff.Arches[1].Cpu != macho.CpuArm64 {
		t.Fatalf("arches %+v", ff.Arches)
	}
	if ff.Arches[1].Offset%(1<<machoFatAlign) != 0 {
		t.Error("slice not aligned")
	}
	if ff.Arches[0].Section("__cstring") == nil {
		t.Error("slice 0 lost its sections")
	}
}

func TestStringsPlantedAtKnownOffsets(t *testing.T) {
	var lay Layout
	b := PE(PE64, Section(".rdata", testStrs.Data), Record(&lay))
	rd, ok := lay.Section(".rdata")
	if !ok {
		t.Fatal("no .rdata")
	}
	ps := testStrs.At(rd.Offset)
	if len(ps) != 4 {
		t.Fatalf("planted %d", len(ps))
	}
	for _, p := range ps {
		got := b[p.Offset : p.Offset+p.Len]
		var want []byte
		if p.Wide {
			for _, c := range utf16.Encode([]rune(p.Value)) {
				want = binary.LittleEndian.AppendUint16(want, c)
			}
			if p.Offset%2 != 0 {
				t.Errorf("%q not 2-aligned", p.Value)
			}
		} else {
			want = []byte(p.Value)
		}
		if !bytes.Equal(got, want) {
			t.Errorf("%q at %#x: got %q", p.Value, p.Offset, got)
		}
		if b[p.Offset-1] != 0 || b[p.Offset+p.Len] != 0 {
			t.Errorf("%q not NUL-delimited", p.Value)
		}
	}
}

func TestSizedPE(t *testing.T) {
	const size = 2 << 20
	b := SizedPE(size, 1, PE64, Section(".rdata", testStrs.Data))
	if len(b) != size {
		t.Fatalf("len %d, want %d", len(b), size)
	}
	if _, err := pe.NewFile(bytes.NewReader(b)); err != nil {
		t.Fatal(err)
	}
}

func TestDeterministic(t *testing.T) {
	again := Wellformed()
	for i, v := range Wellformed() {
		if sha256.Sum256(again[i].Data) != sha256.Sum256(v.Data) {
			t.Errorf("%s: not deterministic", v.Name)
		}
	}
	if bytes.Equal(PE(Seed(1)), PE(Seed(2))) {
		t.Error("seed does not change output")
	}
	if !bytes.Equal(Random(4096, 9), Random(4096, 9)) || bytes.Equal(Random(64, 9), Random(64, 10)) {
		t.Error("Random not seed-deterministic")
	}
	for i, v := range Malformed() {
		if w := Malformed()[i]; w.Name != v.Name || !bytes.Equal(w.Data, v.Data) {
			t.Errorf("%s: not deterministic", v.Name)
		}
	}
}

func TestWellformedParse(t *testing.T) {
	for _, v := range Wellformed() {
		if err := parseStd(v.Format, v.Data); err != nil {
			t.Errorf("%s: %v", v.Name, err)
		}
	}
}

func TestMalformed(t *testing.T) {
	seen := map[string]bool{}
	for _, v := range Malformed() {
		if seen[v.Name] {
			t.Errorf("duplicate variant %s", v.Name)
		}
		seen[v.Name] = true
		if !strings.HasPrefix(v.Name, v.Format+"/") {
			t.Errorf("%s: format %s", v.Name, v.Format)
		}
		// The stdlib parsers must not panic; a truncated header must not parse.
		var err error
		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Errorf("%s: stdlib parser panicked: %v", v.Name, r)
				}
			}()
			err = parseStd(v.Format, v.Data)
		}()
		if strings.Contains(v.Name, "/trunc-") && headerTruncation(v) && err == nil {
			t.Errorf("%s: truncated header parsed cleanly", v.Name)
		}
	}
	if len(seen) < 40 {
		t.Errorf("only %d variants", len(seen))
	}
}

// headerTruncation reports truncations that cut inside the fixed headers
// (later cuts can legitimately still parse).
func headerTruncation(v Variant) bool {
	switch v.Format {
	case "pe":
		return len(v.Data) < peOffOptHeader
	case "elf":
		return len(v.Data) < 52
	case "macho":
		return len(v.Data) < 28
	case "macho-fat":
		return len(v.Data) < 8+20
	}
	return false
}

func parseStd(format string, b []byte) error {
	r := bytes.NewReader(b)
	switch format {
	case "pe":
		f, err := pe.NewFile(r)
		if err != nil {
			return err
		}
		_, err = f.ImportedSymbols()
		return err
	case "elf":
		f, err := elf.NewFile(r)
		if err != nil {
			return err
		}
		for _, s := range f.Sections {
			if s.Type != elf.SHT_NULL {
				if _, err := s.Data(); err != nil {
					return err
				}
			}
		}
		return nil
	case "macho":
		_, err := macho.NewFile(r)
		return err
	case "macho-fat":
		_, err := macho.NewFatFile(r)
		return err
	}
	return fmt.Errorf("unknown format %q", format)
}

func TestCorpus(t *testing.T) {
	parent := t.TempDir()
	dir := filepath.Join(parent, "corpus")
	m, err := Corpus(dir, 42)
	if err != nil {
		t.Fatal(err)
	}

	// Nothing outside dir.
	ents, _ := os.ReadDir(parent)
	if len(ents) != 1 || ents[0].Name() != "corpus" {
		t.Errorf("wrote outside dir: %v", ents)
	}

	var malSamples, goodByOS = 0, map[string]int{}
	for _, f := range m.Files {
		switch {
		case f.Corpus == "mal" && !strings.Contains(f.Path, "/nested/") && f.Size > 0 && !strings.HasSuffix(f.Path, ".zip"):
			malSamples++
		case f.Corpus == "good":
			goodByOS[f.OS]++
		}
		b, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(f.Path)))
		if err != nil {
			t.Fatal(err)
		}
		if fmt.Sprintf("%x", sha256.Sum256(b)) != f.SHA256 {
			t.Errorf("%s: manifest hash mismatch", f.Path)
		}
		if format := stdFormat(b); format != "" {
			if err := parseStd(format, b); err != nil {
				t.Errorf("%s: %v", f.Path, err)
			}
		}
	}
	if malSamples != len(strains)*perStrain+loose {
		t.Errorf("mal samples %d", malSamples)
	}
	if goodByOS["win11"] != 10 || goodByOS["ubuntu-24.04"] != 6 || goodByOS["macos-15"] != 6 || goodByOS[""] != 1 {
		t.Errorf("goodware per OS %v", goodByOS)
	}

	// Symlink stays inside dir and is relative.
	for _, l := range m.Symlinks {
		p := filepath.Join(dir, filepath.FromSlash(l))
		fi, err := os.Lstat(p)
		if err != nil || fi.Mode()&fs.ModeSymlink == 0 {
			t.Fatalf("%s is not a symlink", l)
		}
		target, _ := os.Readlink(p)
		if filepath.IsAbs(target) || strings.Contains(target, "..") {
			t.Errorf("symlink target %q escapes", target)
		}
	}
	for _, e := range m.Empty {
		if fi, err := os.Stat(filepath.Join(dir, e)); err != nil || fi.Size() != 0 {
			t.Errorf("%s not empty", e)
		}
	}
	for _, z := range m.Zips {
		zr, err := zip.OpenReader(filepath.Join(dir, z))
		if err != nil {
			t.Fatal(err)
		}
		if len(zr.File) != 2 {
			t.Errorf("zip has %d members", len(zr.File))
		}
		_ = zr.Close()
	}
	if len(m.Duplicates) != 3 {
		t.Errorf("duplicates %v", m.Duplicates)
	}
	if m.Unique() != len(m.Files)-3 {
		t.Errorf("unique %d of %d", m.Unique(), len(m.Files))
	}

	// Same seed → same tree; different seed → different hashes.
	m2, err := Corpus(filepath.Join(t.TempDir(), "c"), 42)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(m.Files, m2.Files) {
		t.Error("same seed gave a different corpus")
	}
	m3, err := Corpus(filepath.Join(t.TempDir(), "c"), 43)
	if err != nil {
		t.Fatal(err)
	}
	if m3.Files[0].SHA256 == m.Files[0].SHA256 && m3.Files[1].SHA256 == m.Files[1].SHA256 {
		t.Error("different seed gave the same corpus")
	}

	if _, err := Corpus(dir, 42); err == nil {
		t.Error("Corpus wrote into a non-empty dir")
	}
}

func stdFormat(b []byte) string {
	switch {
	case bytes.HasPrefix(b, []byte("MZ")):
		return "pe"
	case bytes.HasPrefix(b, []byte("\x7fELF")):
		return "elf"
	case bytes.HasPrefix(b, []byte{0xcf, 0xfa, 0xed, 0xfe}):
		return "macho"
	case bytes.HasPrefix(b, []byte{0xca, 0xfe, 0xba, 0xbe}):
		return "macho-fat"
	}
	return ""
}
