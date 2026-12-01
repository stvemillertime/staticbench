package gen

import (
	"encoding/binary"
	"fmt"
)

// Variant is one malformed fixture, for fuzz seed corpora and parser
// robustness tests.
type Variant struct {
	Name   string // "pe/trunc-0x98", "elf64/shoff-overflow", ...
	Format string // the format the bytes started as: pe, elf, macho, macho-fat
	Data   []byte
}

// Wellformed returns a small, deterministic set of valid fixtures covering
// every builder, for seeding fuzzers alongside Malformed.
func Wellformed() []Variant {
	strs := Strings([]string{"sbgen wellformed ascii"}, []string{"sbgen wellformed wide"})
	return []Variant{
		{"pe32", "pe", PE(PE32, Section(".rdata", strs.Data), Imports("kernel32.dll", "GetLastError"))},
		{"pe64-dll", "pe", PE(PE64, DLL, Section(".rdata", strs.Data), Imports("user32.dll", "MessageBoxW"), Overlay(64))},
		{"pe64-arm64", "pe", PE(PE64, AArch64)},
		{"pe32-arm", "pe", PE(PE32, ARM)},
		{"elf32", "elf", ELF(ELF32, Section(".rodata", strs.Data))},
		{"elf32-arm", "elf", ELF(ELF32, ARM)},
		{"elf64", "elf", ELF(ELF64, Section(".rodata", strs.Data))},
		{"elf64-aarch64-dyn", "elf", ELF(ELF64, AArch64, DLL)},
		{"macho-x86_64", "macho", MachO(X86_64, Section(".cstring", strs.Data))},
		{"macho-arm64", "macho", MachO(ARM64)},
		{"macho-fat", "macho-fat", Fat(MachO(X86_64), MachO(ARM64))},
		// Richer structure: Rich header, exports, resources, symbols,
		// dynamic dependencies, interpreter, overlays.
		{"pe32-dll-rich-rsrc", "pe", PE(PE32, DLL, Rich(richTools...), Exports("sbgen.dll", "SbAlpha", "SbBeta"),
			Imports("kernel32.dll", "GetLastError", "Sleep"), Resource(3, 1, 1033, Random(296, 3)),
			Resource(16, 1, 1033, []byte("VS_VERSION_INFO sbgen")))},
		{"pe64-full", "pe", PE(PE64, Rich(richTools[:2]...), Section(".rdata", strs.Data),
			Imports("KERNEL32.dll", "VirtualAlloc", "ExitProcess"), Imports("ws2_32.dll", "connect"),
			Exports("full.exe", "Run"), Resource(10, 101, 1049, []byte("sbgen rcdata")), Overlay(128))},
		{"elf64-full", "elf", ELF(ELF64, DLL, Section(".rodata", strs.Data), Interp("/lib64/ld-linux-x86-64.so.2"),
			Needed("libc.so.6", "libpthread.so.0"), Symbols("sb_main", "sb_helper"), Overlay(48))},
		{"elf32-symbols", "elf", ELF(ELF32, Needed("libc.so.6"), Symbols("sb_start"))},
		{"macho-full", "macho", MachO(X86_64, Section(".cstring", strs.Data), Symbols("_sb_main", "_sb_helper"),
			Imports("/usr/lib/libSystem.B.dylib", "_malloc", "_free"), Needed("/usr/lib/libobjc.A.dylib"), Overlay(40))},
		// Imports by ordinal (two of them ones YARA-X names), delayed
		// imports by name and by ordinal, exports by ordinal only;
		// and delay-load descriptors of virtual
		// addresses.
		{"pe64-ordinals-delay", "pe", PE(PE64, DLL, Imports("WS2_32.dll", "#4", "#115", "#9999", "send"),
			Imports("OLEAUT32.dll", "#2"), Imports("mfc42.dll", "#1176"),
			DelayImports("WSOCK32.dll", "#3", "recv"), DelayImports("shell32.dll", "ShellExecuteW", "#680"),
			Exports("ords.dll", "SbOne", "SbTwo"), ExportOrdinals(100, 3))},
		{"pe32-delay-va", "pe", PE(PE32, Imports("kernel32.dll", "Sleep", "#7"),
			DelayImports("user32.dll", "MessageBoxW", "#12"), DelayImportsVA)},
		// Function maps: .pdata with chained and handler
		// unwind info, TLS callbacks, .eh_frame, PLT stubs and GOT slots.
		{"pe64-funcs", "pe", PE(PE64, DLL, Section(".text", Code(1024, 5)), Functions(funcFixture...),
			TLSCallbacks(0x300), Exports("funcs.dll", "SbRun"), Imports("KERNEL32.dll", "Sleep"))},
		{"pe32-tls", "pe", PE(PE32, Section(".text", Code(1024, 6)), TLSCallbacks(0x10, 0x20))},
		{"elf64-funcs", "elf", ELF(ELF64, Section(".text", Code(1024, 7)), Functions(funcFixture...),
			Symbols("sb_main", "sb_helper"), PLT("puts", "malloc"))},
		{"elf32-plt", "elf", ELF(ELF32, Section(".text", Code(512, 8)), Functions(funcFixture[:2]...), PLT("printf"))},
		{"elf64-aarch64-plt", "elf", ELF(ELF64, AArch64, Section(".text", Code(512, 9)), Functions(funcFixture[:2]...), PLT("open", "read"))},
		{"macho-fat-full", "macho-fat", Fat(MachO(X86_64, Symbols("_sb_x")), MachO(ARM64, Needed("/usr/lib/libSystem.B.dylib")))},
		// Go pclntabs and Rust panic locations: stripped
		// tables found by magic and by section, and crate paths.
		{"pe64-go120", "pe", goFixture(PE, GoSpec{Version: Go120, Section: ".rdata", Pad: 64, Decoy: true}, PE64)},
		{"elf64-go118", "elf", goFixture(ELF, GoSpec{Version: Go118, Section: ".gopclntab"}, ELF64)},
		{"elf32-go12", "elf", goFixture(ELF, GoSpec{Version: Go12, Section: ".rodata"}, ELF32)},
		{"macho-arm64-go116", "macho", goFixture(MachO, GoSpec{Version: Go116, Section: ".gopclntab", Quantum: 4}, ARM64)},
		{"elf64-rust-pie", "elf", rustFixture(RustELF)},
		{"pe64-rust", "pe", rustFixture(RustPE)},
		// ARM64 xrefs: ADRP pairs, PLT and __stubs entries,
		// LC_DYSYMTAB's indirect symbols, an AArch64 Rust PIE.
		{"elf64-aarch64-xrefs", "elf", xrefARM64Fixture(ELF)},
		{"macho-arm64-xrefs", "macho", xrefARM64Fixture(MachO)},
		{"macho-x86_64-stubs", "macho", MachO(X86_64, Imports("/usr/lib/libSystem.B.dylib", "_malloc", "_free"), MachOStubs)},
		{"elf64-aarch64-rust-pie", "elf", rustFixture(RustELFARM64)},
		// .NET: types, IL bodies, P/Invoke imports,
		// references, a resource and user strings.
		{"pe32-dotnet", "pe", dotnetFixture()},
		// .NET as YARA-X 1.25.0 reads it otherwise: a
		// table past its 15,000 rows, signatures it does not read, and a
		// section name with a NUL inside. Protected has the fourth.
		{"pe32-dotnet-many-rows", "pe", first(Assembly(DotNetManyRows()))},
		{"pe32-dotnet-odd-signatures", "pe", first(Assembly(DotNetOddSignatures()))},
		{"pe64-section-nul", "pe", PE(PE64, Section(".d\x00x", Random(64, 5)), Section("\x00hid", Random(64, 6)), Imports("kernel32.dll", "GetLastError"))},
		// Version information and a PDB path: a
		// key with no value, and a key written twice.
		{"pe64-version-pdb", "pe", PE(PE64, Resource(3, 7, 1033, Random(64, 4)), Resource(10, 300, 0, []byte("sbgen rcdata")),
			VersionInfo("CompanyName", "sbgen", "FileVersion", "1.2.3.4", "Comments", "", "InternalName", "first", "InternalName", "sbgen.exe"),
			PDB(`C:\sbgen\build\sbgen.pdb`))},
		// A .rsrc section that does not start on its file alignment:
		// YARA-X 1.25.0 reads no resource of the
		// first, and another tree of the second.
		{"pe32-rsrc-only", "pe", ResourceOnlyPE()},
		{"pe32-rsrc-two-trees", "pe", TwoResourceTreesPE()},
	}
}

func first(b []byte, _ AssemblyInfo) []byte { return b }

// Protected returns fixtures that run as they are and that a parser
// reports anomalies of: what a protector does to keep readers out. They
// are not in Wellformed, whose fixtures parse with no anomaly.
func Protected() []Variant {
	return []Variant{
		// A .NET protector's "invalid metadata": the extra-data flag and
		// fake streams after the real ones.
		{"pe32-dotnet-protected", "pe", first(Assembly(DotNetProtected()))},
		// NumberOfRvaAndSizes lowered to 11: the CLR directory (14) is
		// past it, and still where the runtime reads it.
		{"pe32-dotnet-rva-count", "pe", dotnetRvaCount()},
		// A file cut inside its metadata (the #Blob stream is not all
		// there).
		{"pe32-dotnet-cut", "pe", dotnetCut()},
		// A resource tree that is not three tidy levels, read as YARA-X
		// 1.25.0 reads it.
		{"pe64-rsrc-odd-tree", "pe", PE(PE64, OddResourceTree())},
	}
}

func dotnetRvaCount() []byte {
	b := dotnetFixture()
	binary.LittleEndian.PutUint32(b[peDirAt(b, 0)-4:], 11)
	return b
}

func dotnetCut() []byte {
	b, info := Assembly(DotNetAssembly())
	return clone(b[:info.Streams["#Blob"]+8])
}

func dotnetFixture() []byte {
	b, _ := Assembly(DotNetAssembly())
	return b
}

func xrefARM64Fixture(build func(...Option) []byte) []byte {
	b, _ := XrefARM64(build)
	return b
}

// goFuncFixture is the function table of the -go fixtures.
var goFuncFixture = []GoFunc{{Name: "_rt0_amd64_linux", Off: 0, Size: 0x10}, {Name: "runtime.main", Off: 0x20, Size: 0x40}, {Name: "main.main", Off: 0x80, Size: 0x30}}

func goFixture(build func(...Option) []byte, spec GoSpec, opts ...Option) []byte {
	spec.Funcs = goFuncFixture
	b, _ := GoBinary(build, spec, opts...)
	return b
}

func rustFixture(build func(...Option) ([]byte, RustInfo)) []byte {
	b, _ := build()
	return b
}

// funcFixture is the function layout of the -funcs fixtures, as .text
// offsets: two primaries (the second with a handler), a chained fragment
// of the first, and a third function.
var funcFixture = []Func{{Off: 0, Size: 0x40}, {Off: 0x40, Size: 0x40, Handler: 0x200}, {Off: 0x100, Size: 0x20, Chain: 1}, {Off: 0x180, Size: 0x30}}

// richTools are plausible MSVC Rich entries (product ID, build, count).
var richTools = []RichTool{{0x0104, 30729, 12}, {0x0105, 30729, 3}, {0x00ff, 33145, 1}, {0x0102, 33145, 1}}

// Malformed returns deterministic broken variants: truncations at every
// header boundary plus the classic bad-offset cases.
func Malformed() []Variant {
	var out []Variant
	add := func(format, name string, b []byte) {
		out = append(out, Variant{Name: format + "/" + name, Format: format, Data: b})
	}
	trunc := func(format string, b []byte, cuts ...int) {
		for _, n := range cuts {
			if n >= 0 && n < len(b) {
				add(format, fmt.Sprintf("trunc-%#x", n), clone(b[:n]))
			}
		}
	}
	le := binary.LittleEndian

	// Tables that make a parser work by the numbers they hold:
	// a resource directory that is not one, a tree
	// of long names, import descriptors sharing one long array of
	// thunks, with a DLL name and without one.
	add("pe", "rsrc-not-a-directory", PE(PE32, HostileResourcesNotADirectory(2000, 200, 0x2000)))
	add("pe", "rsrc-long-names", PE(PE32, HostileResourcesLive(2000, 200, 0x2000)))
	add("pe", "imports-shared-thunks", PE(PE32, HostileImports(4000, 1000, "a.dll")))
	add("pe", "imports-bad-dll-name", PE(PE32, HostileImports(4000, 1000, "\x90")))
	// Valid entries that all name one range: many sections over the
	// whole file, one symbol table named by many headers or commands.
	add("pe", "sections-one-range", PERepeatedSections(4000))
	add("elf", "symtab-repeated", ELFRepeatedSymtab(1000, 2000))
	add("macho", "symtab-repeated", MachORepeatedSymtab(1000, 2000))

	// PE
	strs := Strings([]string{"sbgen malformed"}, nil)
	pe32 := PE(PE32, Section(".rdata", strs.Data), Imports("kernel32.dll", "GetLastError", "Sleep"))
	optEnd := peOffOptHeader + peOptSize32
	secTab := optEnd
	secTabEnd := secTab + 3*peSecHdrSize
	firstRaw := int(le.Uint32(pe32[secTab+20:]))
	trunc("pe", pe32, 0, 1, 2, 0x3c, 0x40, peLfanew, peOffFileHeader, peOffOptHeader,
		peOffOptHeader+96, optEnd, secTabEnd, firstRaw, firstRaw+16, len(pe32)-1)
	add("pe", "lfanew-past-eof", patch32(pe32, 0x3c, uint32(len(pe32)+16)))
	add("pe", "lfanew-max", patch32(pe32, 0x3c, 0xFFFFFFFF))
	add("pe", "nsections-ffff", patch16(pe32, peOffFileHeader+2, 0xFFFF))
	add("pe", "optheader-size-ffff", patch16(pe32, peOffFileHeader+16, 0xFFFF))
	add("pe", "section-raw-past-eof", patch32(pe32, secTab+20, 0x7FFFFFF0))
	add("pe", "section-size-past-eof", patch32(pe32, secTab+16, 0xFFFFFFFF))
	ov := clone(pe32)
	copy(ov[secTab+peSecHdrSize+12:secTab+peSecHdrSize+24], ov[secTab+12:secTab+24]) // 2nd section = 1st's VA/size/raw
	add("pe", "overlapping-sections", ov)
	add("pe", "import-dir-rva-huge", patch32(pe32, peOffOptHeader+96+8, 0xFFFFFF00))
	add("pe", "rva-count-huge", patch32(pe32, peOffOptHeader+92, 0xFFFFFFFF))

	// ELF64
	e64 := ELF(ELF64, Section(".rodata", strs.Data))
	shoff := int(le.Uint64(e64[elfOff64Shoff:]))
	trunc("elf", e64, 0, 4, 16, 63, 64, 64+56, shoff, shoff+64, len(e64)-1)
	add("elf", "elf64-shoff-overflow", patch64(e64, elfOff64Shoff, 0xFFFFFFFFFFFFFFF0))
	add("elf", "elf64-shnum-huge", patch16(e64, elfOff64Shnum, 0xFFFF))
	add("elf", "elf64-shstrndx-oob", patch16(e64, elfOff64Shstr, 0xFFF0))
	add("elf", "elf64-phoff-past-eof", patch64(e64, elfOff64Phoff, uint64(len(e64))+0x1000))
	add("elf", "elf64-section-off-past-eof", patch64(e64, shoff+64+0x18, 0x7FFFFFFFFFFFFF00))
	add("elf", "elf64-section-size-huge", patch64(e64, shoff+64+0x20, 0xFFFFFFFFFFFFFFFF))
	// ELF32
	e32 := ELF(ELF32)
	trunc("elf", e32, 52, 52+32)
	add("elf", "elf32-shoff-overflow", patch32(e32, elfOff32Shoff, 0xFFFFFFF0))
	add("elf", "elf-bad-class", patchByte(e64, 4, 9))

	// Mach-O
	mo := MachO(X86_64, Section(".cstring", strs.Data))
	trunc("macho", mo, 0, 4, 28, machoHeaderSize64, machoOffFirstCmd+40, machoOffFirstCmd+machoSegSize64, len(mo)-1)
	add("macho", "ncmds-huge", patch32(mo, machoOffNcmds, 0xFFFFFFFF))
	add("macho", "sizeofcmds-huge", patch32(mo, machoOffSizeofcmds, 0xFFFFFFFF))
	add("macho", "cmdsize-zero", patch32(mo, machoOffFirstCmd+4, 0))
	add("macho", "segment-fileoff-past-eof", patch64(mo, machoOffFirstCmd+40, 0x7FFFFFFFFFFF0000))
	add("macho", "nsects-huge", patch32(mo, machoOffFirstCmd+64, 0xFFFFFF))

	// Fat
	fat := Fat(MachO(X86_64), MachO(ARM64))
	trunc("macho-fat", fat, 4, 8, 8+19, 8+40, 1<<machoFatAlign)
	be := binary.BigEndian
	self := clone(fat)
	be.PutUint32(self[8+8:], 0)                 // first slice offset → the fat header itself
	be.PutUint32(self[8+12:], uint32(len(fat))) // ...spanning the whole file
	add("macho-fat", "slice-self", self)
	slp := clone(fat)
	be.PutUint32(slp[8+8:], 0x7FFFF000)
	add("macho-fat", "slice-past-eof", slp)
	nf := clone(fat)
	be.PutUint32(nf[4:], 0xFFFFFFFF)
	add("macho-fat", "nfat-huge", nf)
	dup := clone(fat)
	copy(dup[8+20:8+28], dup[8:16]) // second slice claims the same CPU
	add("macho-fat", "duplicate-arch", dup)
	return out
}

func clone(b []byte) []byte { return append([]byte(nil), b...) }

func patchByte(b []byte, off int, v byte) []byte {
	c := clone(b)
	c[off] = v
	return c
}

func patch16(b []byte, off int, v uint16) []byte {
	c := clone(b)
	binary.LittleEndian.PutUint16(c[off:], v)
	return c
}

func patch32(b []byte, off int, v uint32) []byte {
	c := clone(b)
	binary.LittleEndian.PutUint32(c[off:], v)
	return c
}

func patch64(b []byte, off int, v uint64) []byte {
	c := clone(b)
	binary.LittleEndian.PutUint64(c[off:], v)
	return c
}
