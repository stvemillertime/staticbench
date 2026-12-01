// Package gen builds synthetic, inert PE, ELF and Mach-O files for tests,
// fuzz seeds, benchmarks and manual TUI testing.
//
// Nothing here is meant to run: code sections hold int3/NOP filler and the
// entry point lands on an int3. Output is deterministic for a given set of
// options (no timestamps), so the same seed always gives the same sha256.
//
// The package lives under testdata/ so it is never mistaken for product code.
// Go's ./... patterns skip testdata, so the Makefile names ./testdata/gen/...
// explicitly for vet, lint and test.
package gen

import (
	"encoding/binary"
	"slices"
)

// Option configures a builder. Options that do not apply to a format are
// ignored (Imports on an ELF, for example).
type Option interface{ apply(*spec) }

// Class picks the word size.
type Class int

const (
	PE32  Class = 32
	PE64  Class = 64
	ELF32 Class = 32
	ELF64 Class = 64
)

func (c Class) apply(s *spec) { s.bits = int(c) }

// Arch picks the target machine.
type Arch int

const (
	archDefault Arch = iota
	X86
	X86_64
	ARM
	AArch64
	// ELF only (the extra decoders): big-endian ppc64 and
	// s390x, little-endian ppc64le and riscv64.
	PPC64
	PPC64LE
	RISCV64
	S390X
)

// ARM64 is AArch64 (Mach-O naming).
const ARM64 = AArch64

func (a Arch) apply(s *spec) { s.arch = a }

func (a Arch) String() string {
	switch a {
	case X86:
		return "x86"
	case X86_64:
		return "x86_64"
	case ARM:
		return "arm"
	case AArch64:
		return "arm64"
	case PPC64, PPC64LE:
		return "ppc64"
	case RISCV64:
		return "riscv64"
	case S390X:
		return "s390x"
	}
	return ""
}

type flagOpt int

// DLL makes a PE DLL, an ELF ET_DYN shared object, or a Mach-O MH_DYLIB.
const DLL flagOpt = 1

// MachOStubs gives a Mach-O's Imports a __stubs section (one stub per
// import, through its slot), a __got of the slots, and an LC_DYSYMTAB
// whose indirect symbol table names both (Mach-O only).
const MachOStubs flagOpt = 2

// DOSStub writes the usual DOS stub message ("This program cannot be run
// in DOS mode.") at 0x4e of a PE's DOS header, where the linkers put it.
// The stub's code is left as zero bytes: nothing here is meant to run
// (PE only).
const DOSStub flagOpt = 3

func (o flagOpt) apply(s *spec) {
	switch o {
	case DLL:
		s.dll = true
	case MachOStubs:
		s.machoStubs = true
	case DOSStub:
		s.dosStub = true
	case DelayImportsVA:
		s.delayVA = true
	}
}

type optFunc func(*spec)

func (f optFunc) apply(s *spec) { f(s) }

// Section adds a section with the given contents. PE names longer than 8
// bytes are truncated; Mach-O names map ".foo" to "__foo".
func Section(name string, data []byte) Option {
	return optFunc(func(s *spec) {
		s.sections = append(s.sections, section{name: name, data: data})
	})
}

// Imports adds one PE import descriptor. On Mach-O, dll becomes an
// LC_LOAD_DYLIB and each function an undefined external symbol bound to it
// (two-level namespace). Ignored for ELF. On PE a function written "#N"
// is imported by ordinal N.
func Imports(dll string, funcs ...string) Option {
	return optFunc(func(s *spec) {
		s.imports = append(s.imports, importDLL{dll: dll, funcs: funcs})
	})
}

// DelayImports adds one delay-load descriptor (IMAGE_DELAYLOAD_DESCRIPTOR,
// its fields RVAs) in a trailing .didat section, naming dll and its
// functions as Imports does, "#N" by ordinal too (PE only).
func DelayImports(dll string, funcs ...string) Option {
	return optFunc(func(s *spec) {
		s.delays = append(s.delays, importDLL{dll: dll, funcs: funcs})
	})
}

// DelayImportsVA writes the delay-load descriptors as Visual C++ 6 did:
// attributes 0, and every address a virtual address, not an RVA (PE32
// only, with DelayImports).
const DelayImportsVA flagOpt = 4

// ExportOrdinals sets the export directory's Base and adds unnamed
// functions after the named ones: exports by ordinal only (PE only,
// with Exports).
func ExportOrdinals(base uint32, unnamed int) Option {
	return optFunc(func(s *spec) { s.exportBase, s.exportUnnamed = base, unnamed })
}

// RichTool is one Rich header entry: the tool's product ID, its build
// number, and how many objects it contributed.
type RichTool struct {
	ID    uint16
	Build uint16
	Count uint32
}

// Rich writes a Rich header with a correct checksum key at 0x80, after the
// DOS header, and moves e_lfanew past it (PE only).
func Rich(tools ...RichTool) Option {
	return optFunc(func(s *spec) { s.rich = append(s.rich, tools...) })
}

// Exports adds an export directory in a trailing .edata section naming the
// DLL dll, with one named export per function, each pointing into .text
// (PE only). Names are written sorted, as the loader requires.
func Exports(dll string, funcs ...string) Option {
	return optFunc(func(s *spec) { s.exports = &exportSpec{dll: dll, funcs: funcs} })
}

// Resource adds one resource (type ID, name ID, language) to a trailing
// .rsrc section (PE only).
func Resource(typ, id, lang uint16, data []byte) Option {
	return optFunc(func(s *spec) {
		s.resources = append(s.resources, resource{typ: typ, id: id, lang: lang, data: data})
	})
}

// VersionInfo adds an RT_VERSION resource (name 1, language 1033) as rc.exe
// writes it: VS_FIXEDFILEINFO, one StringFileInfo table "040904B0" holding
// the key, value pairs in order, then VarFileInfo.
func VersionInfo(pairs ...string) Option {
	return Resource(16, 1, 1033, versionBlock(pairs))
}

// versionNode is one node of a version block: WORD length, WORD value
// length, WORD type, the UTF-16 key, padding to 4, then body.
func versionNode(key string, valueLen, typ uint16, body []byte) []byte {
	b := make([]byte, 6)
	for _, c := range key {
		b = binary.LittleEndian.AppendUint16(b, uint16(c)) //nolint:gosec // fixture keys are ASCII
	}
	b = append(b, 0, 0)
	b = append(b, make([]byte, alignUp(len(b), 4)-len(b))...)
	b = append(b, body...)
	binary.LittleEndian.PutUint16(b, uint16(len(b))) //nolint:gosec // small
	binary.LittleEndian.PutUint16(b[2:], valueLen)
	binary.LittleEndian.PutUint16(b[4:], typ)
	return append(b, make([]byte, alignUp(len(b), 4)-len(b))...)
}

func versionBlock(pairs []string) []byte {
	var strs []byte
	for i := 0; i+1 < len(pairs); i += 2 {
		var v []byte
		for _, c := range pairs[i+1] {
			v = binary.LittleEndian.AppendUint16(v, uint16(c)) //nolint:gosec // fixture values are ASCII
		}
		n := uint16(0)
		if len(v) > 0 {
			v = append(v, 0, 0)
			n = uint16(len(v) / 2) //nolint:gosec // small
		}
		strs = append(strs, versionNode(pairs[i], n, 1, v)...)
	}
	fixed := make([]byte, 52)
	binary.LittleEndian.PutUint32(fixed, 0xFEEF04BD)
	binary.LittleEndian.PutUint32(fixed[4:], 0x10000)
	sfi := versionNode("StringFileInfo", 0, 1, versionNode("040904B0", 0, 1, strs))
	vfi := versionNode("VarFileInfo", 0, 1, versionNode("Translation", 4, 0, []byte{0x09, 0x04, 0xb0, 0x04}))
	return versionNode("VS_VERSION_INFO", 52, 0, slices.Concat(fixed, sfi, vfi))
}

// PDB adds a debug directory with one CodeView entry (RSDS, a fixed
// GUID, age 1) naming path, in a trailing .debug section (PE only).
func PDB(path string) Option {
	return optFunc(func(s *spec) { s.pdb = path })
}

// ResourceNames names every resource's name level with one shared string
// of units UTF-16 code units (cycling 'A'..'Z'), as rc.exe writes a named
// resource, instead of its name ID (PE only, with Resource).
func ResourceNames(units int) Option {
	return optFunc(func(s *spec) { s.rsrcNameUnits = units })
}

// HostileResources replaces the resource tree with the shape of a hostile
// one seen in the wild: one directory of entries named entries, each a leaf
// whose data RVA is far past the image, so the parser drops all of them.
// The names point at distinct overlapping offsets in a run of the code
// unit units, so every name reads as units units long (PE only).
func HostileResources(entries, distinct int, units uint16) Option {
	return optFunc(func(s *spec) {
		s.hostileRsrc = &hostileRsrc{entries: entries, distinct: max(distinct, 1), units: units}
	})
}

// HostileResourcesLive is HostileResources with every entry's data in
// the image (the tree's own first 16 bytes), so the parser emits each
// one, a region named by its long string: the shape of 33ab87d5…, whose
// 15,554 such regions were 700 MB of labels.
func HostileResourcesLive(entries, distinct int, units uint16) Option {
	return optFunc(func(s *spec) {
		s.hostileRsrc = &hostileRsrc{entries: entries, distinct: max(distinct, 1), units: units, live: true}
	})
}

// HostileResourcesNotADirectory is HostileResourcesLive whose root
// directory's Characteristics is not 0: the shape of 33ab87d5…, whose
// resource directory is a table of addresses.
func HostileResourcesNotADirectory(entries, distinct int, units uint16) Option {
	return optFunc(func(s *spec) {
		s.hostileRsrc = &hostileRsrc{entries: entries, distinct: max(distinct, 1), units: units, live: true, notDir: true}
	})
}

// OddResourceTree replaces the resource tree with one YARA-X 1.25.0
// lists resources of that a strict reader would not:
// leaves at the type and the name level, a language that is a name, one
// that is a 20-bit number, one past 20 bits (not listed), and a language
// entry marked a directory that points at a data entry (PE only).
func OddResourceTree() Option {
	return optFunc(func(s *spec) { s.hostileRsrc = &hostileRsrc{odd: true} })
}

type hostileRsrc struct {
	odd               bool
	entries, distinct int
	units             uint16
	live, notDir      bool
}

// HostileImports replaces the import directory with dlls descriptors that
// all name dll and share one array of thunks thunks long, each naming
// the function "f": the shape of e6df8a08…, whose garbage descriptors
// made the parser walk 4,096 DLLs of thunks (PE only).
func HostileImports(dlls, thunks int, dll string) Option {
	return optFunc(func(s *spec) { s.hostileImp = &hostileImp{dlls: dlls, thunks: thunks, dll: dll} })
}

type hostileImp struct {
	dlls, thunks int
	dll          string
}

// Symbols adds defined, global function symbols spaced 16 bytes apart in
// .text: an ELF .symtab with its .strtab, or a Mach-O LC_SYMTAB in a
// __LINKEDIT segment. Ignored for PE.
func Symbols(names ...string) Option {
	return optFunc(func(s *spec) { s.symbols = append(s.symbols, names...) })
}

// Needed adds shared-library dependencies: ELF DT_NEEDED entries (with
// .dynstr, .dynamic and PT_DYNAMIC) or Mach-O LC_LOAD_DYLIB commands.
// Ignored for PE (use Imports).
func Needed(libs ...string) Option {
	return optFunc(func(s *spec) { s.needed = append(s.needed, libs...) })
}

// Interp adds an ELF .interp section and PT_INTERP naming the program
// interpreter (ELF only).
func Interp(path string) Option {
	return optFunc(func(s *spec) { s.interp = path })
}

// Overlay appends n seed-derived bytes after the last section.
func Overlay(n int) Option {
	return optFunc(func(s *spec) { s.overlay = n })
}

// Seed varies the generated filler so otherwise-identical builds differ.
func Seed(seed uint64) Option {
	return optFunc(func(s *spec) { s.seed = seed })
}

// Record fills l with where things landed in the output.
func Record(l *Layout) Option {
	return optFunc(func(s *spec) { s.layout = l })
}

// Layout reports file offsets in a built image, for exact-offset asserts.
type Layout struct {
	Sections      []SectionInfo
	EntryOffset   int64 // file offset of the entry point (an int3)
	OverlayOffset int64 // 0 when there is no overlay
	OverlaySize   int64
	Size          int64
}

// SectionInfo is one section as laid out in the file.
type SectionInfo struct {
	Name   string // as written to the file (truncated / renamed)
	Offset int64  // file offset of the contents
	Size   int64  // len of the contents (not the aligned raw size)
	Addr   uint64 // RVA (PE) or virtual address (ELF, Mach-O)
}

// Section returns the first section named name (the name as written).
func (l *Layout) Section(name string) (SectionInfo, bool) {
	for _, s := range l.Sections {
		if s.Name == name {
			return s, true
		}
	}
	return SectionInfo{}, false
}

type section struct {
	name string
	data []byte
}

type importDLL struct {
	dll   string
	funcs []string
}

type exportSpec struct {
	dll   string
	funcs []string
}

type resource struct {
	typ, id, lang uint16
	data          []byte
}

type spec struct {
	bits          int
	arch          Arch
	dll           bool
	sections      []section
	imports       []importDLL
	delays        []importDLL
	delayVA       bool
	exportBase    uint32
	exportUnnamed int
	overlay       int
	seed          uint64
	layout        *Layout
	rich          []RichTool
	exports       *exportSpec
	resources     []resource
	rsrcNameUnits int
	hostileRsrc   *hostileRsrc
	hostileImp    *hostileImp
	symbols       []string
	needed        []string
	interp        string
	funcs         []Func
	tls           []uint32
	plt           []string
	relocs        []uint32
	machoStubs    bool
	dosStub       bool
	pdb           string
}

func newSpec(opts []Option) *spec {
	s := &spec{bits: 64}
	for _, o := range opts {
		o.apply(s)
	}
	return s
}

// withText puts a default inert .text first when the caller gave none.
func (s *spec) withText(textName string) []section {
	for _, sec := range s.sections {
		if sec.name == ".text" || sec.name == textName {
			return s.sections
		}
	}
	return append([]section{{name: ".text", data: Code(256, s.seed)}}, s.sections...)
}

func (s *spec) record(l Layout) {
	if s.layout != nil {
		*s.layout = l
	}
}

func alignUp(v, a int) int { return (v + a - 1) &^ (a - 1) }
