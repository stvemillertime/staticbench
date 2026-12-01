// Package obj is the format-neutral object-file model the native parsers
// (internal/parsers/{pe,elf,macho}) fill in: sections, address mappings,
// symbols, regions, sb.* features and anomalies, all located by file
// offset. Views, jump-to and the engines use it without knowing the format.
//
// Every offset in a File is a file offset into the buffer that was parsed,
// including for the slices of a Mach-O fat binary.
package obj

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"staticbench/internal/addr"
)

// File is one parsed object file. Parsers fill what the format has and
// leave the rest zero.
type File struct {
	// Format is format.PE, format.ELF, format.MachO or format.MachOFat
	// for an object file; format.OLE, format.PDF, format.RTF, format.Zip
	// or format.Unknown (sb.raw) for a document, a container or a raw
	// buffer, which has Parts and Features and no sections or addresses.
	Format string
	Arch   string // as format.Sniff names it: x86, x86_64, arm, arm64, ...
	Bits   int    // 32 or 64; 0 for a fat binary
	Endian string // "le" or "be"

	// ImageBase is the PE image base, or the lowest loaded address for ELF
	// and Mach-O. VAs below are absolute (ImageBase is already added).
	ImageBase uint64
	// Entry is the entry point VA; EntryOffset its file offset, or -1 when
	// there is none or it is not backed by file bytes.
	Entry       uint64
	EntryOffset int64

	Sections  []Section
	Mappings  []Mapping // VA ranges backed by file bytes; resolve through Space
	Symbols   []Symbol
	Libraries []string // DLLs, DT_NEEDED, LC_LOAD_DYLIB, in file order (a fat File: its slices', each once)
	Regions   []Region
	Features  []Feature
	Anomalies []Anomaly

	// Slices holds the parsed slices of a Mach-O fat binary. Their
	// features and regions are also in the fat File's, and their libraries
	// (each once) in its Libraries.
	Slices []*File
	// SliceRange is where a fat slice sits in the fat buffer; zero for a
	// File that is not a slice.
	SliceRange Range
	// Capped names the tables whose features were capped at MaxFeatures
	// per table (the Symbols list itself is complete), "output" when
	// the parse made its MaxCost of features and regions (cost.go), and
	// "deadline" when its interrupt ended it (interrupt.go).
	Capped []string

	// budget, spent and over are the output budget (cost.go): NewFile
	// sets budget, Add and AddRegion spend it.
	budget, spent Cost
	over          bool
	// stop is the interrupt (interrupt.go); ticks counts the spends and
	// ticks since NewFileStop, stopped is set once stop said yes.
	stop       func() bool
	ticks      int
	stopped    bool
	budgetOver bool             // over when the interrupt stopped the parse
	hashes     map[Range]string // MD5's memo, dropped by Finish
	// secIdx is SectionAt's index, built by Finish over the secN
	// sections there were then.
	secIdx []secSeg
	secN   int
	// Indirect lists a Mach-O's import slots and stubs from LC_DYSYMTAB's
	// indirect symbol table: one entry per __got / __la_symbol_ptr /
	// __auth_got pointer and per __stubs entry that names an imported
	// symbol. Other formats leave it nil.
	Indirect []IndirectSym

	// Title is the Structure view's root row for a document or container
	// ("OLE compound file v3", "PDF 1.7"); "" for an object file, whose
	// title comes from Format, Bits and Arch.
	Title string
	// Parts is a document or container's own structure: an
	// OLE file's storages and streams, a PDF's objects, an RTF's embedded
	// objects, a ZIP's entries, a raw buffer's entropy windows. Object
	// files leave it nil.
	Parts []Part

	// Managed is a .NET assembly's code (internal/parsers/dotnet): its
	// methods are IL, which no decoder here reads, so the code views list
	// them instead of disassembling. nil for any other file.
	Managed *Managed
	// CLR is set for a PE with a CLR header, a .NET assembly, whether or
	// not its metadata parsed (Managed).
	CLR bool

	// space is the address layer built by SealSpace once Mappings (or
	// Slices) are complete.
	space *addr.Space
}

// Managed is a .NET assembly's methods, from its metadata.
type Managed struct {
	Runtime string // the metadata root's version, "v4.0.30319"
	// Methods is every MethodDef row, in row order (Token & 0xffffff is
	// the index plus one).
	Methods []ILMethod
}

// ILMethod is one .NET method and its body.
type ILMethod struct {
	Name  string // "Namespace.Type::Method"
	Token uint32 // 0x06xxxxxx
	// Header is the method header and Code its IL in the file (Length 0:
	// no body: abstract, a P/Invoke, or not in the file).
	Header, Code Range
	Fat          bool
	PInvoke      string // "user32.dll!MessageBoxW" for a DllImport
	Entry        bool   // the CLR header's entry point
}

// ILAt is the method whose header or IL holds file offset off.
func (m *Managed) ILAt(off int64) (ILMethod, bool) {
	if m == nil {
		return ILMethod{}, false
	}
	for _, x := range m.Methods {
		lo, hi := x.Header.Offset, x.Code.End()
		if x.Header.Length > 0 && off >= lo && off < max(hi, x.Header.End()) {
			return x, true
		}
	}
	return ILMethod{}, false
}

// Part is one row of a document's structure, located by file offset.
type Part struct {
	Label string
	// Cells are the row's values in the columns of its group (the parts
	// under one parent), which the Structures view lines up: an archive
	// entry's packed and unpacked size. Detail is free text after them.
	// On a parent, Right says which of its children's columns are
	// numbers, set against the column's right edge.
	Cells  []string
	Detail string
	Right  []bool
	// Range is the part's bytes in the file; Length 0 when it has none
	// in one piece.
	Range
	// Path and Value name the feature this row states ("" when none),
	// which gives the row its evidence key, prevalence and pivot.
	Path, Value string
	// Recipe opens the part's content as a derived buffer when its bytes
	// in the file are encoded: "slice(0x40,0x200) | zlib_lax" for a PDF
	// stream, "slice(…) | hex" for an RTF object, "slice(…) |
	// unzip(entry=3)" for an archive member. "" opens the Range as it is.
	Recipe   string
	Anomaly  bool
	Open     bool
	Children []Part
}

// Recipe formats "slice(off,len) | tail" as derive.Join does (the
// parsers do not import derive; a test checks the two agree).
func Recipe(off, n int64, tail string) string {
	s := fmt.Sprintf("slice(%#x,%#x)", off, n)
	if tail != "" {
		s += " | " + tail
	}
	return s
}

// Document reports whether f is a document, container or raw-buffer
// parse (it has no code, sections or address space).
func (f *File) Document() bool {
	switch f.Format {
	case "pe", "elf", "macho", "macho-fat":
		return false
	}
	return true
}

// Section is one section (PE, ELF, Mach-O section).
type Section struct {
	Name    string
	Segment string // Mach-O segment name
	Addr    uint64 // absolute VA; 0 when not loaded
	VSize   uint64 // size in memory
	Offset  int64  // file offset of the raw data
	Size    int64  // bytes of raw data in the file (0 for bss/NOBITS/zerofill)
	Flags   uint64 // format-native characteristics / flags
	Type    uint32 // ELF sh_type, Mach-O section type; 0 for PE
	// Link is ELF sh_link (a symbol or relocation table's linked
	// section), or Mach-O reserved1 (a pointer or stub section's first
	// indirect symbol index); 0 otherwise.
	Link uint32
	// EntSize is ELF sh_entsize, or Mach-O reserved2 (the stub size of
	// an S_SYMBOL_STUBS section); 0 otherwise.
	EntSize uint64
}

// IndirectSym is one Mach-O import slot or stub.
type IndirectSym struct {
	VA      uint64
	Offset  int64 // file offset of the slot or stub; -1 when not in the file
	Size    int   // pointer size, or the stub size
	Name    string
	Library string
	Stub    bool // a __stubs entry (code), not a pointer slot
}

// Range is a file range.
type Range struct {
	Offset int64
	Length int64
}

// End is Offset+Length.
func (r Range) End() int64 { return r.Offset + r.Length }

// Mapping maps a VA range onto file bytes: [Addr, Addr+Size) is backed by
// [Offset, Offset+Size); MemSize past Size (bss) is loaded but not in the
// file. A Size 0 mapping is memory only (an uninitialized PE section) and
// its Offset is unused. It is addr.Mapping: the address layer owns the
// semantics.
type Mapping = addr.Mapping

// SymbolKind says where a symbol came from.
type SymbolKind uint8

const (
	SymImport  SymbolKind = iota // resolved from another module
	SymExport                    // exported by this module
	SymDefined                   // a static or dynamic symbol table entry defined here
)

func (k SymbolKind) String() string {
	switch k {
	case SymImport:
		return "import"
	case SymExport:
		return "export"
	case SymDefined:
		return "symbol"
	}
	return fmt.Sprintf("symbolkind(%d)", uint8(k))
}

// Symbol is an import, export or symbol table entry.
type Symbol struct {
	Kind    SymbolKind
	Name    string // may be "ord<N>" for a PE ordinal import (one YARA-X does not name) or export
	Library string // imports: the library it comes from, when known
	Addr    uint64 // VA of the code/data (exports, defined) or of the IAT slot (PE imports); 0 if none
	Offset  int64  // file offset of Addr, or -1
	Size    int64  // symbol size when the format states it
	Entry   Range  // where the table entry describing it sits (thunk, Elf_Sym, nlist)
	// Code is set when the table says the symbol is a function (ELF
	// STT_FUNC or STT_GNU_IFUNC). The function maps (internal/code) take
	// its Addr and Size as a function range.
	Code bool
}

// Region is a located block of bytes: kind is an evidence region kind
// (header, section, overlay, resource, rich, cert).
type Region struct {
	Kind string
	Name string
	Range
}

// Feature is one sb.* pseudo-module value.
//
// When a YARA-X module path states the same fact, Mirror names it (arrays
// elided, e.g. "pe.sections.name") and Value is formatted exactly as the
// flattened yarax.Tree value: enum names, decimal int64, raw strings. The
// features adapter cross-checks mirrors against ModuleOutput and borrows
// their spans. An empty Mirror is a fact only staticbench computes.
type Feature struct {
	Path   string // "sb.pe.machine"
	Value  string // not yet normalized
	Mirror string // "pe.machine", or ""
	Spans  []Loc
	// Len is the whole value's length in characters when Value was cut
	// short (it then ends in "…"; Clip); 0 when Value is all of it. The
	// evidence carries it as Meta["length"].
	Len int
}

// Loc is a labelled file range inside a Feature.
type Loc struct {
	Range
	Label string
}

// Anomaly is a structural violation found while parsing.
type Anomaly struct {
	Code   string // stable, kebab-case: "section-raw-past-eof"
	Detail string
	Offset int64 // where it was found, or -1
}

// MaxFeatures caps features from one symbol, import or export table.
const MaxFeatures = 20000

// ErrMalformed is wrapped by every parse error.
var ErrMalformed = errors.New("malformed")

// MalformedError reports the anomalies of a strict parse. A parser that
// returns one may also return a partial *File, for display only.
type MalformedError struct {
	Format    string
	Anomalies []Anomaly
}

func (e *MalformedError) Error() string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s: malformed", e.Format)
	for i, a := range e.Anomalies {
		if i == 3 {
			fmt.Fprintf(&b, " (+%d more)", len(e.Anomalies)-3)
			break
		}
		b.WriteString(": ")
		b.WriteString(a.Code)
		if a.Detail != "" {
			b.WriteString(" (" + a.Detail + ")")
		}
	}
	return b.String()
}

func (e *MalformedError) Unwrap() error { return ErrMalformed }

// Err returns a *MalformedError for f's anomalies, or nil.
func (f *File) Err() error {
	if f == nil || len(f.Anomalies) == 0 {
		return nil
	}
	return &MalformedError{Format: f.Format, Anomalies: f.Anomalies}
}

// SealSpace builds f's address layer from its Mappings at ImageBase, or,
// for a fat binary, from its Slices. Parsers call it once the mappings are
// complete, before resolving any address; Mappings must not change after.
func (f *File) SealSpace() {
	if f.Slices != nil {
		sl := make([]addr.Slice, 0, len(f.Slices))
		for _, s := range f.Slices {
			sl = append(sl, addr.Slice{Offset: s.SliceRange.Offset, Size: s.SliceRange.Length, Arch: s.Arch, Space: s.Space()})
		}
		f.space = addr.Fat(sl)
		return
	}
	f.space = addr.New(f.ImageBase, f.Mappings)
}

// Space is f's address layer: every
// file offset <-> RVA <-> VA conversion goes through it. A File the
// parsers did not seal (one built by hand in a test) gets a fresh Space
// from its Mappings on each call. A nil File maps nothing.
func (f *File) Space() *addr.Space {
	switch {
	case f == nil:
		return nil
	case f.space != nil:
		return f.space
	case f.Slices != nil:
		g := *f
		g.SealSpace()
		return g.space
	}
	return addr.New(f.ImageBase, f.Mappings)
}

// SectionAt returns the section whose raw data holds off: the first in
// table order, when several do. A finished File (Finish) answers from
// its index in O(log n); the code model asks once per function and
// block, and a table can hold 65,535 sections.
func (f *File) SectionAt(off int64) (Section, bool) {
	if f.secIdx != nil && f.secN == len(f.Sections) {
		segs := f.secIdx
		i, _ := slices.BinarySearchFunc(segs, off, func(s secSeg, off int64) int {
			switch {
			case s.hi <= off:
				return -1
			case s.lo > off:
				return 1
			}
			return 0
		})
		if i < len(segs) && segs[i].lo <= off && off < segs[i].hi {
			return f.Sections[segs[i].idx], true
		}
		return Section{}, false
	}
	for _, s := range f.Sections {
		if s.Size > 0 && off >= s.Offset && off-s.Offset < s.Size {
			return s, true
		}
	}
	return Section{}, false
}

// Section returns the first section named name.
func (f *File) Section(name string) (Section, bool) {
	for _, s := range f.Sections {
		if s.Name == name {
			return s, true
		}
	}
	return Section{}, false
}
