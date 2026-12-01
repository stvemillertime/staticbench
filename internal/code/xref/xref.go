// Package xref holds the cross-reference scanners. Each makes one linear pass
// over a single file and needs no full disassembly:
//
//   - x64 RIP-relative operands: lea, mov, cmp, call, jmp and
//     push with [rip+disp32], found by byte pattern; x86 [disp32]
//     absolute operands the same way.
//   - The PE .reloc pointer map: every relocated absolute
//     pointer, as a code→data or data→data reference. Code pointers found
//     in data become seeds.
//   - Import calls: references through IAT and GOT slots, direct
//     calls to import thunks and PLT stubs, so each import lists its
//     calling functions.
//   - Data tables: runs of valid VAs in data sections, labelled
//     string array, vtable, jump table or struct.
//   - ARM64 page-plus-offset addresses: ADRP paired with the
//     ADD, LDR or STR that adds the low 12 bits, plus ADR and LDR
//     (literal); BL to PLT stubs and Mach-O __stubs as import calls.
//
// Every reference is tagged exact (relocation or loader metadata) or
// pattern (a byte pattern that may be a false positive).
//
// The index is per sample and in memory, like the rest of the code model;
// it never enters index.db. Like the parsers, nothing here trusts the
// file: reads are bounds-checked, every table has a work cap, and Scan
// runs under buffer.Guard, so a truncated mapping is an error, not a
// fault.
package xref

import (
	"cmp"
	"fmt"
	"slices"
	"sort"
	"strings"

	"staticbench/internal/parsers/obj"
)

// Kind is the scanner that found a reference.
type Kind uint8

const (
	KindRIP    Kind = iota // x64 [rip+disp32]
	KindAbs                // x86 [disp32] or a relocated imm32 pointer operand
	KindReloc              // a PE base relocation
	KindImport             // a call, jump or load through an import slot
	KindTable              // an entry of a data table
	KindPage               // ARM64 ADRP + ADD/LDR/STR page-plus-offset pair
	KindPCRel              // ARM64 ADR or LDR (literal)
	numKinds
)

var kindNames = [numKinds]string{"rip", "abs", "reloc", "import", "table", "page", "pcrel"}

func (k Kind) String() string {
	if int(k) < len(kindNames) {
		return kindNames[k]
	}
	return "kind?"
}

// Conf is how sure a reference is.
type Conf uint8

const (
	// Pattern: found by a byte pattern; a false positive is possible.
	Pattern Conf = iota
	// Exact: stated by relocation or loader metadata.
	Exact
)

func (c Conf) String() string {
	if c == Exact {
		return "exact"
	}
	return "pattern"
}

// Tag is the one-character tag the views draw: "=" exact, "~" pattern.
func (c Conf) Tag() string {
	if c == Exact {
		return "="
	}
	return "~"
}

// Op is what the referencing instruction does with the address.
type Op uint8

const (
	OpOther Op = iota
	OpLea
	OpLoad  // mov reg, [x]
	OpStore // mov [x], reg/imm
	OpCmp
	OpCall
	OpJmp
	OpPush
	OpImm // a pointer immediate (push imm32, mov reg, imm32)
	OpPtr // a pointer in data
)

var opNames = [...]string{"ref", "lea", "load", "store", "cmp", "call", "jmp", "push", "imm", "ptr"}

func (o Op) String() string {
	if int(o) < len(opNames) {
		return opNames[o]
	}
	return "op?"
}

// Xref is one reference.
type Xref struct {
	// From is the VA of the referencing instruction's first byte, or of
	// the pointer itself for a reference from data. A relocation in code
	// whose instruction no pattern found has From == At. For an ARM64
	// ADRP pair it is the ADD/LDR/STR that completes the address (the
	// row that names the target), and Page is the ADRP's VA.
	From uint64
	// At is the VA of the operand or pointer bytes; always in [From,
	// From+15).
	At uint64
	// To is the address referenced.
	To     uint64
	Kind   Kind
	Conf   Conf
	Op     Op
	InCode bool // At is in an executable section
	// Page is the VA of the ADRP that formed the address, for KindPage
	// (and an import reference found through one); 0 otherwise.
	Page uint64
}

// Target classifies what a reference lands on.
type Target uint8

const (
	TData   Target = iota // data with nothing better to say
	TCode                 // executable bytes
	TString               // a NUL-terminated ASCII or UTF-16LE string
	TSlot                 // an import slot (PE IAT, ELF GOT)
	TTable                // the start of a data table
	TBss                  // loaded but not in the file
)

var targetNames = [...]string{"data", "code", "str", "iat", "table", "bss"}

func (t Target) String() string {
	if int(t) < len(targetNames) {
		return targetNames[t]
	}
	return "target?"
}

// Obj is something references land on: a string, an import slot, a
// table, a function, a data address.
type Obj struct {
	VA   uint64
	Len  uint64 // bytes it covers (a string with its terminator, a slot, a table); >= 1
	Kind Target
	// Text describes it: the string ("krnl32.dll", u"…" for UTF-16), the
	// import ("kernel32.dll!VirtualAlloc"), the table ("vtable[4]"), the
	// function's label; "" for plain data.
	Text  string
	Wide  bool // a UTF-16LE string
	Table int  // index into Index.Tables for TTable, else -1
}

// Table is a run of pointers in data.
type Table struct {
	Start, End uint64 // [Start, End)
	Offset     int64  // file offset of Start
	Entries    int
	// Label is "strings", "vtable", "jump table" or "struct".
	Label string
	// Exact is set when every entry is a relocated pointer.
	Exact bool
}

// Name is "vtable[4]".
func (t Table) Name() string { return fmt.Sprintf("%s[%d]", t.Label, t.Entries) }

// CodePtr is a code pointer found in data, or the target of a direct
// call: a seed.
type CodePtr struct {
	VA   uint64 // the code address
	From uint64 // where the pointer (or the first call) is
	Conf Conf
}

// Index is one sample's references.
type Index struct {
	Arch string
	// Refs is sorted by To, then At.
	Refs []Xref
	// byAt is Refs sorted by At (the referencing bytes).
	byAt   []Xref
	Objs   []Obj // sorted by VA, one per VA
	Tables []Table
	// CodePtrs are the code pointers found in data, sorted by VA.
	CodePtrs []CodePtr
	// CallTargets are the targets of the direct calls in code (x86 call
	// rel32, ARM64 bl), sorted by VA: function starts no metadata states,
	// which is most of a 32-bit PE's. From is the first call. A direct
	// call is not a reference (it is not in Refs).
	CallTargets []CodePtr
	Anomalies   []obj.Anomaly
	Capped      []string
	Stats       Stats
}

// Stats counts references by kind and confidence.
type Stats struct {
	ByKind         [numKinds]int
	Exact, Pattern int
	Relocs         int // base relocations read
}

// Len is the number of references.
func (x *Index) Len() int {
	if x == nil {
		return 0
	}
	return len(x.Refs)
}

// Summary is a one-line description for the status line.
func (x *Index) Summary() string {
	if x == nil {
		return "no xrefs"
	}
	s := fmt.Sprintf("%d xrefs (%d exact, %d pattern)", len(x.Refs), x.Stats.Exact, x.Stats.Pattern)
	if n := x.Stats.ByKind[KindImport]; n > 0 {
		s += fmt.Sprintf(", %d import calls", n)
	}
	if len(x.Tables) > 0 {
		s += fmt.Sprintf(", %d tables", len(x.Tables))
	}
	if len(x.CodePtrs) > 0 {
		s += fmt.Sprintf(", %d code pointers in data", len(x.CodePtrs))
	}
	return s
}

// To lists the references whose target is in [lo, hi), sorted by target
// then by referencing address. The slice aliases the index; do not
// modify it.
func (x *Index) To(lo, hi uint64) []Xref {
	if x == nil || hi <= lo {
		return nil
	}
	i := sort.Search(len(x.Refs), func(i int) bool { return x.Refs[i].To >= lo })
	j := sort.Search(len(x.Refs), func(j int) bool { return x.Refs[j].To >= hi })
	return x.Refs[i:j]
}

// From lists the references whose referencing bytes (At) are in [lo,
// hi), sorted by At. The slice aliases the index.
func (x *Index) From(lo, hi uint64) []Xref {
	if x == nil || hi <= lo {
		return nil
	}
	i := sort.Search(len(x.byAt), func(i int) bool { return x.byAt[i].At >= lo })
	j := sort.Search(len(x.byAt), func(j int) bool { return x.byAt[j].At >= hi })
	return x.byAt[i:j]
}

// FromRanges lists the references from any of the half-open ranges
// (a function's primary range and chunks), sorted by At.
func (x *Index) FromRanges(rs ...[2]uint64) []Xref {
	var out []Xref
	for _, r := range rs {
		out = append(out, x.From(r[0], r[1])...)
	}
	slices.SortFunc(out, func(a, b Xref) int { return cmp.Compare(a.At, b.At) })
	return slices.CompactFunc(out, func(a, b Xref) bool { return a.At == b.At && a.To == b.To })
}

// ObjAt is the object at exactly va.
func (x *Index) ObjAt(va uint64) (Obj, bool) {
	if x == nil {
		return Obj{}, false
	}
	i := sort.Search(len(x.Objs), func(i int) bool { return x.Objs[i].VA >= va })
	if i < len(x.Objs) && x.Objs[i].VA == va {
		return x.Objs[i], true
	}
	return Obj{}, false
}

// ObjContaining is the object whose extent holds va (a byte inside a
// string, a table entry); the one starting closest below va wins.
func (x *Index) ObjContaining(va uint64) (Obj, bool) {
	if x == nil {
		return Obj{}, false
	}
	i := sort.Search(len(x.Objs), func(i int) bool { return x.Objs[i].VA > va })
	for j := i - 1; j >= 0 && j >= i-8; j-- {
		if o := x.Objs[j]; va-o.VA < o.Len {
			return o, true
		}
	}
	return Obj{}, false
}

// Describe is the annotation for a reference to va, for the function
// view's comment column: `"krnl32.dll"`, `kernel32.dll!VirtualAlloc`,
// `vtable[4]`, `sub_140001000`. "" when there is nothing better than the
// address.
func (x *Index) Describe(va uint64) string {
	o, ok := x.ObjAt(va)
	if !ok {
		if o, ok = x.ObjContaining(va); !ok || o.Kind != TString {
			return ""
		}
		return fmt.Sprintf("%s+%#x", o.Quoted(), va-o.VA)
	}
	switch o.Kind {
	case TString:
		return o.Quoted()
	case TSlot, TTable, TCode:
		return o.Text
	}
	return ""
}

// Quoted is a string object's text in quotes, u"…" for UTF-16.
func (o Obj) Quoted() string {
	q := `"` + o.Text + `"`
	if o.Wide {
		q = "u" + q
	}
	return q
}

// Short is the object as the xref panel lists it: `"krnl32.dll" str`,
// `VirtualAlloc iat`, `vtable[4] table`, `0x1800050a0 data`.
func (o Obj) Short() string {
	switch o.Kind {
	case TString:
		return o.Quoted() + " str"
	case TSlot:
		name := o.Text
		if _, fn, ok := strings.Cut(name, "!"); ok {
			name = fn
		}
		return name + " iat"
	case TTable:
		return o.Text + " table"
	case TCode:
		if o.Text != "" {
			return o.Text + " code"
		}
	}
	return fmt.Sprintf("%#x %s", o.VA, o.Kind)
}
