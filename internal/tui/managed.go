package tui

import (
	"cmp"

	"staticbench/internal/parsers/obj"
	hoodview "staticbench/internal/tui/views/hoods"
)

// A .NET assembly's code is IL, a bytecode no decoder here reads: until
// there is one, the code views say so and the Fns view lists the methods
// (from the metadata, internal/parsers/dotnet), each opening its IL in
// Hex. Decoding IL as the PE's x86 would show junk, so disasm.ForFile
// refuses an offset in a method's body (disasm.ErrIL).

// managedNote is what the code views say of a .NET assembly.
const managedNote = ".NET assembly: its methods are IL bytecode, not machine code, and staticbench has no IL decoder yet, so they are not ranked, disassembled or scanned for xrefs. Enter (or a double click) on a method shows its IL in Hex."

// managedDis is the Dis view's message for a .NET assembly.
const managedDis = ".NET assembly: its methods are IL bytecode, not machine code, and staticbench has no IL decoder yet. The Functions tab lists the methods; Enter on one shows its IL in Hex."

// managedXrefs is the Xrefs view's note for a .NET assembly.
const managedXrefs = "no xrefs: a .NET assembly's code is IL, which staticbench does not decode yet. The Functions tab lists the methods; Enter on one shows its IL in Hex."

// ilVer is the Fns view's state version for a method list: it never
// changes once the parse has landed.
const ilVer = ^uint64(0)

// ilState is the Fns view's state for a .NET assembly: every method,
// in metadata order.
func (t *sampleTab) ilState() hoodview.State {
	if t.hood.il != nil {
		return *t.hood.il
	}
	m := t.file.Managed
	st := hoodview.State{Ver: ilVer, IL: make([]hoodview.ILRow, 0, len(m.Methods)), ILNote: managedNote, ILWhat: ".NET " + cmp.Or(m.Runtime, "assembly")}
	for _, x := range m.Methods {
		st.IL = append(st.IL, ilRow(x))
	}
	t.hood.il = &st
	return st
}

func ilRow(x obj.ILMethod) hoodview.ILRow {
	r := hoodview.ILRow{Name: x.Name, Off: -1, Entry: x.Entry}
	switch {
	case x.Header.Length > 0:
		r.Kind, r.Size, r.Off, r.Len = "tiny", x.Code.Length, x.Code.Offset, x.Code.Length
		if x.Fat {
			r.Kind = "fat"
		}
		if x.Code.Length == 0 {
			r.Off, r.Len = x.Header.Offset, x.Header.Length
		}
	case x.PInvoke != "":
		r.Kind, r.Note = "pinvoke", "→ "+x.PInvoke
	default:
		r.Kind = "none"
	}
	return r
}
