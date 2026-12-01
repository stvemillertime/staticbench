package similarity

import (
	"staticbench/internal/parsers/dotnet"
	"staticbench/internal/parsers/obj"
	"staticbench/internal/parsers/pe"
)

// .NET identities (ECMA-335 II.24): sb.dotnet.mvid, the module version
// ID the compiler writes anew for every build (one build, however it is
// packed or renamed afterwards), and sb.dotnet.typelib, the GUID the
// project carries in its assembly's GuidAttribute (one project, across
// its builds). Both are read from the metadata (internal/parsers/dotnet,
// the one .NET reader) and located at their bytes: the MVID's sixteen in
// the #GUID heap, the typelib's string in the #Blob heap.
//
// YARA-X's dotnet module states the typelib too (dotnet.typelib), so
// that one mirrors it where YARA-X reads the same; the MVID is one of
// dotnet.guids there, not named.

const dirCLR = 14

func (b *builder) dotnet(f *obj.File) {
	rva, size, ok := pe.Directory(b.data, dirCLR)
	if !ok {
		return
	}
	m, ok := dotnet.Read(b.data, func(v uint64) (int64, bool) { return f.Space().RVAToOffset(v) }, rva, size)
	if !ok {
		return
	}
	// Module row 1: Generation, Name, Mvid.
	if g, off, ok := m.GUIDAt(m.Col(dotnet.TModule, 1, 2)); ok {
		b.add("sb.dotnet.mvid", dotnet.GUID(g), "", obj.L(off, 16, "MVID"))
	}
	// The typelib mirrors dotnet.typelib only when YARA-X's reading of the
	// metadata (dotnet.YARAX) gives the same one; a value only YARA-X
	// reads is mirrored from where it read it.
	yv, _ := m.YARAX()
	ys, yoff, yok := yv.TypelibYARAX()
	s, off, ok := m.Typelib()
	if ok {
		mirror := ""
		if yok && ys == s {
			mirror = "dotnet.typelib"
		}
		b.add("sb.dotnet.typelib", s, mirror, obj.L(off, int64(len(s)), "GuidAttribute"))
	}
	if yok && ys != "" && (!ok || ys != s) {
		b.add("sb.dotnet.typelib", ys, "dotnet.typelib", obj.L(yoff, int64(len(ys)), "GuidAttribute"))
	}
}
