package gen

import (
	"bytes"
	"debug/pe"
	"encoding/binary"
)

// A PE whose one section, .rsrc, does not start on a multiple of its
// FileAlignment. YARA-X 1.25.0 rounds a section's
// PointerToRawData down to the alignment before it maps an RVA
// (rva2off.rs, align_section_offset), so it reads such a file's
// directories somewhere else than they are.

// ResourceOnlyPE is the shape of a compiled help title (8ba1fd93…): no
// code, SectionAlignment 0, and the resources right after the section
// table, at the offset that is also their RVA. YARA-X rounds that offset
// down to 0, takes the DOS header for the resource directory and reads no
// resource.
func ResourceOnlyPE() []byte {
	const at = peLfanew + 4 + 20 + peOptSize32 + peSecHdrSize // 0x1a0
	tree := buildRsrc(at, []resource{
		{typ: 10, id: 300, lang: 1033, data: []byte("sbgen help title")},
		{typ: 16, id: 1, lang: 1033, data: versionBlock([]string{"CompanyName", "sbgen", "FileVersion", "5.6.7.8"})},
	}, 0)
	return unalignedRsrc(0, at, at, at, nil, tree)
}

// TwoResourceTreesPE is a loadable image (SectionAlignment 0x1000) whose
// .rsrc starts 0x180 bytes after a multiple of 0x200, with a resource
// tree there and another at the multiple: the first is the one the
// section header names, the second the one YARA-X reads.
func TwoResourceTreesPE() []byte {
	const (
		va    = 0x1000
		hdrs  = 0x200
		shift = 0x180
	)
	theirs := buildRsrc(va, []resource{
		{typ: 16, id: 7, lang: 1036, data: versionBlock([]string{"Comments", "rounded"})},
	}, 0)
	if len(theirs) > shift {
		panic("gen: the rounded resource tree does not fit before the section")
	}
	ours := buildRsrc(va, []resource{
		{typ: 10, id: 300, lang: 1033, data: []byte("sbgen two trees")},
		{typ: 16, id: 1, lang: 1033, data: versionBlock([]string{"CompanyName", "sbgen", "FileVersion", "1.2.3.4"})},
	}, 0)
	return unalignedRsrc(peSectAlign, va, hdrs+shift, hdrs, theirs, ours)
}

// unalignedRsrc writes a PE32 of one .rsrc section at RVA va and file
// offset raw holding tree, with before written at file offset hdrs.
func unalignedRsrc(sectAlign, va, raw, hdrs uint32, before, tree []byte) []byte {
	rawSize := uint32(alignUp(len(tree), peFileAlign)) //nolint:gosec // small
	var dirs [peNumDirs]pe.DataDirectory
	dirs[pe.IMAGE_DIRECTORY_ENTRY_RESOURCE] = pe.DataDirectory{VirtualAddress: va, Size: uint32(len(tree))} //nolint:gosec // small
	fh := pe.FileHeader{
		Machine: pe.IMAGE_FILE_MACHINE_I386, NumberOfSections: 1, SizeOfOptionalHeader: peOptSize32,
		Characteristics: pe.IMAGE_FILE_EXECUTABLE_IMAGE | pe.IMAGE_FILE_32BIT_MACHINE | pe.IMAGE_FILE_DLL,
	}
	opt := pe.OptionalHeader32{
		Magic: 0x10b, MajorLinkerVersion: 14, SizeOfInitializedData: rawSize,
		ImageBase: uint32(peImageBase(false, true)), SectionAlignment: sectAlign, FileAlignment: peFileAlign, //nolint:gosec // 32-bit base
		MajorOperatingSystemVersion: 6, MajorSubsystemVersion: 6,
		SizeOfImage: va + rawSize, SizeOfHeaders: hdrs,
		Subsystem:           pe.IMAGE_SUBSYSTEM_WINDOWS_GUI,
		NumberOfRvaAndSizes: peNumDirs, DataDirectory: dirs,
	}
	var sec pe.SectionHeader32
	copy(sec.Name[:], ".rsrc")
	sec.VirtualSize, sec.VirtualAddress = uint32(len(tree)), va //nolint:gosec // small
	sec.SizeOfRawData, sec.PointerToRawData = rawSize, raw
	sec.Characteristics = peSectionFlags(".rsrc")

	var w bytes.Buffer
	dos := make([]byte, peLfanew)
	dos[0], dos[1] = 'M', 'Z'
	binary.LittleEndian.PutUint32(dos[0x3c:], peLfanew)
	w.Write(dos)
	w.WriteString("PE\x00\x00")
	mustWrite(&w, binary.LittleEndian, fh)
	mustWrite(&w, binary.LittleEndian, opt)
	mustWrite(&w, binary.LittleEndian, sec)
	w.Write(make([]byte, int(hdrs)-w.Len()))
	w.Write(before)
	w.Write(make([]byte, int(raw)-w.Len()))
	w.Write(tree)
	w.Write(make([]byte, int(rawSize)-len(tree)))
	return w.Bytes()
}
