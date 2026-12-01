// Package format identifies a buffer's container format from its magic
// bytes. It reads only the fixed headers (and, for a PDF, the first 1024
// bytes, where readers accept the header), never follows offsets beyond
// them other than PE's e_lfanew, and never panics on malformed input.
//
// A ZIP archive is "zip" whatever it holds: telling a JAR or an APK from
// its members needs the directory, which the zip parser reads
// (internal/parsers/zip, sb.jar.* and sb.apk.*).
package format

import (
	"encoding/binary"

	"staticbench/internal/evidence"
)

// Format names, as stored in sample.format and FormatInfo.Format.
const (
	PE       = "pe"
	ELF      = "elf"
	MachO    = "macho"
	MachOFat = "macho-fat"
	Zip      = "zip"
	DEX      = "dex" // Android Dalvik executable
	LNK      = "lnk" // Windows shell link
	OLE      = "ole" // compound file: legacy Office, MSI
	PDF      = "pdf"
	RTF      = "rtf"
	Unknown  = "unknown"
)

// SnifferVersion names what Sniff answers. Bump it with any change that
// makes Sniff name a format, arch or bits it did not before for some bytes
// (a new format, a new machine type): index.db stores the version its
// sample rows were sniffed under (meta sniffer_version), and the next
// corpus analyze, or staticbench index resniff, re-sniffs every stored
// sample whose index is older (analyze.Resniff). An index with no
// sniffer_version predates the stamp and is re-sniffed once.
const SnifferVersion = 1

// maxFatArches separates a Mach-O fat header from a Java class file, which
// shares the 0xCAFEBABE magic: there the next word is the class file version
// (major >= 45), here it is the slice count.
const maxFatArches = 32

// Sniff identifies data's format. Arch, Bits and Endian are filled when the
// header states them; anything unrecognized is FormatInfo{Format: "unknown"}.
func Sniff(data []byte) evidence.FormatInfo {
	switch {
	case len(data) >= 2 && data[0] == 'M' && data[1] == 'Z':
		if fi, ok := sniffPE(data); ok {
			return fi
		}
	case len(data) >= 4 && string(data[:4]) == "\x7fELF":
		if fi, ok := sniffELF(data); ok {
			return fi
		}
	case len(data) >= 4 && data[0] == 'P' && data[1] == 'K' &&
		(data[2] == 3 && data[3] == 4 || data[2] == 5 && data[3] == 6 || data[2] == 7 && data[3] == 8):
		return evidence.FormatInfo{Format: Zip}
	case len(data) >= 8 && string(data[:4]) == "dex\n" && data[7] == 0 &&
		isDigit(data[4]) && isDigit(data[5]) && isDigit(data[6]):
		return evidence.FormatInfo{Format: DEX, Endian: "le"}
	case LNKHeader(data):
		return evidence.FormatInfo{Format: LNK, Endian: "le"}
	case RTFHeader(data):
		return evidence.FormatInfo{Format: RTF}
	case len(data) >= 8 && data[0] == 0xd0 && data[1] == 0xcf:
		if _, ok := OLEHeader(data); ok {
			return evidence.FormatInfo{Format: OLE, Endian: "le"}
		}
	case len(data) >= 8:
		if fi, ok := sniffMachO(data); ok {
			return fi
		}
	}
	if PDFStart(data) >= 0 {
		return evidence.FormatInfo{Format: PDF}
	}
	return evidence.FormatInfo{Format: Unknown}
}

// lnkHeader is a shell link's HeaderSize (0x4C) followed by its LinkCLSID,
// 00021401-0000-0000-C000-000000000046 ([MS-SHLLINK] 2.1).
const lnkHeader = "\x4c\x00\x00\x00\x01\x14\x02\x00\x00\x00\x00\x00\xc0\x00\x00\x00\x00\x00\x00\x46"

// LNKHeader reports whether d starts a shell link: its HeaderSize and
// LinkCLSID, the 20 bytes Sniff names an LNK by.
func LNKHeader(d []byte) bool { return len(d) >= 20 && string(d[:20]) == lnkHeader }

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

func sniffPE(d []byte) (evidence.FormatInfo, bool) {
	if len(d) < 0x40 {
		return evidence.FormatInfo{}, false
	}
	lfanew := int64(binary.LittleEndian.Uint32(d[0x3c:]))
	// Signature (4) + FileHeader (20) + optional header magic (2).
	if lfanew > int64(len(d))-26 || string(d[lfanew:lfanew+4]) != "PE\x00\x00" {
		return evidence.FormatInfo{}, false
	}
	fh := d[lfanew+4:]
	fi := evidence.FormatInfo{Format: PE, Endian: "le", Arch: peArch(binary.LittleEndian.Uint16(fh))}
	switch binary.LittleEndian.Uint16(fh[20:]) {
	case 0x10b:
		fi.Bits = 32
	case 0x20b:
		fi.Bits = 64
	}
	return fi, true
}

func peArch(m uint16) string {
	switch m {
	case 0x14c:
		return "x86"
	case 0x8664:
		return "x86_64"
	case 0x1c0, 0x1c2, 0x1c4:
		return "arm"
	case 0xaa64:
		return "arm64"
	}
	return ""
}

func sniffELF(d []byte) (evidence.FormatInfo, bool) {
	// e_ident (16) + e_type (2) + e_machine (2).
	if len(d) < 20 {
		return evidence.FormatInfo{}, false
	}
	fi := evidence.FormatInfo{Format: ELF}
	switch d[4] {
	case 1:
		fi.Bits = 32
	case 2:
		fi.Bits = 64
	}
	var order binary.ByteOrder
	switch d[5] {
	case 1:
		fi.Endian, order = "le", binary.LittleEndian
	case 2:
		fi.Endian, order = "be", binary.BigEndian
	}
	if order != nil {
		fi.Arch = elfArch(order.Uint16(d[18:]), fi.Bits)
	}
	return fi, true
}

func elfArch(m uint16, bits int) string {
	switch m {
	case 3:
		return "x86"
	case 62:
		return "x86_64"
	case 40:
		return "arm"
	case 183:
		return "arm64"
	case 8:
		return "mips"
	case 20:
		return "ppc"
	case 21:
		return "ppc64"
	case 22: // EM_S390
		if bits == 32 {
			return "s390"
		}
		return "s390x"
	case 243:
		if bits == 32 {
			return "riscv32"
		}
		return "riscv64"
	}
	return ""
}

func sniffMachO(d []byte) (evidence.FormatInfo, bool) {
	be := binary.BigEndian.Uint32(d)
	switch be {
	case 0xfeedface, 0xfeedfacf: // big-endian header
		return machoInfo(binary.BigEndian.Uint32(d[4:]), be == 0xfeedfacf, "be"), true
	case 0xcefaedfe, 0xcffaedfe: // little-endian header
		return machoInfo(binary.LittleEndian.Uint32(d[4:]), be == 0xcffaedfe, "le"), true
	case 0xcafebabe, 0xcafebabf: // fat / fat64 (always big-endian)
		n := binary.BigEndian.Uint32(d[4:])
		if n == 0 || n > maxFatArches {
			return evidence.FormatInfo{}, false
		}
		fi := evidence.FormatInfo{Format: MachOFat, Endian: "be"}
		if n == 1 && len(d) >= 12 {
			fi.Arch = machoArch(binary.BigEndian.Uint32(d[8:]))
		}
		return fi, true
	}
	return evidence.FormatInfo{}, false
}

func machoInfo(cpu uint32, is64 bool, endian string) evidence.FormatInfo {
	fi := evidence.FormatInfo{Format: MachO, Endian: endian, Arch: machoArch(cpu), Bits: 32}
	if is64 {
		fi.Bits = 64
	}
	return fi
}

func machoArch(cpu uint32) string {
	switch cpu {
	case 7:
		return "x86"
	case 0x01000007:
		return "x86_64"
	case 12:
		return "arm"
	case 0x0100000c, 0x0200000c: // arm64, arm64_32
		return "arm64"
	case 18:
		return "ppc"
	case 0x01000012:
		return "ppc64"
	}
	return ""
}
