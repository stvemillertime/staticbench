package views

import (
	"fmt"

	"staticbench/internal/evidence"
)

// FormatName is a sniffed format as the header and the lists name it
// ("PE32+", "ELF64", "Mach-O fat"); "data" for one no parser reads.
func FormatName(f evidence.FormatInfo) string {
	switch f.Format {
	case "pe":
		if f.Bits == 64 {
			return "PE32+"
		}
		return "PE32"
	case "elf":
		return fmt.Sprintf("ELF%d", f.Bits)
	case "macho":
		return fmt.Sprintf("Mach-O %d", f.Bits)
	case "macho-fat":
		return "Mach-O fat"
	case "zip":
		return "zip"
	case "ole":
		return "OLE"
	case "pdf":
		return "PDF"
	case "rtf":
		return "RTF"
	case "lnk":
		return "LNK"
	}
	return "data"
}

// HumanSize is a byte count as "12 KB", "3.4 MB".
func HumanSize(n int64) string {
	switch {
	case n >= 1<<30:
		return fmt.Sprintf("%.1f GB", float64(n)/(1<<30))
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MB", float64(n)/(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%d KB", n>>10)
	}
	return fmt.Sprintf("%d B", n)
}
