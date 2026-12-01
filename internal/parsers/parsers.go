// Package parsers dispatches a buffer to the native parser that
// format.Sniff names: an object file (internal/parsers/{pe,elf,macho})
// through Parse, a document, a container, a shell link or a raw buffer
// (internal/parsers/{ole,pdf,rtf,zip,lnk,raw}) through Document. The model
// they fill is internal/parsers/obj.
package parsers

import (
	"context"
	"errors"

	"staticbench/internal/format"
	"staticbench/internal/parsers/elf"
	"staticbench/internal/parsers/lnk"
	"staticbench/internal/parsers/macho"
	"staticbench/internal/parsers/obj"
	"staticbench/internal/parsers/ole"
	"staticbench/internal/parsers/pdf"
	"staticbench/internal/parsers/pe"
	"staticbench/internal/parsers/raw"
	"staticbench/internal/parsers/rtf"
	"staticbench/internal/parsers/zip"
)

// ErrUnsupported is returned for a format with no native parser of the
// kind asked for: Parse on anything but PE, ELF and Mach-O (a DOS MZ
// without a PE header too), Document on an object file or a DEX
// (YARA-X's dex module covers it), or on an empty buffer.
var ErrUnsupported = errors.New("parsers: no native parser for this format")

// Parse sniffs data and runs the matching object-file parser. Errors and
// partial results are as each parser documents: an error wrapping
// obj.ErrMalformed may come with a non-nil File for display.
//
// The File it returns has sections, addresses and symbols: the code
// model, the function maps and the xref scans are built from it. A
// document has none of those, which is why Document is a separate call.
func Parse(data []byte) (*obj.File, error) { return ParseCtx(context.Background(), data) }

// ParseCtx is Parse that stops when ctx ends: the parser
// returns what it read by then, marked Capped "deadline" (obj.Stop).
func ParseCtx(ctx context.Context, data []byte) (*obj.File, error) {
	switch format.Sniff(data).Format {
	case format.PE:
		return pe.ParseCtx(ctx, data)
	case format.ELF:
		return elf.ParseCtx(ctx, data)
	case format.MachO, format.MachOFat:
		return macho.ParseCtx(ctx, data)
	}
	return nil, ErrUnsupported
}

// Document sniffs data and runs the matching document or container
// parser (OLE, PDF, RTF, ZIP, LNK), or the raw-buffer reader for a format
// nothing names. The File has Parts and Features and no address space
// (File.Document reports true). Errors are as for Parse.
func Document(data []byte) (*obj.File, error) { return DocumentCtx(context.Background(), data) }

// DocumentCtx is Document that stops when ctx ends, as ParseCtx does.
func DocumentCtx(ctx context.Context, data []byte) (*obj.File, error) {
	if len(data) == 0 {
		return nil, ErrUnsupported
	}
	switch format.Sniff(data).Format {
	case format.OLE:
		return ole.ParseCtx(ctx, data)
	case format.PDF:
		return pdf.ParseCtx(ctx, data)
	case format.RTF:
		return rtf.ParseCtx(ctx, data)
	case format.Zip:
		return zip.ParseCtx(ctx, data)
	case format.LNK:
		return lnk.ParseCtx(ctx, data)
	case format.Unknown:
		return raw.ParseCtx(ctx, data)
	}
	return nil, ErrUnsupported
}

// Any is Parse, or Document when the format is not an object file: what
// the features adapter and the Structure view run.
func Any(data []byte) (*obj.File, error) { return AnyCtx(context.Background(), data) }

// AnyCtx is Any that stops when ctx ends, as ParseCtx does.
func AnyCtx(ctx context.Context, data []byte) (*obj.File, error) {
	f, err := ParseCtx(ctx, data)
	if f == nil && errors.Is(err, ErrUnsupported) {
		return DocumentCtx(ctx, data)
	}
	return f, err
}
