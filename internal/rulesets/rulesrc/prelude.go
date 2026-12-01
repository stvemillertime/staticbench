package rulesrc

// DefaultPrelude is the default global prelude:
// module imports and private helper rules every rule set compiles against.
// EnsureProd writes it to prod/_global/prelude.yar on first use; after
// that the file in the prod repo is the source of truth.
const DefaultPrelude = `import "pe"
import "elf"
import "macho"
import "dotnet"
import "math"
import "hash"
import "time"

private rule is_pe     { condition: uint16(0) == 0x5A4D and uint32(uint32(0x3C)) == 0x00004550 }
private rule is_pe_dll { condition: is_pe and pe.is_dll() }
private rule is_dotnet { condition: is_pe and dotnet.is_dotnet }
private rule is_elf    { condition: uint32(0) == 0x464C457F }
private rule is_macho  { condition: uint32(0) == 0xFEEDFACF or uint32(0) == 0xFEEDFACE }
`

// PreludeImports lists the modules a prelude source imports, in order.
func PreludeImports(src string) ([]string, error) {
	p, err := split(src)
	if err != nil {
		return nil, err
	}
	out := make([]string, len(p.imports))
	for i, im := range p.imports {
		out[i] = im.Module
	}
	return out, nil
}
