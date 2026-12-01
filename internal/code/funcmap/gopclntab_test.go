package funcmap

import (
	"context"
	"encoding/binary"
	"testing"

	"staticbench/internal/code"
	"staticbench/internal/parsers"
	"staticbench/internal/parsers/obj"
	"staticbench/testdata/gen"
)

// goFuncs is a stripped Go binary's function table: the entry point's
// _rt0 function first (gen puts the entry at the start of .text), then
// the runtime and main.
var goFuncs = []gen.GoFunc{
	{Name: "_rt0_amd64_linux", Off: 0, Size: 0x10},
	{Name: "runtime.rt0_go", Off: 0x20, Size: 0x60},
	{Name: "runtime.main", Off: 0x80, Size: 0xc0},
	{Name: "main.(*Conn).Write", Off: 0x140, Size: 0x40},
	{Name: "main.main", Off: 0x180, Size: 0x48},
	{Name: "github.com/x/y.Do[...]", Off: 0x1d0, Size: 0x30},
}

func zeroSectionHeaders(data []byte) []byte {
	data = append([]byte(nil), data...)
	le := binary.LittleEndian
	if data[4] == 2 { // ELFCLASS64
		le.PutUint64(data[0x28:], 0)
		le.PutUint16(data[0x3c:], 0)
		le.PutUint16(data[0x3e:], 0)
	} else {
		le.PutUint32(data[0x20:], 0)
		le.PutUint16(data[0x30:], 0)
		le.PutUint16(data[0x32:], 0)
	}
	return data
}

// TestGoPclntabStripped: stripped Go fixtures,
// every layout, in PE, ELF (with and without section headers) and Mach-O,
// get their function names and ranges from the pclntab.
func TestGoPclntabStripped(t *testing.T) {
	zero := uint64(0)
	cases := []struct {
		name  string
		build func(...gen.Option) []byte
		spec  gen.GoSpec
		opts  []gen.Option
		strip bool   // zero the ELF section headers
		found string // how the table is found
		ver   string
	}{
		{"pe64-go120-rdata", gen.PE, gen.GoSpec{Version: gen.Go120, Section: ".rdata", Pad: 96, Decoy: true}, []gen.Option{gen.PE64}, false, "magic", "go1.20"},
		{"pe32-go118-rdata", gen.PE, gen.GoSpec{Version: gen.Go118, Section: ".rdata", HeaderText: &zero}, []gen.Option{gen.PE32}, false, "magic", "go1.18"},
		{"pe64-go116", gen.PE, gen.GoSpec{Version: gen.Go116, Section: ".rdata"}, []gen.Option{gen.PE64}, false, "magic", "go1.16"},
		{"pe32-go12-text", gen.PE, gen.GoSpec{Version: gen.Go12, Section: ".rdata", Pad: 8}, []gen.Option{gen.PE32}, false, "magic", "go1.2"},
		{"elf64-go120-gopclntab", gen.ELF, gen.GoSpec{Version: gen.Go120, Section: ".gopclntab", HeaderText: &zero}, []gen.Option{gen.ELF64}, false, ".gopclntab", "go1.20"},
		{"elf64-go120-nosections", gen.ELF, gen.GoSpec{Version: gen.Go120, Section: ".gopclntab", HeaderText: &zero}, []gen.Option{gen.ELF64}, true, "magic", "go1.20"},
		{"elf64-go116-pie-nosections", gen.ELF, gen.GoSpec{Version: gen.Go116, Section: ".data.rel.ro", Pad: 40}, []gen.Option{gen.ELF64, gen.DLL}, true, "magic", "go1.16"},
		{"elf32-go12", gen.ELF, gen.GoSpec{Version: gen.Go12, Section: ".gopclntab"}, []gen.Option{gen.ELF32}, false, ".gopclntab", "go1.2"},
		{"elf64-arm64-go118", gen.ELF, gen.GoSpec{Version: gen.Go118, Section: ".rodata", Quantum: 4}, []gen.Option{gen.ELF64, gen.AArch64}, false, "magic", "go1.18"},
		{"macho-arm64-go120", gen.MachO, gen.GoSpec{Version: gen.Go120, Section: ".gopclntab", Quantum: 4, HeaderText: &zero}, []gen.Option{gen.ARM64}, false, "__gopclntab", "go1.20"},
		{"macho-x86_64-go118-stripped", gen.MachO, gen.GoSpec{Version: gen.Go118, Section: ".rodata"}, []gen.Option{gen.X86_64}, false, "magic", "go1.18"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			c.spec.Funcs = goFuncs
			data, in := gen.GoBinary(c.build, c.spec, c.opts...)
			if c.strip {
				data = zeroSectionHeaders(data)
			}
			f, m := build(t, data)
			checkInvariants(t, c.name, f, m)
			if m.Go == nil {
				t.Fatalf("no pclntab: anomalies %+v", m.Anomalies)
			}
			if m.Go.Found != c.found || m.Go.Version != c.ver || m.Go.Offset != in.TableOff || m.Go.Funcs != len(goFuncs) {
				t.Errorf("go info %+v, want found %s %s at %d", m.Go, c.found, c.ver, in.TableOff)
			}
			for _, a := range m.Anomalies {
				if a.Code != "pclntab-text-start-inferred" || !c.strip {
					t.Errorf("anomaly %+v", a)
				}
			}
			want := make([]wantFunc, len(goFuncs))
			for i, g := range goFuncs {
				size := uint64(g.Size)
				if i+1 < len(goFuncs) {
					size = uint64(goFuncs[i+1].Off - g.Off) // up to the next entry
				}
				want[i] = wantFunc{off: uint64(g.Off), size: size, name: g.Name, src: code.SrcPclntab}
			}
			checkFuncs(t, m, in.TextVA, want)
			fn, ok := m.FuncAt(in.TextVA + 0x190)
			if !ok || fn.Label() != "main.main" || fn.Source.Boundary() != "pclntab" || !fn.Source.Exact() {
				t.Errorf("FuncAt main.main: %+v %v", fn, ok)
			}
			if s, ok := m.SeedAt(in.TextVA); !ok || s.Name != "_rt0_amd64_linux" || s.Source&(code.SrcEntry|code.SrcPclntab) != code.SrcEntry|code.SrcPclntab {
				t.Errorf("entry seed %+v", s)
			}
		})
	}
}

// TestGoPclntabMerge: where .pdata also covers a function (Go 1.21+ on
// windows/amd64), the unwind range's end wins (it excludes padding) and
// the pclntab names it.
func TestGoPclntabMerge(t *testing.T) {
	spec := gen.GoSpec{Version: gen.Go120, Section: ".rdata", Funcs: goFuncs}
	data, in := gen.GoBinary(gen.PE, spec, gen.PE64, gen.Functions(gen.Func{Off: 0x180, Size: 0x48}))
	_, m := build(t, data)
	fn, ok := m.FuncAt(in.TextVA + 0x180)
	if !ok || fn.Name != "main.main" || fn.End != in.TextVA+0x1c8 || fn.Source&(code.SrcPdata|code.SrcPclntab) != code.SrcPdata|code.SrcPclntab {
		t.Errorf("merged %+v", fn)
	}
	if fn.Source.Boundary() != ".pdata" {
		t.Errorf("boundary %s", fn.Source.Boundary())
	}
}

// TestGoPclntabForeign: a Go table whose functions are not this file's
// code (a Go binary carried as data, or a stray magic) adds nothing and
// says so.
func TestGoPclntabForeign(t *testing.T) {
	tab := gen.Pclntab(gen.GoTable{Version: gen.Go120, PtrSize: 8, TextVA: 0x7f0000000000, Funcs: goFuncs})
	data := gen.PE(gen.PE64, gen.Section(".rdata", tab))
	_, m := build(t, data)
	if m.Go != nil {
		t.Fatalf("took a foreign pclntab: %+v", m.Go)
	}
	for _, f := range m.Funcs {
		if f.Source&code.SrcPclntab != 0 {
			t.Errorf("pclntab function %+v", f)
		}
	}
	if len(m.Anomalies) != 1 || m.Anomalies[0].Code != "pclntab-foreign" {
		t.Errorf("anomalies %+v", m.Anomalies)
	}
}

// TestGoPclntabMalformed: damaged tables in a binary never fault the
// map: truncated, entries out of order, names out of the table.
func TestGoPclntabMalformed(t *testing.T) {
	spec := gen.GoSpec{Version: gen.Go120, Section: ".gopclntab", Funcs: goFuncs}
	data, in := gen.GoBinary(gen.ELF, spec, gen.ELF64)
	for cut := in.TableOff; cut < in.TableOff+256; cut += 7 {
		b := append([]byte(nil), data[:cut]...)
		f, err := parsersParse(b)
		if err != nil || f == nil {
			continue
		}
		if m, err := Build(context.Background(), b, f); err == nil {
			checkInvariants(t, "truncated", f, m)
		}
	}
	for off := in.TableOff; off < in.TableOff+512 && off < int64(len(data)); off++ {
		b := append([]byte(nil), data...)
		b[off] ^= 0xa5
		f, err := parsersParse(b)
		if err != nil || f == nil {
			continue
		}
		if m, err := Build(context.Background(), b, f); err == nil {
			checkInvariants(t, "flipped", f, m)
		}
	}
}

func parsersParse(b []byte) (*obj.File, error) { return parsers.Parse(b) }

// TestGoPclntabCandidatesCapped: a section of headers that pass the
// cheap test but never parse stops the magic scan at its cap, as a capped
// table rather than a long stall.
func TestGoPclntabCandidatesCapped(t *testing.T) {
	junk := make([]byte, 0, 8*8192)
	for range 8192 {
		junk = append(junk, 0xf1, 0xff, 0xff, 0xff, 0, 0, 1, 8)
	}
	_, m := build(t, gen.PE(gen.PE64, gen.Section(".rdata", junk)))
	if m.Go != nil || len(m.Capped) != 1 || m.Capped[0] != "pclntab candidates" {
		t.Errorf("go %+v capped %v", m.Go, m.Capped)
	}
}
