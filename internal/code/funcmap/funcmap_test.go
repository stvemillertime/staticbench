package funcmap

import (
	"context"
	"encoding/binary"
	"errors"
	"slices"
	"testing"

	"staticbench/internal/code"
	"staticbench/internal/parsers"
	"staticbench/internal/parsers/obj"
	"staticbench/testdata/gen"
)

func build(t *testing.T, data []byte) (*obj.File, *code.Model) {
	t.Helper()
	f, err := parsers.Parse(data)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	m, err := Build(context.Background(), data, f)
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	return f, m
}

func noAnomalies(t *testing.T, m *code.Model) {
	t.Helper()
	if len(m.Anomalies) > 0 {
		t.Errorf("anomalies: %+v", m.Anomalies)
	}
}

type wantFunc struct {
	off, size uint64 // .text-relative
	name      string
	src       code.Source // must be included
	chunks    []code.Chunk
}

func checkFuncs(t *testing.T, m *code.Model, text uint64, want []wantFunc) {
	t.Helper()
	if len(m.Funcs) != len(want) {
		t.Fatalf("%d functions, want %d: %+v", len(m.Funcs), len(want), m.Funcs)
	}
	for i, w := range want {
		g := m.Funcs[i]
		if g.Start != text+w.off || g.End != text+w.off+w.size {
			t.Errorf("func %d: %#x-%#x, want %#x-%#x", i, g.Start, g.End, text+w.off, text+w.off+w.size)
		}
		if g.Name != w.name {
			t.Errorf("func %d at %#x: name %q, want %q", i, g.Start, g.Name, w.name)
		}
		if g.Source&w.src != w.src {
			t.Errorf("func %d at %#x: source %v, want %v", i, g.Start, g.Source, w.src)
		}
		var cs []code.Chunk
		for _, c := range w.chunks {
			cs = append(cs, code.Chunk{Start: text + c.Start, End: text + c.End})
		}
		if !slices.Equal(g.Chunks, cs) {
			t.Errorf("func %d at %#x: chunks %+v, want %+v", i, g.Start, g.Chunks, cs)
		}
	}
}

func textVA(t *testing.T, f *obj.File) uint64 {
	t.Helper()
	s, ok := f.Section(".text")
	if !ok {
		t.Fatal("no .text")
	}
	return s.Addr
}

// TestPEPdata is the function map and its seeds on PE x64: .pdata ranges, the chained
// fragment attributed to its primary, the handler, the TLS callback and
// the export as seeds, and the IAT slots.
func TestPEPdata(t *testing.T) {
	data := gen.PE(gen.PE64, gen.DLL, gen.Section(".text", gen.Code(1024, 5)),
		gen.Functions(gen.Func{Off: 0, Size: 0x40}, gen.Func{Off: 0x40, Size: 0x40, Handler: 0x200},
			gen.Func{Off: 0x100, Size: 0x20, Chain: 1}, gen.Func{Off: 0x180, Size: 0x30}),
		gen.TLSCallbacks(0x300), gen.Exports("funcs.dll", "SbRun"), gen.Imports("KERNEL32.dll", "Sleep", "ExitProcess"))
	f, m := build(t, data)
	noAnomalies(t, m)
	text := textVA(t, f)
	checkFuncs(t, m, text, []wantFunc{
		{0, 0x40, "SbRun", code.SrcPdata | code.SrcExport | code.SrcEntry, []code.Chunk{{Start: 0x100, End: 0x120}}},
		{0x40, 0x40, "", code.SrcPdata, nil},
		{0x180, 0x30, "", code.SrcPdata, nil},
	})
	type ws struct {
		off  uint64
		src  code.Source
		name string
	}
	want := []ws{
		{0, code.SrcEntry | code.SrcExport | code.SrcPdata, "SbRun"},
		{0x40, code.SrcPdata, ""},
		{0x180, code.SrcPdata, ""},
		{0x200, code.SrcHandler, ""},
		{0x300, code.SrcTLS, "tls_callback_0"},
	}
	if len(m.Seeds) != len(want) {
		t.Fatalf("seeds %+v, want %d", m.Seeds, len(want))
	}
	for i, w := range want {
		s := m.Seeds[i]
		if s.VA != text+w.off || s.Source != w.src || s.Name != w.name || s.NotExec {
			t.Errorf("seed %d: %+v, want %#x %v %q", i, s, text+w.off, w.src, w.name)
		}
		if off, _ := f.Space().VAToOffset(s.VA); off != s.Offset {
			t.Errorf("seed %d: offset %#x, want %#x", i, s.Offset, off)
		}
	}
	// The chunk resolves to its primary; a gap resolves to nothing.
	if g, ok := m.FuncAt(text + 0x110); !ok || g.Start != text {
		t.Errorf("FuncAt(chunk) = %+v, %v", g, ok)
	}
	if _, ok := m.FuncAt(text + 0x90); ok {
		t.Error("FuncAt(gap) found a function")
	}
	if len(m.Slots) != 2 || m.Slots[0].Name != "Sleep" || m.Slots[0].Lib != "KERNEL32.dll" {
		t.Errorf("slots %+v", m.Slots)
	}
}

// TestPEChainLoop: two entries chaining to each other are an anomaly, not
// a hang, and neither becomes a function of the other's.
func TestPEChainLoop(t *testing.T) {
	data := gen.PE(gen.PE64, gen.Section(".text", gen.Code(512, 1)),
		gen.Functions(gen.Func{Off: 0, Size: 0x10, Chain: 2}, gen.Func{Off: 0x20, Size: 0x10, Chain: 1}))
	_, m := build(t, data)
	if !hasAnomaly(m, "unwind-chain-loop") {
		t.Errorf("anomalies %+v, want unwind-chain-loop", m.Anomalies)
	}
}

// TestPE32TLS: PE32 has no .pdata to read, but its TLS callbacks are seeds.
func TestPE32TLS(t *testing.T) {
	f, m := build(t, gen.PE(gen.PE32, gen.Section(".text", gen.Code(512, 2)), gen.TLSCallbacks(0x10, 0x20)))
	noAnomalies(t, m)
	text := textVA(t, f)
	if len(m.Funcs) != 0 {
		t.Errorf("funcs %+v", m.Funcs)
	}
	var tls []uint64
	for _, s := range m.Seeds {
		if s.Source&code.SrcTLS != 0 {
			tls = append(tls, s.VA-text)
		}
	}
	if !slices.Equal(tls, []uint64{0x10, 0x20}) {
		t.Errorf("TLS seeds %#x", tls)
	}
}

// TestPEMalformedPdata: bad entries are anomalies and are skipped; the
// good ones survive.
func TestPEMalformedPdata(t *testing.T) {
	var lay gen.Layout
	data := gen.PE(gen.PE64, gen.Section(".text", gen.Code(512, 3)), gen.Record(&lay),
		gen.Functions(gen.Func{Off: 0, Size: 0x10}, gen.Func{Off: 0x20, Size: 0x10}, gen.Func{Off: 0x40, Size: 0x10}))
	pd, _ := lay.Section(".pdata")
	le := binary.LittleEndian
	e1 := data[pd.Offset+12:]
	le.PutUint32(e1[4:], le.Uint32(e1)) // empty range
	e2 := data[pd.Offset+24:]
	le.PutUint32(e2[8:], 0x7fff0000) // unwind info unmapped
	_, m := build(t, data)
	for _, c := range []string{"pdata-empty-range", "unwind-info-unmapped"} {
		if !hasAnomaly(m, c) {
			t.Errorf("no %s in %+v", c, m.Anomalies)
		}
	}
	if len(m.Funcs) != 2 {
		t.Errorf("funcs %+v, want the first and third", m.Funcs)
	}
}

// TestELFFuncs is the ELF function map on x86-64: FDE ranges, sized symbols (named,
// and nested inside an FDE range), PLT stubs named from the stub's
// jmp [rip+slot], and GOT slots.
func TestELFFuncs(t *testing.T) {
	data := gen.ELF(gen.ELF64, gen.Section(".text", gen.Code(1024, 7)),
		gen.Functions(gen.Func{Off: 0, Size: 0x40}, gen.Func{Off: 0x80, Size: 0x30}),
		gen.Symbols("sb_main", "sb_helper"), gen.PLT("puts", "malloc"))
	f, m := build(t, data)
	noAnomalies(t, m)
	text := textVA(t, f)
	plt, _ := f.Section(".plt")
	p := plt.Addr - text
	checkFuncs(t, m, text, []wantFunc{
		{0, 0x40, "sb_main", code.SrcFDE | code.SrcSymbol | code.SrcEntry, nil},
		{0x10, 0x10, "sb_helper", code.SrcSymbol, nil},
		{0x80, 0x30, "", code.SrcFDE, nil},
		{p + 16, 16, "puts@plt", code.SrcPLT, nil},
		{p + 32, 16, "malloc@plt", code.SrcPLT, nil},
	})
	if g, ok := m.FuncAt(text + 0x18); !ok || g.Name != "sb_helper" {
		t.Errorf("FuncAt nested = %+v, %v; want the innermost", g, ok)
	}
	if g, ok := m.FuncAt(text + 0x28); !ok || g.Name != "sb_main" {
		t.Errorf("FuncAt outer = %+v, %v", g, ok)
	}
	got, _ := f.Section(".got.plt")
	if len(m.Slots) != 2 || m.Slots[0].Name != "puts" || m.Slots[0].VA != got.Addr+24 || m.Slots[1].Name != "malloc" {
		t.Errorf("slots %+v", m.Slots)
	}
}

// TestELFPLTNames: x86 stubs name themselves through jmp [abs]; AArch64
// stubs (no slot the decoder can resolve) are named by position.
func TestELFPLTNames(t *testing.T) {
	for _, tc := range []struct {
		name  string
		data  []byte
		names []string
	}{
		{"elf32-x86", gen.ELF(gen.ELF32, gen.Section(".text", gen.Code(256, 1)), gen.PLT("printf", "exit")), []string{"printf@plt", "exit@plt"}},
		{"elf64-aarch64", gen.ELF(gen.ELF64, gen.AArch64, gen.Section(".text", gen.Code(256, 1)), gen.PLT("open", "read")), []string{"open@plt", "read@plt"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, m := build(t, tc.data)
			noAnomalies(t, m)
			var names []string
			for _, g := range m.Funcs {
				if g.Source&code.SrcPLT != 0 {
					names = append(names, g.Name)
				}
			}
			if !slices.Equal(names, tc.names) {
				t.Errorf("PLT names %q, want %q", names, tc.names)
			}
		})
	}
}

// TestELFNoSectionHeaders: with the section headers gone, .eh_frame is
// found through PT_GNU_EH_FRAME and the FDEs still give ranges.
func TestELFNoSectionHeaders(t *testing.T) {
	data := gen.ELF(gen.ELF64, gen.Section(".text", gen.Code(1024, 7)),
		gen.Functions(gen.Func{Off: 0, Size: 0x40}, gen.Func{Off: 0x80, Size: 0x30}))
	f0, _ := build(t, data)
	text := textVA(t, f0)
	le := binary.LittleEndian
	le.PutUint64(data[0x28:], 0) // e_shoff
	le.PutUint16(data[0x3c:], 0) // e_shnum
	le.PutUint16(data[0x3e:], 0) // e_shstrndx
	f, err := parsers.Parse(data)
	if err != nil || len(f.Sections) != 0 {
		t.Fatalf("parse: %v, %d sections", err, len(f.Sections))
	}
	m, err := Build(context.Background(), data, f)
	if err != nil {
		t.Fatal(err)
	}
	noAnomalies(t, m)
	checkFuncs(t, m, text, []wantFunc{
		{0, 0x40, "entry", code.SrcFDE | code.SrcEntry, nil},
		{0x80, 0x30, "", code.SrcFDE, nil},
	})
}

// TestWellformed: every generated fixture builds, and the -funcs ones
// yield seeds and function ranges.
func TestWellformed(t *testing.T) {
	for _, v := range gen.Wellformed() {
		f, _ := parsers.Parse(v.Data)
		m, err := Build(context.Background(), v.Data, f)
		if v.Format == "macho-fat" {
			if !errors.Is(err, ErrFat) {
				t.Errorf("%s: err %v, want ErrFat", v.Name, err)
			}
			continue
		}
		if err != nil {
			t.Errorf("%s: %v", v.Name, err)
			continue
		}
		if len(m.Anomalies) > 0 {
			t.Errorf("%s: anomalies %+v", v.Name, m.Anomalies)
		}
		checkInvariants(t, v.Name, f, m)
		switch v.Name {
		case "pe64-funcs", "elf64-funcs", "elf32-plt", "elf64-aarch64-plt":
			if len(m.Funcs) < 3 || len(m.Seeds) < 3 {
				t.Errorf("%s: %s", v.Name, m.Summary())
			}
		}
	}
}

func TestNilAndFat(t *testing.T) {
	if _, err := Build(context.Background(), nil, nil); !errors.Is(err, ErrNoParse) {
		t.Errorf("nil: %v", err)
	}
}

func hasAnomaly(m *code.Model, c string) bool {
	return slices.ContainsFunc(m.Anomalies, func(a obj.Anomaly) bool { return a.Code == c })
}

// checkInvariants is what FuzzBuild holds for any input.
func checkInvariants(t *testing.T, name string, f *obj.File, m *code.Model) {
	t.Helper()
	sp := f.Space()
	for i, g := range m.Funcs {
		if g.End <= g.Start {
			t.Fatalf("%s: func %d empty: %+v", name, i, g)
		}
		if i > 0 && m.Funcs[i-1].Start >= g.Start {
			t.Fatalf("%s: funcs not sorted and unique at %d", name, i)
		}
		if off, ok := sp.VAToOffset(g.Start); !ok || off != g.Offset {
			t.Fatalf("%s: func %#x offset %d, space says %d %v", name, g.Start, g.Offset, off, ok)
		}
		if h, ok := m.FuncAt(g.Start); !ok || !h.Contains(g.Start) {
			t.Fatalf("%s: FuncAt(%#x) = %+v, %v", name, g.Start, h, ok)
		}
	}
	for i, s := range m.Seeds {
		if i > 0 && m.Seeds[i-1].VA >= s.VA {
			t.Fatalf("%s: seeds not sorted and unique at %d", name, i)
		}
		if off, ok := sp.VAToOffset(s.VA); !ok || off != s.Offset {
			t.Fatalf("%s: seed %#x offset %d, space says %d %v", name, s.VA, s.Offset, off, ok)
		}
		if s.Source == 0 {
			t.Fatalf("%s: seed %#x has no source", name, s.VA)
		}
	}
	if len(m.Anomalies) > maxAnomalies {
		t.Fatalf("%s: %d anomalies", name, len(m.Anomalies))
	}
}

// TestExecRanges: the executable sections' file ranges, in file order and
// each once; a section table too long to walk is cut.
func TestExecRanges(t *testing.T) {
	data := gen.PE(gen.PE64, gen.Section(".text", gen.CodeX64(4096, 1)), gen.Section(".rdata", gen.Random(512, 2)))
	f, _ := parsers.Parse(data)
	text, ok := f.Section(".text")
	if !ok {
		t.Fatal("no .text")
	}
	rs := ExecRanges(f)
	if len(rs) != 1 || rs[0].Offset != text.Offset || rs[0].Length != text.Size {
		t.Fatalf("ranges %+v, want .text at %#x+%d alone", rs, text.Offset, text.Size)
	}
	dup := *f
	for range 3 {
		dup.Sections = append(dup.Sections, text)
	}
	if rs := ExecRanges(&dup); len(rs) != 1 {
		t.Errorf("a section listed four times gives %d ranges", len(rs))
	}
	many := *f
	many.Sections = nil
	for range 100_000 {
		many.Sections = append(many.Sections, text)
	}
	if rs := ExecRanges(&many); len(rs) != 1 {
		t.Errorf("100,000 copies of one section give %d ranges", len(rs))
	}
	if rs := ExecRanges(nil); rs != nil {
		t.Errorf("nil file: %+v", rs)
	}
}
