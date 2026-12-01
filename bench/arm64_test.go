package bench

import (
	"context"
	"encoding/binary"
	"hash/crc32"
	"testing"

	"staticbench/internal/code/boiler"
	"staticbench/internal/code/cryptoconst"
	"staticbench/internal/code/funcmap"
	"staticbench/internal/code/region"
	"staticbench/internal/code/stackstr"
	"staticbench/internal/code/xref"
	"staticbench/internal/disasm"
	"staticbench/internal/parsers"
	"staticbench/internal/parsers/obj"
	"staticbench/testdata/gen"
)

// armELF is a 2 MB AArch64 ELF64 shaped for the ARM64 xref pass and the ARM64
// detectors: a 1.5 MiB .text of 24,576 64-byte blocks, each an adrp/add
// of one of 4,096 strings, a bl to one of four PLT stubs and an adrp/ldr
// of a global, then compiler-shaped filler (gen.CodeARM64, whose own
// adrp/add pairs land in .text: the scanner's real-world noise); every
// 64th block also builds a movz/movk ror13 hash and a two-store stack
// string off sp. A .rodata of the strings, a CRC32 table and a
// 4,096-entry string table; .eh_frame for every 4 KiB. The layout comes
// from a first build.
func armELF(tb testing.TB) ([]byte, *obj.File) {
	tb.Helper()
	const textSize, blocks = 3 << 19, (3 << 19) / 64
	le := binary.LittleEndian
	w := func(b []byte, at int, ws ...uint32) {
		for i, v := range ws {
			le.PutUint32(b[at+4*i:], v)
		}
	}
	filler := gen.CodeARM64(textSize, 11)
	rodata := make([]byte, 448<<10)
	for i := range 4096 {
		copy(rodata[64*i:], "arm64 string number ")
		rodata[64*i+20] = byte('a' + i%26)
	}
	for i, v := range crc32.MakeTable(crc32.IEEE) {
		le.PutUint32(rodata[256<<10+4*i:], v)
	}
	var fns []gen.Func
	for off := uint32(0); off+4096 <= textSize; off += 4096 {
		fns = append(fns, gen.Func{Off: off, Size: 4096})
	}
	build := func(text []byte) ([]byte, gen.Layout) {
		var lay gen.Layout
		d := gen.ELF(gen.ELF64, gen.AArch64, gen.Section(".text", text), gen.Section(".rodata", rodata),
			gen.Functions(fns...), gen.PLT("dlopen", "dlsym", "mprotect", "connect"), gen.Record(&lay))
		return d, lay
	}
	first, lay := build(make([]byte, textSize))
	sec := func(n string) gen.SectionInfo { s, _ := lay.Section(n); return s }
	textVA, roVA, pltVA := sec(".text").Addr, sec(".rodata").Addr, sec(".plt").Addr
	tab := 320 << 10
	for i := range 4096 {
		le.PutUint64(rodata[tab+8*i:], roVA+uint64(64*i)) //nolint:gosec // small
	}
	text := filler
	page := func(pc, to uint64) uint32 {
		d := int64(to&^0xfff) - int64(pc&^0xfff) //nolint:gosec // small
		imm := uint32(d>>12) & 0x1fffff          //nolint:gosec // 21 bits
		return 0x90000000 | (imm&3)<<29 | (imm>>2)<<5
	}
	for b := range blocks {
		o := 64 * b
		pc := textVA + uint64(o) //nolint:gosec // small
		str := roVA + uint64(64*(b%4096))
		stub := pltVA + 32 + 16*uint64(b%4)
		bl := 0x94000000 | uint32((int64(stub)-int64(pc+8))>>2)&0x3ffffff //nolint:gosec // 26 bits
		g := roVA + uint64(tab)                                           // the string table's first entry
		w(text, o,
			page(pc, str), 0x91000000|uint32(str&0xfff)<<10, // adrp x0 / add x0, x0, #lo
			bl,
			page(pc+12, g)|8, 0xb9400109|uint32(g&0xfff)>>2<<10, // adrp x8 / ldr w9, [x8, #lo]
		)
		if b%64 == 0 { // every 4 KiB, as detectPE: a hash and a stack string
			w(text, o+20,
				0x5289d1cb, 0x72bd81cb, // movz/movk w11: ror13(LoadLibraryA)
				0x528dac6a, 0x72a5cc8a, 0xb90003ea, // movz/movk w10 "cmd." / str w10, [sp]
				0x528f0caa, 0x72a00caa, 0xb90007ea, // movz/movk w10 "exe\0" / str w10, [sp, #4]
			)
		}
	}
	data, lay2 := build(text)
	if len(data) != len(first) || sec(".text") != func() gen.SectionInfo { s, _ := lay2.Section(".text"); return s }() {
		tb.Fatal("layout moved")
	}
	f, err := parsers.Parse(data)
	if err != nil {
		tb.Fatal(err)
	}
	return data, f
}

// TestBudgetXrefScan2MBARM64 is "All xref scans" on the 2 MB AArch64
// ELF: the ADRP/ADR/LDR-literal pass, BL to the PLT stubs, tables.
func TestBudgetXrefScan2MBARM64(t *testing.T) {
	budgetTest(t)
	data, f := armELF(t)
	m, err := funcmap.Build(context.Background(), data, f)
	if err != nil {
		t.Fatal(err)
	}
	x, err := xref.Scan(data, f, m)
	if err != nil {
		t.Fatal(err)
	}
	blocks := (3 << 19) / 64
	if n := x.Stats.ByKind[xref.KindImport]; n < blocks {
		t.Errorf("%d import references, want at least every block's bl (%d)", n, blocks)
	}
	if n := x.Stats.ByKind[xref.KindPage]; n < 2*blocks {
		t.Errorf("%d page references, want at least two per block (%d)", n, 2*blocks)
	}
	t.Logf("2 MB AArch64 ELF: %s; %d anomalies", x.Summary(), len(x.Anomalies))
	assertBudget(t, "All xref scans, 2 MB AArch64 ELF", p95(t, 20, func() error {
		_, err := xref.Scan(data, f, m)
		return err
	}), xrefBudget)
}

func BenchmarkXrefScan2MBARM64(b *testing.B) {
	data, f := armELF(b)
	m, _ := funcmap.Build(context.Background(), data, f)
	b.ReportAllocs()
	for b.Loop() {
		if _, err := xref.Scan(data, f, m); err != nil {
			b.Fatal(err)
		}
	}
}

// TestBudgetDetectors2MBARM64 is the detectors row on the AArch64 ELF:
// the classifier, ARM64 stack strings, movz/movk constants (and the CRC
// table through the ADRP xrefs) and boilerplate.
func TestBudgetDetectors2MBARM64(t *testing.T) {
	budgetTest(t)
	data, f := armELF(t)
	m, _ := funcmap.Build(context.Background(), data, f)
	x, _ := xref.Scan(data, f, m)
	ss := stackstr.Find(data, f, m)
	cc := cryptoconst.Find(data, f, m, x)
	blocks := (3 << 19) / 64
	if len(ss.Strings) < blocks/64 || len(ss.Strings) >= stackstr.MaxStrings || len(cc.Hits) < 2 {
		t.Fatalf("%d stack strings, %d constants", len(ss.Strings), len(cc.Hits))
	}
	t.Logf("2 MB AArch64 ELF: %d stack strings (%q), %d constants", len(ss.Strings), ss.Strings[0].Text, len(cc.Hits))
	assertBudget(t, "Region classifier and quick detectors, 2 MB AArch64 ELF", p95(t, 20, func() error {
		_ = region.Classify(data, f)
		_ = stackstr.Find(data, f, m)
		_ = cryptoconst.Find(data, f, m, x)
		_ = boiler.Classify(data, f, m, nil)
		return nil
	}), detectBudget)
}

func BenchmarkDetectors2MBARM64(b *testing.B) {
	data, f := armELF(b)
	m, _ := funcmap.Build(context.Background(), data, f)
	x, _ := xref.Scan(data, f, m)
	b.ReportAllocs()
	for b.Loop() {
		_ = stackstr.Find(data, f, m)
		_ = cryptoconst.Find(data, f, m, x)
	}
}

// BenchmarkSweepExtraArches is a raw linear sweep of 64 KiB of random
// bytes per extra decoder (a background job's cost, as
// BenchmarkLinear64K is for x86).
func BenchmarkSweepExtraArches(b *testing.B) {
	data := gen.Random(64<<10, 4)
	for _, arch := range []string{"ppc64", "ppc64le", "riscv64", "s390x"} {
		d, _ := disasm.For(arch)
		b.Run(arch, func(b *testing.B) {
			b.SetBytes(int64(len(data)))
			for b.Loop() {
				_ = disasm.Linear(d, data, nil, 0, int64(len(data)), 0)
			}
		})
	}
}
