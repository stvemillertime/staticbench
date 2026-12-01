package bench

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"

	"staticbench/internal/code/funcmap"
	"staticbench/internal/code/rustmeta"
	"staticbench/internal/code/xref"
	"staticbench/internal/parsers"
	"staticbench/internal/parsers/obj"
	"staticbench/internal/tui"
	"staticbench/testdata/gen"
)

// xrefBudget is "All xref scans, 2 MB PE"
// (background).
const xrefBudget = 150 * time.Millisecond

// xrefPE is a 2 MB PE32+ x64 shaped for the xref scanners: a 1 MiB
// .text of 16,384 64-byte blocks, each a lea of a string, a call through
// an IAT slot, a load of a global and a call to an import thunk followed
// by 38 random bytes (the pattern scanner's worst case); a 512 KiB
// .rdata of 4,096 strings, a 4,096-entry string table and a 2,048-entry
// vtable, every pointer relocated; random .data padding to 2 MB; and
// .pdata for every block.
func xrefPE(tb testing.TB) ([]byte, uint64) {
	tb.Helper()
	build := func(slots []uint64) []byte {
		const textSize, rdataSize, blocks = 1 << 20, 512 << 10, 1 << 14
		const base, textRVA, rdataRVA = 0x140000000, 0x1000, 0x1000 + textSize
		text := gen.Random(textSize, 7)
		rdata := gen.Random(rdataSize, 8)
		le := binary.LittleEndian
		va := func(rva int) uint64 { return base + uint64(rva) } //nolint:gosec // small
		strVA := func(i int) uint64 { return va(rdataRVA + 64*(i%4096)) }
		slot := func(i int) uint64 {
			if len(slots) == 0 {
				return va(textRVA)
			}
			return slots[i%len(slots)]
		}
		thunk := textSize - 16
		rel := func(at, next int, to uint64) {
			le.PutUint32(text[at:], uint32(int32(int64(to)-int64(va(textRVA+next))))) //nolint:gosec // within 2 GB
		}
		fns := make([]gen.Func, 0, blocks)
		for b := range blocks - 1 {
			o := 64 * b
			copy(text[o:], []byte{0x48, 0x8d, 0x0d, 0, 0, 0, 0}) // lea rcx, [rip+str]
			rel(o+3, o+7, strVA(b))
			copy(text[o+7:], []byte{0xff, 0x15, 0, 0, 0, 0}) // call [rip+slot]
			rel(o+9, o+13, slot(b))
			copy(text[o+13:], []byte{0x48, 0x8b, 0x05, 0, 0, 0, 0}) // mov rax, [rip+global]
			rel(o+16, o+20, va(rdataRVA+rdataSize-64))
			copy(text[o+20:], []byte{0xe8, 0, 0, 0, 0}) // call thunk
			rel(o+21, o+25, va(textRVA+thunk))
			text[o+25] = 0xc3
			fns = append(fns, gen.Func{Off: uint32(o), Size: 64}) //nolint:gosec // small
		}
		copy(text[thunk:], []byte{0xff, 0x25, 0, 0, 0, 0}) // jmp [rip+GetProcAddress]
		rel(thunk+2, thunk+6, slot(2))
		fns = append(fns, gen.Func{Off: uint32(thunk), Size: 8}) //nolint:gosec // small
		var relocs []uint32
		for i := range 4096 {
			copy(rdata[64*i:], "string number ")
			rdata[64*i+14] = byte('a' + i%26)
			rdata[64*i+15] = 0
		}
		tab := 4096 * 64
		for i := range 4096 {
			le.PutUint64(rdata[tab+8*i:], strVA(i))
			relocs = append(relocs, uint32(rdataRVA+tab+8*i)) //nolint:gosec // small
		}
		vt := tab + 8*4096
		for i := range 2048 {
			le.PutUint64(rdata[vt+8*i:], va(textRVA+64*i))
			relocs = append(relocs, uint32(rdataRVA+vt+8*i)) //nolint:gosec // small
		}
		return gen.SizedPE(2<<20, 9, gen.Section(".text", text), gen.Section(".rdata", rdata), gen.Functions(fns...),
			gen.Imports("KERNEL32.dll", "VirtualAlloc", "ExitProcess", "GetProcAddress", "LoadLibraryA"), gen.Relocs(relocs...))
	}
	first := build(nil)
	f, err := parsers.Parse(first)
	if err != nil {
		tb.Fatal(err)
	}
	var slots []uint64
	for _, s := range f.Symbols {
		if s.Kind == obj.SymImport {
			slots = append(slots, s.Addr)
		}
	}
	if len(slots) != 4 {
		tb.Fatalf("%d import slots", len(slots))
	}
	data := build(slots)
	if len(data) != len(first) {
		tb.Fatalf("layout moved: %d vs %d bytes", len(data), len(first))
	}
	return data, slots[0]
}

func scannedXrefPE(tb testing.TB) ([]byte, *obj.File, *xref.Index, uint64) {
	tb.Helper()
	data, slot := xrefPE(tb)
	f, err := parsers.Parse(data)
	if err != nil {
		tb.Fatal(err)
	}
	m, err := funcmap.Build(context.Background(), data, f)
	if err != nil {
		tb.Fatal(err)
	}
	x, err := xref.Scan(data, f, m)
	if err != nil {
		tb.Fatal(err)
	}
	return data, f, x, slot
}

func TestBudgetXrefScan2MBPE(t *testing.T) {
	budgetTest(t)
	data, f, x, slot := scannedXrefPE(t)
	m, _ := funcmap.Build(context.Background(), data, f)
	if n := len(x.To(slot, slot+1)); n != 4096 {
		t.Errorf("VirtualAlloc has %d callers, want 4096", n)
	}
	if n := x.Stats.ByKind[xref.KindImport]; n != 2*16383+1 {
		t.Errorf("%d import references, want every block's two and the thunk's", n)
	}
	if len(x.Tables) < 2 || x.Stats.Relocs != 6144 {
		t.Errorf("%d tables, %d relocations", len(x.Tables), x.Stats.Relocs)
	}
	t.Logf("2 MB PE: %s; %d anomalies", x.Summary(), len(x.Anomalies))
	assertBudget(t, "All xref scans, 2 MB PE", p95(t, 20, func() error {
		_, err := xref.Scan(data, f, m)
		return err
	}), xrefBudget)
}

func BenchmarkXrefScan2MBPE(b *testing.B) {
	data, f, _, _ := scannedXrefPE(b)
	m, _ := funcmap.Build(context.Background(), data, f)
	b.ReportAllocs()
	for b.Loop() {
		if _, err := xref.Scan(data, f, m); err != nil {
			b.Fatal(err)
		}
	}
}

// xrefPE32NoReloc is a 2 MB PE32 x86 with no .reloc:
// a 1 MiB .text of 16,384 64-byte blocks, each a push of
// a string, a mov ecx of another string and a call [slot], followed by
// random bytes (every push imm32 / mov r32, imm32 among them is checked
// against the string probe); a 512 KiB .rdata of 4,096 strings; random
// .data padding to 2 MB.
func xrefPE32NoReloc(tb testing.TB) ([]byte, uint64) {
	tb.Helper()
	build := func(slot uint32) []byte {
		const textSize, rdataSize, blocks = 1 << 20, 512 << 10, 1 << 14
		const base, rdataRVA = 0x400000, 0x1000 + textSize
		text := gen.Random(textSize, 17)
		rdata := gen.Random(rdataSize, 18)
		le := binary.LittleEndian
		strVA := func(i int) uint32 { return uint32(base + rdataRVA + 64*(i%4096)) } //nolint:gosec // small
		for i := range 4096 {
			copy(rdata[64*i:], "string number ")
			rdata[64*i+14] = byte('a' + i%26)
			rdata[64*i+15] = 0
			if i > 0 {
				rdata[64*i-1] = 0
			}
		}
		for b := range blocks {
			o := 64 * b
			text[o] = 0x68 // push offset str
			le.PutUint32(text[o+1:], strVA(b))
			text[o+5] = 0xb9 // mov ecx, offset str
			le.PutUint32(text[o+6:], strVA(b+1))
			copy(text[o+10:], []byte{0xff, 0x15}) // call [slot]
			le.PutUint32(text[o+12:], slot)
			text[o+16] = 0xc3
		}
		return gen.SizedPE(2<<20, 19, gen.PE32, gen.Section(".text", text), gen.Section(".rdata", rdata),
			gen.Imports("KERNEL32.dll", "VirtualAlloc", "ExitProcess"))
	}
	first := build(0)
	f, err := parsers.Parse(first)
	if err != nil {
		tb.Fatal(err)
	}
	var slot uint64
	for _, s := range f.Symbols {
		if s.Kind == obj.SymImport {
			slot = s.Addr
			break
		}
	}
	if slot == 0 {
		tb.Fatal("no import slot")
	}
	data := build(uint32(slot)) //nolint:gosec // PE32 VA
	if len(data) != len(first) {
		tb.Fatalf("layout moved: %d vs %d bytes", len(data), len(first))
	}
	return data, slot
}

func TestBudgetXrefScan2MBPE32NoReloc(t *testing.T) {
	budgetTest(t)
	data, _ := xrefPE32NoReloc(t)
	f, err := parsers.Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	m, err := funcmap.Build(context.Background(), data, f)
	if err != nil {
		t.Fatal(err)
	}
	x, err := xref.Scan(data, f, m)
	if err != nil {
		t.Fatal(err)
	}
	if x.Stats.Relocs != 0 {
		t.Fatalf("%d relocations", x.Stats.Relocs)
	}
	strs := 0
	for _, r := range x.Refs {
		if o, ok := x.ObjAt(r.To); ok && o.Kind == xref.TString && r.InCode && (r.Op == xref.OpPush || r.Op == xref.OpImm) {
			strs++
		}
	}
	if strs < 2*16384 {
		t.Errorf("%d string immediates, want at least every block's two", strs)
	}
	t.Logf("2 MB PE32, no .reloc: %s; %d string immediates", x.Summary(), strs)
	assertBudget(t, "All xref scans, 2 MB PE32 without .reloc", p95(t, 20, func() error {
		_, err := xref.Scan(data, f, m)
		return err
	}), xrefBudget)
}

func BenchmarkXrefScan2MBPE32NoReloc(b *testing.B) {
	data, _ := xrefPE32NoReloc(b)
	f, err := parsers.Parse(data)
	if err != nil {
		b.Fatal(err)
	}
	m, _ := funcmap.Build(context.Background(), data, f)
	b.ReportAllocs()
	for b.Loop() {
		if _, err := xref.Scan(data, f, m); err != nil {
			b.Fatal(err)
		}
	}
}

// xrefApp opens the xref PE, lets the funcmap and xrefs jobs land, and
// lists the 4,096 references to VirtualAlloc's IAT slot in the Inspector
// (500 rows, the rest counted).
func xrefApp(tb testing.TB) *tui.Session {
	tb.Helper()
	data, f, _, slot := scannedXrefPE(tb)
	p := filepath.Join(tb.TempDir(), "xrefs.exe")
	if err := os.WriteFile(p, data, 0o600); err != nil {
		tb.Fatal(err)
	}
	off, ok := f.Space().VAToOffset(slot)
	if !ok {
		tb.Fatal("slot not in file")
	}
	s, err := tui.OpenSamples(context.Background(), []string{p}, tui.Options{})
	if err != nil {
		tb.Fatal(err)
	}
	tb.Cleanup(func() { _ = s.Close() })
	ch := make(chan tea.Msg, 1024)
	s.Bus.Attach(chanSender(ch))
	s.App.Update(tea.WindowSizeMsg{Width: 160, Height: 48})
	deadline := time.After(time.Minute)
	for !s.App.Settled() {
		select {
		case m := <-ch:
			s.App.Update(m)
		case <-deadline:
			tb.Fatal("the open did not settle in a minute")
		}
	}
	s.App.Run("jump.to", tui.Args{HasOffset: true, Offset: off})
	// g x builds the list and the Xrefs view's rows (500 instructions
	// decoded) on the UI goroutine, once: it is a keystroke too.
	start := time.Now()
	s.App.Run("xref.list", tui.Args{Panel: tui.PanelCenter})
	_ = s.App.View()
	tb.Logf("xref.list and the first frame of the Xrefs view: %v", time.Since(start))
	if s.App.Focus() != tui.PanelCenter || !strings.Contains(s.App.Status(), "4096 xrefs") {
		tb.Fatalf("xref.list did not list: %q", s.App.Status())
	}
	return s
}

func TestBudgetXrefPanelKeystrokes(t *testing.T) {
	budgetTest(t)
	s := xrefApp(t)
	step := func(k tea.KeyPressMsg) func() error {
		return func() error { s.App.Update(k); _ = s.App.View(); return nil }
	}
	// The Xrefs view, where g x puts the keys.
	assertBudget(t, "KeystrokeXrefView (j)", p95(t, 500, step(keyDown)), keystrokeBudget)
	assertBudget(t, "KeystrokeXrefView (PgDn)", p95(t, 500, step(keyPgDown)), keystrokeBudget)
	// The Inspector's section lists the same rows.
	s.App.Run("panel.focus", tui.Args{Panel: tui.PanelInspector})
	if s.App.Focus() != tui.PanelInspector {
		t.Fatalf("focus %s", s.App.Focus())
	}
	assertBudget(t, "KeystrokeXrefPanel (j)", p95(t, 500, step(keyDown)), keystrokeBudget)
	assertBudget(t, "KeystrokeXrefPanel (PgDn)", p95(t, 500, step(keyPgDown)), keystrokeBudget)
}

func BenchmarkXrefPanelKeystroke(b *testing.B) {
	s := xrefApp(b)
	b.ReportAllocs()
	for b.Loop() {
		s.App.Update(keyDown)
		_ = s.App.View()
	}
}

// rustPE is a 2 MB stripped Rust PE32+ x64 for the crate labeller: a
// 1 MiB .text of 16,384 64-byte functions (with .pdata), each loading a
// panic Location; .rdata holding 4,096 cargo-registry paths over 64
// crates and their 4,096 Locations; random padding to 2 MB.
func rustPE(tb testing.TB) []byte {
	tb.Helper()
	const textSize, blocks, nloc = 1 << 20, 1 << 14, 4096
	const base, textRVA, rdataRVA = 0x140000000, 0x1000, 0x1000 + textSize
	le := binary.LittleEndian
	var strs []byte
	strAt := make([]int, nloc)
	for i := range nloc {
		strAt[i] = len(strs)
		strs = append(strs, fmt.Sprintf("/home/u/.cargo/registry/src/index.crates.io-1949cf8c6b5b557f/crate%d-1.0.%d/src/m%d.rs\x00", i%64, i%7, i)...)
	}
	strs = append(strs, make([]byte, (8-len(strs)%8)%8)...)
	locAt := len(strs)
	rdata := slices.Concat(strs, make([]byte, 24*nloc))
	for i := range nloc {
		l := rdata[locAt+24*i:]
		le.PutUint64(l, base+rdataRVA+uint64(strAt[i]))                   //nolint:gosec // small
		le.PutUint64(l[8:], uint64(bytes.IndexByte(rdata[strAt[i]:], 0))) //nolint:gosec // small
		le.PutUint32(l[16:], uint32(i+1))                                 //nolint:gosec // small
		le.PutUint32(l[20:], 9)
	}
	text := gen.Code(textSize, 5)
	fns := make([]gen.Func, 0, blocks)
	for b := range blocks {
		o := 64 * b
		copy(text[o:], []byte{0x48, 0x8d, 0x15, 0, 0, 0, 0})                       // lea rdx, [rip+loc]
		to := base + rdataRVA + uint64(locAt+24*(b%nloc))                          //nolint:gosec // small
		le.PutUint32(text[o+3:], uint32(int32(int64(to)-int64(base+textRVA+o+7)))) //nolint:gosec // within 2 GB
		text[o+7] = 0xc3
		fns = append(fns, gen.Func{Off: uint32(o), Size: 64}) //nolint:gosec // small
	}
	return gen.SizedPE(2<<20, 11, gen.Section(".text", text), gen.Section(".rdata", rdata), gen.Functions(fns...))
}

// TestBudgetXrefScanRust2MBPE: the xrefs job on a Rust binary is the
// scan plus the crate labeller, together under the xref budget.
func TestBudgetXrefScanRust2MBPE(t *testing.T) {
	budgetTest(t)
	data := rustPE(t)
	if len(data) != 2<<20 {
		t.Fatalf("fixture is %d bytes", len(data))
	}
	f, err := parsers.Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	m, err := funcmap.Build(context.Background(), data, f)
	if err != nil {
		t.Fatal(err)
	}
	run := func() (*rustmeta.Result, error) {
		x, err := xref.Scan(data, f, m)
		if err != nil {
			return nil, err
		}
		return rustmeta.Label(data, f, m, x), nil
	}
	r, err := run()
	if err != nil || r == nil {
		t.Fatalf("label: %v", err)
	}
	if len(r.Locations) != 4096 || r.Info.FromPanics != 1<<14 || len(r.Info.Crates) != 64 {
		t.Fatalf("%d locations, %d labelled, %d crates", len(r.Locations), r.Info.FromPanics, len(r.Info.Crates))
	}
	assertBudget(t, "All xref scans + Rust crates, 2 MB PE", p95(t, 20, func() error {
		_, err := run()
		return err
	}), xrefBudget)
}

func BenchmarkRustLabel2MBPE(b *testing.B) {
	data := rustPE(b)
	f, _ := parsers.Parse(data)
	m, _ := funcmap.Build(context.Background(), data, f)
	x, _ := xref.Scan(data, f, m)
	b.ReportAllocs()
	for b.Loop() {
		if rustmeta.Label(data, f, m, x) == nil {
			b.Fatal("not Rust")
		}
	}
}
