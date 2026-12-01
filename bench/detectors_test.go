package bench

import (
	"context"
	"encoding/binary"
	"hash/crc32"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"

	"staticbench/internal/code/boiler"
	"staticbench/internal/code/cryptoconst"
	"staticbench/internal/code/funcmap"
	"staticbench/internal/code/region"
	"staticbench/internal/code/stackstr"
	"staticbench/internal/code/xref"
	"staticbench/internal/parsers"
	"staticbench/internal/parsers/obj"
	"staticbench/internal/tui"
	"staticbench/testdata/gen"
)

// detectBudget is "Region classifier and quick detectors, 2 MB PE":
// background work after
// the xref scan, like the scan's own 150 ms.
const detectBudget = 100 * time.Millisecond

// detectPE is a 2 MB PE32+ x64 shaped for the detectors: a 1.5 MiB .text
// of compiler-shaped code with a stack string every 4 KiB, an .rdata of
// text with an AES S-box and a CRC32 table, and 256 KiB of random bytes
// as a packed section.
func detectPE(tb testing.TB) ([]byte, *obj.File) {
	tb.Helper()
	text := gen.CodeX64(3<<19, 5)
	stack := []byte{0xc7, 0x44, 0x24, 0x20, 'c', 'm', 'd', '.', 0xc7, 0x44, 0x24, 0x24, 'e', 'x', 'e', 0, 0xc7, 0x44, 0x24, 0x28, 'a', 'b', 'c', 'd'}
	for off := 0; off+len(stack) < len(text); off += 4096 {
		copy(text[off+64:], stack)
	}
	rdata := make([]byte, 192<<10)
	for i := 0; i < len(rdata); i += 64 {
		copy(rdata[i:], "Software\\Microsoft\\Windows\\CurrentVersion\\Run\\Updater %s %d\x00")
	}
	sb := cryptoconst.AESSbox()
	copy(rdata[4096:], sb[:])
	for i, v := range crc32.MakeTable(crc32.IEEE) {
		binary.LittleEndian.PutUint32(rdata[8192+4*i:], v)
	}
	var fns []gen.Func
	for off := uint32(0); off+4096 <= uint32(len(text)); off += 4096 {
		fns = append(fns, gen.Func{Off: off, Size: 4096})
	}
	data := gen.PE(gen.PE64, gen.Section(".text", text), gen.Section(".rdata", rdata),
		gen.Section(".ndata", gen.Random(256<<10, 3)), gen.Functions(fns...))
	f, err := parsers.Parse(data)
	if err != nil {
		tb.Fatal(err)
	}
	return data, f
}

// TestBudgetDetectors2MBPE runs everything the regions and detectors jobs
// do over the 2 MB PE: the region classifier, stack strings, crypto
// constants (linked through the xrefs) and boilerplate.
func TestBudgetDetectors2MBPE(t *testing.T) {
	budgetTest(t)
	data, f := detectPE(t)
	m, err := funcmap.Build(context.Background(), data, f)
	if err != nil {
		t.Fatal(err)
	}
	x, err := xref.Scan(data, f, m)
	if err != nil {
		t.Fatal(err)
	}
	rm := region.Classify(data, f)
	ss := stackstr.Find(data, f, m)
	cc := cryptoconst.Find(data, f, m, x)
	if len(data) < 2<<20-1<<16 || len(ss.Strings) < 300 || len(cc.Hits) < 2 || rm.Counts()[region.Code] < 1<<20 {
		t.Fatalf("%d bytes, %d stack strings, %d constants, %s", len(data), len(ss.Strings), len(cc.Hits), rm.Summary())
	}
	t.Logf("2 MB PE: %s; %d stack strings; %d constants", rm.Summary(), len(ss.Strings), len(cc.Hits))
	assertBudget(t, "Region classifier and quick detectors, 2 MB PE", p95(t, 20, func() error {
		_ = region.Classify(data, f)
		_ = stackstr.Find(data, f, m)
		_ = cryptoconst.Find(data, f, m, x)
		_ = boiler.Classify(data, f, m, nil)
		return nil
	}), detectBudget)
}

func BenchmarkRegionClassify2MBPE(b *testing.B) {
	data, f := detectPE(b)
	b.ReportAllocs()
	for b.Loop() {
		_ = region.Classify(data, f)
	}
}

func BenchmarkDetectors2MBPE(b *testing.B) {
	data, f := detectPE(b)
	m, _ := funcmap.Build(context.Background(), data, f)
	x, _ := xref.Scan(data, f, m)
	b.ReportAllocs()
	for b.Loop() {
		_ = stackstr.Find(data, f, m)
		_ = cryptoconst.Find(data, f, m, x)
	}
}

// detectApp opens the 2 MB PE with the real engines and lets every job,
// the regions and detectors jobs included, land; Hex shows the Map column.
func detectApp(tb testing.TB) *tui.Session {
	tb.Helper()
	data, _ := detectPE(tb)
	p := filepath.Join(tb.TempDir(), "detect.exe")
	if err := os.WriteFile(p, data, 0o600); err != nil {
		tb.Fatal(err)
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
	s.App.Run("jump.to", tui.Args{HasOffset: true, Offset: 0x400})
	s.App.Run("panel.focus", tui.Args{Panel: tui.PanelCenter})
	if v := s.App.View(); !strings.Contains(ansi.Strip(v.Content), "▒▒") {
		tb.Fatalf("no Map column:\n%s", ansi.Strip(v.Content))
	}
	return s
}

// TestBudgetHexMapKeystrokes: with the Map column drawn, j and PgDn in
// Hex stay inside a keystroke (the strip is cached; only the cursor and
// viewport marks move).
func TestBudgetHexMapKeystrokes(t *testing.T) {
	budgetTest(t)
	s := detectApp(t)
	step := func(k tea.KeyPressMsg) func() error {
		return func() error { s.App.Update(k); _ = s.App.View(); return nil }
	}
	assertBudget(t, "KeystrokeHexMap (j)", p95(t, 500, step(keyDown)), keystrokeBudget)
	assertBudget(t, "KeystrokeHexMap (PgDn)", p95(t, 500, step(keyPgDown)), keystrokeBudget)
}
