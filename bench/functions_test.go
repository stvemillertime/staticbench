package bench

import (
	"context"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"

	"staticbench/internal/code"
	"staticbench/internal/code/descent"
	"staticbench/internal/code/funcmap"
	"staticbench/internal/disasm"
	"staticbench/internal/parsers"
	"staticbench/internal/tui"
	"staticbench/testdata/gen"
)

// descentBudget is "Recursive descent of one function, cold"
// (interactive).
const descentBudget = 20 * time.Millisecond

// bigFunc makes one function far larger than a typical one: 2,000 runs
// of test / jz over the next run / add / call (an outside callee) / lea
// (rip- or abs-relative), ending in ret: 2,000 conditional branches and
// 4,000 basic blocks in 42 KB, 10,001 instructions on x64. On x86 (abs32
// lea and a nop, behind a push-ebp prologue) it is 12,003.
func bigFunc(wide bool) []byte {
	const blocks = 2000
	var b []byte
	if !wide {
		b = append(b, 0x55, 0x8b, 0xec) // push ebp; mov ebp, esp
	}
	for i := range blocks {
		start := len(b)
		b = append(b, 0x85, 0xc0) // test eax, eax
		b = append(b, 0x74, 0)    // jz over the next block (patched)
		jz := len(b) - 1
		b = append(b, 0x05, 0x11, 0x11, 0x11, 0x11) // add eax, 0x11111111
		b = append(b, 0xe8)                         // call rel32: to before the function
		b = binary.LittleEndian.AppendUint32(b, uint32(-(len(b) + 4 + 0x100)))
		if wide {
			b = append(b, 0x48, 0x8d, 0x05, 0x10, 0x00, 0x00, 0x00) // lea rax, [rip+0x10]
		} else {
			b = append(b, 0x8d, 0x05, 0x00, 0x30, 0x40, 0x00, 0x90) // lea eax, [0x403000]; nop
		}
		if i < blocks-2 {
			b[jz] = byte(2*(len(b)-start) - (jz + 1 - start)) // to the block after next
		} else {
			b[jz] = byte(len(b) - (jz + 1)) // the last two: to the end of this block
		}
	}
	b = append(b, 0xc3) // ret
	return b
}

// descentInput parses data and builds its map, as the TUI's descent job
// gets them.
func descentInput(tb testing.TB, data []byte) (descent.Input, uint64) {
	tb.Helper()
	f, err := parsers.Parse(data)
	if err != nil {
		tb.Fatal(err)
	}
	var m *code.Model
	if m, err = funcmap.Build(context.Background(), data, f); err != nil {
		tb.Fatal(err)
	}
	s, _ := f.Section(".text")
	d, sp, err := disasm.ForFile(f, s.Offset)
	if err != nil {
		tb.Fatal(err)
	}
	return descent.Input{Data: data, File: f, Space: sp, Dec: d, Model: m}, s.Addr
}

func bigFuncPE(wide bool) []byte {
	text := append(make([]byte, 0x100), bigFunc(wide)...) // the callee's padding first
	for i := range 0x100 {
		text[i] = 0xcc
	}
	text[0xff] = 0xc3
	if wide {
		n := uint32(len(text) - 0x100) //nolint:gosec // 42 KB
		return gen.PE(gen.PE64, gen.Section(".text", text), gen.Functions(gen.Func{Off: 0x100, Size: n}))
	}
	return gen.PE(gen.PE32, gen.X86, gen.Section(".text", text))
}

func TestBudgetDescent(t *testing.T) {
	budgetTest(t)
	for _, c := range []struct {
		name  string
		wide  bool
		hit   uint64 // .text offset
		insts int
	}{
		{"recursive descent of one function, cold (x64 .pdata, 10k insts)", true, 0x100 + 0x5000, 10001},
		{"recursive descent of one function, cold (x86 walk-back from 40 KB in, 12k insts)", false, 0x100 + 0xa000, 12003},
	} {
		in, text := descentInput(t, bigFuncPE(c.wide))
		r, err := descent.Containing(context.Background(), in, text+c.hit)
		if err != nil {
			t.Fatal(err)
		}
		g := r.Graph
		if g.Func.Start != text+0x100 || g.Insts != c.insts || len(g.Blocks) != 4000 || g.Capped {
			t.Fatalf("%s: [%#x,%#x) %d insts, %d blocks (%s)", c.name, g.Func.Start-text, g.Func.End-text, g.Insts, len(g.Blocks), r.Note)
		}
		t.Logf("%s: %d blocks, %d edges, %s", c.name, len(g.Blocks), len(g.Edges), r.Note)
		assertBudget(t, c.name, p95(t, 50, func() error {
			_, err := descent.Containing(context.Background(), in, text+c.hit)
			return err
		}), descentBudget)
	}
}

func BenchmarkDescentX64(b *testing.B) {
	in, text := descentInput(b, bigFuncPE(true))
	b.ReportAllocs()
	for b.Loop() {
		if _, err := descent.Containing(context.Background(), in, text+0x5100); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkDescentWalkBackX86(b *testing.B) {
	in, text := descentInput(b, bigFuncPE(false))
	b.ReportAllocs()
	for b.Loop() {
		if _, err := descent.Containing(context.Background(), in, text+0xa100); err != nil {
			b.Fatal(err)
		}
	}
}

// fnApp opens the big x64 function's PE, puts the hex cursor in it and
// runs dis.func, applying bus messages until the function view lands.
func fnApp(tb testing.TB) *tui.Session {
	tb.Helper()
	p := filepath.Join(tb.TempDir(), "bigfunc.dll")
	data := bigFuncPE(true)
	if err := os.WriteFile(p, data, 0o600); err != nil {
		tb.Fatal(err)
	}
	f, err := parsers.Parse(data)
	if err != nil {
		tb.Fatal(err)
	}
	s0, _ := f.Section(".text")
	s, err := tui.OpenSamples(context.Background(), []string{p}, tui.Options{})
	if err != nil {
		tb.Fatal(err)
	}
	tb.Cleanup(func() { _ = s.Close() })
	ch := make(chan tea.Msg, 1024)
	s.Bus.Attach(chanSender(ch))
	s.App.Update(tea.WindowSizeMsg{Width: 160, Height: 48})
	pump := func(done func() bool, what string) {
		deadline := time.After(time.Minute)
		for !done() {
			select {
			case m := <-ch:
				s.App.Update(m)
			case <-deadline:
				tb.Fatalf("%s did not land in a minute", what)
			}
		}
	}
	pump(s.App.Settled, "the open")
	s.App.Run("jump.to", tui.Args{HasOffset: true, Offset: s0.Offset + 0x100 + 0x5000})
	s.App.Run("dis.func", tui.Args{Panel: tui.PanelCenter})
	pump(func() bool { return s.App.DisView() != nil && s.App.DisView().Function() != nil }, "the function")
	if n := s.App.DisView().Function().Insts; n != 10001 {
		tb.Fatalf("function has %d instructions", n)
	}
	_ = s.App.View()
	return s
}

func TestBudgetFunctionKeystrokes(t *testing.T) {
	budgetTest(t)
	s := fnApp(t)
	step := func(k tea.KeyPressMsg) func() error {
		return func() error { s.App.Update(k); _ = s.App.View(); return nil }
	}
	assertBudget(t, "KeystrokeFunction (j)", p95(t, 500, step(keyDown)), keystrokeBudget)
	assertBudget(t, "KeystrokeFunction (PgDn)", p95(t, 500, step(keyPgDown)), keystrokeBudget)
	assertBudget(t, "KeystrokeFunction (G)", p95(t, 100, step(keyGG)), keystrokeBudget)
}

func BenchmarkFunctionKeystroke(b *testing.B) {
	s := fnApp(b)
	b.ReportAllocs()
	for b.Loop() {
		s.App.Update(keyDown)
		_ = s.App.View()
	}
}
