package bench

import (
	"context"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"

	"staticbench/internal/disasm"
	"staticbench/internal/tui"
)

// The Dis tab at 160×48 on the 2 MB PE: the whole file
// selected and disassembled (capped at disasm.MaxRange, then MaxLines),
// so the listing is as long as a listing gets. A keystroke draws only the
// visible rows.

var (
	keyGd = []tea.KeyPressMsg{key('g', "g", 0), key('d', "d", 0)}
	keyGG = key('G', "G", 0)
)

// disApp opens the 2 MB PE, selects every byte (v, G), presses g d and
// applies bus messages until the listing lands.
func disApp(tb testing.TB) *tui.Session {
	tb.Helper()
	s, err := tui.OpenSamples(context.Background(), []string{pePath(tb)}, tui.Options{})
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
	s.App.Update(keyV)
	s.App.Update(keyGG)
	for _, k := range keyGd {
		s.App.Update(k)
	}
	pump(func() bool { return s.App.DisView() != nil && s.App.DisView().Listing() != nil }, "the listing")
	if n := len(s.App.DisView().Listing().Lines); n != disasm.MaxLines {
		tb.Fatalf("listing has %d lines, want %d", n, disasm.MaxLines)
	}
	_ = s.App.View()
	return s
}

func TestBudgetDisKeystrokes(t *testing.T) {
	budgetTest(t)
	s := disApp(t)
	step := func(k tea.KeyPressMsg) func() error {
		return func() error { s.App.Update(k); _ = s.App.View(); return nil }
	}
	assertBudget(t, "KeystrokeDis (j)", p95(t, 500, step(keyDown)), keystrokeBudget)
	assertBudget(t, "KeystrokeDis (PgDn)", p95(t, 500, step(keyPgDown)), keystrokeBudget)
}

func BenchmarkDisKeystroke(b *testing.B) {
	s := disApp(b)
	b.ReportAllocs()
	for b.Loop() {
		s.App.Update(keyDown)
		_ = s.App.View()
	}
}
