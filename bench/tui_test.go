package bench

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"

	"staticbench/internal/tui"
	"staticbench/testdata/gen"
)

// The interactive budgets.
const (
	openBudget      = 150 * time.Millisecond
	keystrokeBudget = 16 * time.Millisecond
)

// pePath writes the generated 2 MB PE once per test binary run.
func pePath(tb testing.TB) string {
	tb.Helper()
	p := filepath.Join(tb.TempDir(), "sample.dll")
	if err := os.WriteFile(p, gen.SizedPE(2<<20, 1), 0o600); err != nil {
		tb.Fatal(err)
	}
	return p
}

type chanSender chan tea.Msg

func (c chanSender) Send(m tea.Msg) { c <- m }

var errNoPaint = errors.New("the open settled without a frame showing hex and string rows")

// openToFirstPaint is the 150 ms path: open (mmap, sync sha256, sniff),
// build the App, start the jobs, then apply bus messages and render until a
// frame shows at least one hex row and one string row, at 98×22. The
// program loop is replaced by Update/View calls on this goroutine, which is
// what tea.Program does minus the terminal write. Strings arrive from the
// engines' strings slot (strx without engines) into the Evidence panel's
// STRINGS section.
func openToFirstPaint(ctx context.Context, path string) (*tui.Session, error) {
	return openToFirstPaintWith(ctx, path, tui.Options{})
}

func openToFirstPaintWith(ctx context.Context, path string, opts tui.Options) (*tui.Session, error) {
	s, err := tui.OpenSample(ctx, path, opts)
	if err != nil {
		return nil, err
	}
	ch := make(chan tea.Msg, 1024)
	s.Bus.Attach(chanSender(ch))
	s.App.Update(tea.WindowSizeMsg{Width: 98, Height: 22})
	for {
		_ = s.App.View()
		if h, n := s.App.DrawnRows(); h > 0 && n > 0 {
			return s, nil
		}
		if s.App.Settled() {
			_ = s.Close()
			return nil, errNoPaint
		}
		s.App.Update(<-ch)
	}
}

func BenchmarkOpen2MBPE(b *testing.B) {
	path := pePath(b)
	ctx := context.Background()
	for b.Loop() {
		s, err := openToFirstPaint(ctx, path)
		if err != nil {
			b.Fatal(err)
		}
		b.StopTimer()
		_ = s.Close()
		b.StartTimer()
	}
}

func TestBudgetOpen2MBPE(t *testing.T) {
	budgetTest(t)
	path := pePath(t)
	ctx := context.Background()
	got := p95(t, 40, func() error {
		s, err := openToFirstPaint(ctx, path)
		if err != nil {
			return err
		}
		return s.Close()
	})
	assertBudget(t, "Open2MBPE", got, openBudget)
}

// openedApp is a 2 MB PE fully loaded (all strings, digests) at 160×48, the
// larger golden size, so keystrokes redraw the most rows.
func openedApp(tb testing.TB) *tui.Session {
	tb.Helper()
	return openedAppAt(tb, pePath(tb), tui.Options{})
}

// openedAppAt opens path and applies bus messages until everything the
// open started has landed (engines, prevalence, chaff, digests,
// structure).
func openedAppAt(tb testing.TB, path string, opts tui.Options) *tui.Session {
	tb.Helper()
	return openedAppsAt(tb, []string{path}, opts)
}

// openedAppsAt is openedAppAt with one sample tab per path.
func openedAppsAt(tb testing.TB, paths []string, opts tui.Options) *tui.Session {
	tb.Helper()
	s, err := tui.OpenSamples(context.Background(), paths, opts)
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
	_ = s.App.View()
	return s
}

func key(code rune, text string, mod tea.KeyMod) tea.KeyPressMsg {
	return tea.KeyPressMsg{Code: code, Text: text, Mod: mod}
}

var (
	keyDown      = key('j', "j", 0)
	keyPgDown    = key(tea.KeyPgDown, "", 0)
	keyShiftDown = key(tea.KeyDown, "", tea.ModShift)
	keyHome      = key(tea.KeyHome, "", 0)
	keyV         = key('v', "v", 0)
)

// keystroke applies one key and draws the frame, the 16 ms path. Near the
// end of the file it goes home first (untimed in effect: Home is as cheap).
func keystroke(s *tui.Session, k tea.KeyPressMsg) {
	if s.App.Hex().Cursor() > len(s.Buffer.Data)-4096 {
		s.App.Update(keyHome)
	}
	s.App.Update(k)
	_ = s.App.View()
}

func benchKey(b *testing.B, k tea.KeyPressMsg, setup ...tea.KeyPressMsg) {
	s := openedApp(b)
	for _, m := range setup {
		s.App.Update(m)
	}
	b.ReportAllocs()
	for b.Loop() {
		keystroke(s, k)
	}
}

func BenchmarkKeystrokeScroll(b *testing.B) { benchKey(b, keyDown) }
func BenchmarkKeystrokePage(b *testing.B)   { benchKey(b, keyPgDown) }
func BenchmarkKeystrokeSelect(b *testing.B) { benchKey(b, keyShiftDown, keyV) }

func budgetKey(t *testing.T, name string, k tea.KeyPressMsg, setup ...tea.KeyPressMsg) {
	budgetTest(t)
	s := openedApp(t)
	for _, m := range setup {
		s.App.Update(m)
	}
	got := p95(t, 500, func() error { keystroke(s, k); return nil })
	assertBudget(t, name, got, keystrokeBudget)
}

func TestBudgetKeystrokeScroll(t *testing.T) { budgetKey(t, "KeystrokeScroll", keyDown) }
func TestBudgetKeystrokePage(t *testing.T)   { budgetKey(t, "KeystrokePage", keyPgDown) }
func TestBudgetKeystrokeSelect(t *testing.T) { budgetKey(t, "KeystrokeSelect", keyShiftDown, keyV) }
