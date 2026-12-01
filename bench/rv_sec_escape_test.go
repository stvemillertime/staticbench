package bench

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/charmbracelet/x/ansi"

	"staticbench/internal/tui"
	"staticbench/testdata/gen"
)

// The keystroke budget (16 ms) with a sample's hidden characters drawn as
// escapes in every view. The sample is named
// x.exe U+202E exe.txt, so the header, the Inspector and the status line
// draw escapes in every frame; its sections, its 400 imports and 200
// exports each hold ESC, a C1 CSI and a bidi override, so every row of
// Structures does; and its .data holds 2 MB of strings around them.

// hostileHide is what each name is given.
const hostileHide = "\x1b[2J\u009b\u202eexe.txt\u202c\u2066"

func escapePEPath(tb testing.TB) string {
	tb.Helper()
	var opts []gen.Option
	opts = append(opts, gen.PE64, gen.DLL, gen.Seed(23))
	blob := strings.Repeat("plain "+hostileHide+" text\x00", (2<<20)/32)
	opts = append(opts, gen.Section(".d\u202e", []byte(blob)), gen.Section("\x1b]52;c\x07", []byte("x")))
	for d := range 8 {
		var fns []string
		for f := range 50 {
			fns = append(fns, fmt.Sprintf("Fn%d%s%d", f, hostileHide, d))
		}
		opts = append(opts, gen.Imports(fmt.Sprintf("k%d%s.dll", d, hostileHide), fns...))
	}
	var ex []string
	for i := range 200 {
		ex = append(ex, fmt.Sprintf("Ex%03d%s", i, hostileHide))
	}
	opts = append(opts, gen.Exports("e"+hostileHide+".dll", ex...))
	p := filepath.Join(tb.TempDir(), "x.exe\u202eexe.txt")
	if err := os.WriteFile(p, gen.PE(opts...), 0o600); err != nil {
		tb.Fatal(err)
	}
	return p
}

// escapeView opens the hostile PE at 160×48 with the named Analysis view
// in the center.
func escapeView(tb testing.TB, name string) *tui.Session {
	tb.Helper()
	s := openedAppAt(tb, escapePEPath(tb), tui.Options{})
	for i := 1; i <= 11; i++ {
		s.App.Run("view.select", tui.Args{Panel: tui.PanelCenter, View: i})
		if v := s.App.CenterView(); v != nil && v.Name() == name {
			s.App.Run("panel.focus", tui.Args{Panel: tui.PanelCenter})
			frame := ansi.Strip(s.App.Render())
			if n := strings.Count(frame, `\u202e`); n < 2 {
				tb.Fatalf("%s draws %d escapes of the override:\n%s", name, n, frame)
			}
			return s
		}
	}
	tb.Fatalf("no %s view", name)
	return nil
}

// escapeKey is one keystroke in a view full of escapes: j, and back to
// the top every 200 rows so it stays among them.
func escapeKey(s *tui.Session, i int) {
	if i%200 == 199 {
		s.App.Update(key('g', "g", 0))
		s.App.Update(key('g', "g", 0))
	}
	s.App.Update(keyDown)
	_ = s.App.View()
}

func BenchmarkKeystrokeEscapesStructures(b *testing.B) {
	s := escapeView(b, "Structures")
	b.ReportAllocs()
	i := 0
	for b.Loop() {
		escapeKey(s, i)
		i++
	}
}

// TestBudgetKeystrokeEscapes: every view that draws the sample's names
// (Hex with its header, Inspector and map column; Structures; Strings)
// keeps the 16 ms budget with their hidden characters drawn as escapes.
func TestBudgetKeystrokeEscapes(t *testing.T) {
	budgetTest(t)
	for _, view := range []string{"Hex", "Structures", "Strings"} {
		s := escapeView(t, view)
		i := 0
		got := p95(t, 500, func() error { escapeKey(s, i); i++; return nil })
		assertBudget(t, "KeystrokeEscapes"+view, got, keystrokeBudget)
		_ = s.Close()
	}
}
