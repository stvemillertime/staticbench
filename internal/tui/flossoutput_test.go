package tui

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"

	"staticbench/internal/engine/adapters"
	"staticbench/internal/engine/adapters/flosstest"
	"staticbench/internal/evidence"
	"staticbench/internal/theme"
	"staticbench/internal/tui/views"
	"staticbench/testdata/gen"
)

// flossStatics are three of data's printable runs as FLOSS 4's static
// strings, tagged, and a piece of the third that only FLOSS lists.
func flossStatics(t testing.TB, data []byte) []gen.FLOSS4Static {
	t.Helper()
	var out []gen.FLOSS4Static
	for start, i := -1, 0; i <= len(data) && len(out) < 3; i++ {
		if i < len(data) && data[i] >= 0x20 && data[i] < 0x7f {
			if start < 0 {
				start = i
			}
			continue
		}
		if start >= 0 && i-start >= 10 {
			out = append(out, gen.FLOSS4Static{String: string(data[start:i]), Offset: int64(start)})
		}
		start = -1
	}
	if len(out) < 3 {
		t.Fatal("the fixture has too few strings")
	}
	out[0].Tags, out[0].Section, out[0].Structure = []string{"#common", "#winapi"}, ".rdata", "import table"
	out[1].Tags, out[1].Section = []string{"#code"}, ".text"
	out[2].Tags, out[2].Section = []string{"#capa", "#duplicate"}, ".rdata"
	piece := out[2]
	piece.String, piece.Offset, piece.Tags = piece.String[4:], piece.Offset+4, []string{"#zlib"}
	return append(out, piece)
}

// flossOutputApp opens the fixture with a fake FLOSS 4 that tags its
// strings, and waits for the strings slot.
func flossOutputApp(t *testing.T, w, h int) (*App, []gen.FLOSS4Static) {
	t.Helper()
	data := fixtureSample()
	static := flossStatics(t, data)
	t.Setenv("FAKEFLOSS_DIALECT", "v4")
	flosstest.Canned(t, string(gen.FLOSS4JSON(gen.FLOSS4{Static: static, Stack: []string{"floss-out-stack"}, Function: 1, PC: 2, Decoder: 0x10001000, Deob: true})))
	fl := adapters.NewFLOSS(adapters.FLOSSOptions{Binary: flosstest.Binary(t)})
	eng := testEnginesWith(t, `rule SB_Fixture { condition: is_pe }`, fl)
	p := filepath.Join(t.TempDir(), "s.dll")
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := OpenSample(context.Background(), p, Options{Theme: theme.MonoTheme(), Engines: eng})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	ch := make(chan tea.Msg, 1024)
	s.Bus.Attach(chanSender(ch))
	a := s.App
	slot := adapters.FLOSSSlot("floss")
	pump(t, a, ch, func() bool {
		es, ok := a.Evidence().Status(slot)
		return ok && es.Done
	})
	if es, _ := a.Evidence().Status(slot); es.Impl != "floss" || es.Err != nil {
		t.Fatalf("the install's slot %+v", es)
	}
	a.Update(tea.WindowSizeMsg{Width: w, Height: h})
	press(a, "2") // the Strings view
	return a, static
}

// TestFLOSSOutput: FLOSS 4's words reach the Strings view (chips, tags
// column, the keys that step the chips) and the Inspector (a string's
// tags and section, the run's facts and decoders), and every word drawn
// is in the glossary.
func TestFLOSSOutput(t *testing.T) {
	a, static := flossOutputApp(t, 200, 48)
	frame := strings.Join(plain(a), "\n")
	for _, w := range []string{"source: all", "tags: all", "section: all", "structure: all", "#winapi", "#capa"} {
		if !strings.Contains(frame, w) {
			t.Errorf("no %q in\n%s", w, frame)
		}
	}
	rows := a.strView.Rows()
	press(a, "]", "i", "]", "i") // tags: interesting
	if !strings.Contains(strings.Join(plain(a), "\n"), "tags: interesting") {
		t.Error("] i did not step the tags chip")
	}
	// interesting keeps the #capa string (highlighted), the FLOSS-only
	// piece (#zlib) and the stack string; #common and #code go.
	if n := a.strView.Rows(); n != 3 {
		t.Errorf("interesting lists %d of %d", n, rows)
	}
	press(a, "[", "i", "[", "i", "]", "o", "]", "o") // tags: all, source: strx, then floss
	if n := a.strView.Rows(); n != len(static)+1 {
		t.Errorf("source floss lists %d, want %d", n, len(static)+1)
	}
	press(a, "[", "o", "[", "o", "]", "y") // source: all, structure: import table
	if n := a.strView.Rows(); n != 1 {
		t.Errorf("structure lists %d", n)
	}
	// The Inspector on that string: FLOSS's words and the run.
	key := evidence.StringValueKey(evidence.EncASCII, static[0].String).String()
	a.selectKey(key)
	ins := ansi.Strip(a.inspector.Render(views.Context{W: 80, H: 120, Tokens: theme.Resolve(theme.MonoTheme())}))
	for _, w := range []string{"tags      #common #winapi", `section   ".rdata"`, "structure import table", "FLOSS RUN ─", "version 4.0.0a2", "dialect v4", "DECODERS 1 ─", "0x10001000 0.90 ×2 not in file"} {
		if !strings.Contains(ins, w) {
			t.Errorf("Inspector: no %q in\n%s", w, ins)
		}
	}
	for _, c := range []struct{ scope, term string }{
		{"Strings", "source:"}, {"Strings", "tags:"}, {"Strings", "section:"}, {"Strings", "structure:"}, {"Strings", "tags"},
		{"Strings", "interesting"}, {"Strings", "floss"}, {"Strings", "#capa"}, {"Strings", "#winapi"}, {"Strings", "#common"},
		{"Strings", "#code"}, {"Strings", "#duplicate"}, {"Inspector", "FLOSS RUN"}, {"Inspector", "DECODERS"}, {"Inspector", "dialect"},
	} {
		if glossFor(c.scope, c.term) == "" {
			t.Errorf("%s: %q has no glossary entry", c.scope, c.term)
		}
	}
}

// TestGoldenStringsFLOSS is the Strings view with FLOSS 4's chips and,
// where the view is wide enough, its tags column: the view alone, in
// testdata/views/ (the frame around it names the test's temporary
// folder, and the frame goldens are read as whole screens).
func TestGoldenStringsFLOSS(t *testing.T) {
	a, _ := flossOutputApp(t, 200, 40)
	for _, sz := range [][2]int{{90, 20}, {150, 20}} {
		frame := a.strView.Render(views.Context{W: sz[0], H: sz[1], Tokens: theme.Resolve(theme.MonoTheme())})
		checkGolden(t, filepath.Join("views", "strings_floss"), sz[0], sz[1], frame)
	}
}
