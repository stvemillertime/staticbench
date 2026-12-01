package tui

import (
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"

	"staticbench/internal/bus"
	"staticbench/internal/theme"
	"staticbench/internal/tui/layout"
)

// TestCommandParity: every command has a key and a palette entry, every
// key resolves back to its binding, and every mouse binding names a
// registered command.
func TestCommandParity(t *testing.T) {
	a := newApp(t, 98, 22)
	reg, keys := a.Registry(), a.Keymap()
	palette := reg.Palette()
	for _, c := range reg.All() {
		if len(c.Bindings) == 0 {
			t.Errorf("%s: no key binding", c.ID)
		}
		for _, b := range c.Bindings {
			if len(b.Keys) == 0 {
				t.Errorf("%s: binding %+v has no key", c.ID, b.Args)
			}
			for _, seq := range b.Keys {
				act, ok := keys.Lookup(seq)
				if !ok || act.Command != c.ID || act.Args != b.Args {
					t.Errorf("%s: key %q resolves to %+v", c.ID, seq, act)
				}
			}
			found := false
			for _, e := range palette {
				if e.Command == c.ID && e.Args == b.Args && e.Title != "" && len(e.Keys) == len(b.Keys) {
					found = true
				}
			}
			if !found {
				t.Errorf("%s: binding %v has no palette entry", c.ID, b.Keys)
			}
		}
	}
	for _, mb := range mouseBindings {
		if _, ok := reg.Get(mb.Command); !ok {
			t.Errorf("mouse binding %+v names unregistered command", mb)
		}
	}
	// The shell's must-haves are present.
	for _, id := range []CommandID{"panel.focus", "panel.resize", "panel.zoom", "view.select", "app.quit"} {
		if _, ok := reg.Get(id); !ok {
			t.Errorf("missing command %s", id)
		}
	}
}

func TestKeymapConflicts(t *testing.T) {
	reg := NewRegistry()
	run := func(*App, Args) tea.Cmd { return nil }
	if err := reg.Register(Command{ID: "a", Title: "A", Bindings: []Binding{{Keys: []string{"g"}}}, Run: run}); err != nil {
		t.Fatal(err)
	}
	if err := reg.Register(Command{ID: "b", Title: "B", Bindings: []Binding{{Keys: []string{"g g"}}}, Run: run}); err != nil {
		t.Fatal(err)
	}
	if _, err := NewKeymap(reg); !errors.Is(err, ErrKeyConflict) {
		t.Errorf("prefix conflict: err = %v", err)
	}
	if err := reg.Register(Command{ID: "a", Title: "again", Run: run}); err == nil {
		t.Error("duplicate command ID accepted")
	}
	k := &Keymap{root: &keyNode{next: map[string]*keyNode{}}}
	k.cur = k.root
	if err := k.Bind("x", "a", Args{}); err != nil {
		t.Fatal(err)
	}
	if err := k.Bind("x", "b", Args{}); !errors.Is(err, ErrKeyConflict) {
		t.Errorf("duplicate key: err = %v", err)
	}
	if err := k.Bind("x y", "b", Args{}); !errors.Is(err, ErrKeyConflict) {
		t.Errorf("extends bound key: err = %v", err)
	}
}

func TestKeymapSequences(t *testing.T) {
	a := newApp(t, 98, 22)
	k := a.Keymap()
	if _, ok, consumed := k.Feed("ctrl+w"); ok || !consumed || k.Pending() != "ctrl+w" {
		t.Fatalf("ctrl+w: ok=%v consumed=%v pending=%q", ok, consumed, k.Pending())
	}
	act, ok, _ := k.Feed("h")
	if !ok || act.Command != "panel.focus" || !act.Args.HasDir || act.Args.Dir != layout.Left || k.Pending() != "" {
		t.Errorf("ctrl+w h → %+v %v", act, ok)
	}
	k.Feed("ctrl+w")
	if _, ok, consumed := k.Feed("esc"); ok || !consumed || k.Pending() != "" {
		t.Error("esc did not cancel")
	}
	k.Feed("ctrl+w")
	if _, ok, consumed := k.Feed("Z"); ok || !consumed || k.Pending() != "" {
		t.Error("broken sequence not swallowed and reset")
	}
	if _, ok, consumed := k.Feed("Z"); ok || consumed {
		t.Error("unbound key consumed")
	}
}

// --- no hard-coded colours ---

var (
	hexColour  = regexp.MustCompile(`^#[0-9a-fA-F]{3}([0-9a-fA-F]{3})?$`)
	colourSGR  = regexp.MustCompile(`\x1b\[[0-9;]*(3[0-9]|4[0-9]|9[0-7]|10[0-7])(;[0-9]+)*m`)
	colourName = regexp.MustCompile(`^(Bright)?(Black|Red|Green|Yellow|Blue|Magenta|Cyan|White)$|^(Color|RGBColor|ANSIColor|NoColor|Complete|LightDark|N?RGBA(64)?|Gray(16)?|CMYK|YCbCr)$`)
	colourCall = map[string]bool{
		"Foreground": true, "Background": true, "BorderForeground": true, "BorderBackground": true,
		"BorderTopForeground": true, "BorderBottomForeground": true, "BorderLeftForeground": true, "BorderRightForeground": true,
		"BorderTopBackground": true, "BorderBottomBackground": true, "BorderLeftBackground": true, "BorderRightBackground": true,
		"MarginBackground": true, "UnderlineColor": true,
	}
)

// colourViolations reports hard-coded colours in one Go source file.
func colourViolations(fset *token.FileSet, f *ast.File) []string {
	var out []string
	at := func(n ast.Node, what string) {
		out = append(out, fset.Position(n.Pos()).String()+": "+what)
	}
	for _, imp := range f.Imports {
		if p, _ := strconv.Unquote(imp.Path.Value); p == "image/color" {
			at(imp, "imports image/color")
		}
	}
	ast.Inspect(f, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.BasicLit:
			if n.Kind != token.STRING {
				return true
			}
			s, err := strconv.Unquote(n.Value)
			if err != nil {
				return true
			}
			if hexColour.MatchString(s) {
				at(n, "colour literal "+n.Value)
			}
			if colourSGR.MatchString(s) {
				at(n, "colour escape sequence "+n.Value)
			}
		case *ast.SelectorExpr:
			if x, ok := n.X.(*ast.Ident); ok && (x.Name == "lipgloss" || x.Name == "color" || x.Name == "ansi") && colourName.MatchString(n.Sel.Name) {
				at(n, x.Name+"."+n.Sel.Name)
			}
		case *ast.CallExpr:
			// context.Background() is not a colour.
			if sel, ok := n.Fun.(*ast.SelectorExpr); ok && colourCall[sel.Sel.Name] && !isIdent(sel.X, "context") {
				at(n, "style colour call ."+sel.Sel.Name+"()")
			}
		}
		return true
	})
	return out
}

// TestNoHardCodedColours: every colour under internal/tui comes from the
// theme (CLAUDE.md "TUI conventions"). It covers the shell and every view.
func TestNoHardCodedColours(t *testing.T) {
	fset := token.NewFileSet()
	checked := 0
	err := filepath.WalkDir(".", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return err
		}
		f, err := parser.ParseFile(fset, path, nil, 0)
		if err != nil {
			return err
		}
		checked++
		for _, v := range colourViolations(fset, f) {
			t.Error(v)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if checked < 5 {
		t.Fatalf("only %d files checked; is the walk rooted right?", checked)
	}
}

// The checker itself must catch each kind of violation.
func TestColourCheckerCatches(t *testing.T) {
	src := `package v
import (
	"image/color"
	"charm.land/lipgloss/v2"
)
var a = lipgloss.Color("#ff0000")
var b = lipgloss.NewStyle().Foreground(nil)
var c = "\x1b[38;2;1;2;3m"
var d = color.RGBA{}
var e = lipgloss.BrightRed
var f = "#abc"
var ok = "\x1b[1m" + "#tag"
`
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "v.go", src, 0)
	if err != nil {
		t.Fatal(err)
	}
	got := colourViolations(fset, f)
	for _, want := range []string{"image/color", "lipgloss.Color", "#ff0000", ".Foreground()", "escape", "color.RGBA", "lipgloss.BrightRed", `"#abc"`} {
		found := false
		for _, g := range got {
			if strings.Contains(g, want) {
				found = true
			}
		}
		if !found {
			t.Errorf("checker missed %s; got %q", want, got)
		}
	}
	for _, g := range got {
		if strings.Contains(g, "#tag") || strings.Contains(g, `\x1b[1m"`) {
			t.Errorf("false positive: %s", g)
		}
	}
}

// --- driving the app ---

type clock struct{ t time.Time }

func (c *clock) now() time.Time { return c.t }

func newApp(t *testing.T, w, h int) *App {
	t.Helper()
	return newAppClock(t, w, h, &clock{t: time.Unix(1_000_000, 0)})
}

func newAppClock(t *testing.T, w, h int, c *clock) *App {
	t.Helper()
	a, err := New(Options{WizardView: unfoldedWizard, Theme: theme.MonoTheme(), Now: c.now})
	if err != nil {
		t.Fatal(err)
	}
	a.Update(tea.WindowSizeMsg{Width: w, Height: h})
	a.Render()
	return a
}

// press sends a key the way Bubble Tea decodes it.
func press(a *App, keys ...string) {
	for _, k := range keys {
		a.Update(keyMsg(k))
		a.Render()
	}
}

// namedKeys are the non-printing keys the tests type.
var namedKeys = map[string]rune{
	"esc": tea.KeyEscape, "enter": tea.KeyEnter, "backspace": tea.KeyBackspace, "tab": tea.KeyTab,
	"space": tea.KeySpace, "up": tea.KeyUp, "down": tea.KeyDown, "left": tea.KeyLeft, "right": tea.KeyRight,
	"pgup": tea.KeyPgUp, "pgdown": tea.KeyPgDown, "home": tea.KeyHome, "end": tea.KeyEnd,
	"f10": tea.KeyF10, "f2": tea.KeyF2,
}

// keyMsg builds the KeyPressMsg Bubble Tea decodes for k ("ctrl+w",
// "shift+left", "enter", "G"), and checks it stringifies back to k.
func keyMsg(k string) tea.KeyPressMsg {
	var m tea.KeyPressMsg
	name := k
	switch {
	case strings.HasPrefix(k, "ctrl+"):
		name, m.Mod = k[len("ctrl+"):], tea.ModCtrl
	case strings.HasPrefix(k, "shift+") && len(k) > len("shift+x"):
		name, m.Mod = k[len("shift+"):], tea.ModShift
	}
	if code, ok := namedKeys[name]; ok {
		m.Code = code
	} else {
		m.Code = []rune(name)[0]
		if m.Mod == 0 {
			m.Text = name
		}
	}
	if m.String() != k {
		panic(fmt.Sprintf("keyMsg(%q) stringifies as %q", k, m.String()))
	}
	return m
}

func click(a *App, x, y int) {
	a.Update(tea.MouseClickMsg{X: x, Y: y, Button: tea.MouseLeft})
	a.Update(tea.MouseReleaseMsg{X: x, Y: y, Button: tea.MouseLeft})
	a.Render()
}

func plain(a *App) []string {
	return strings.Split(ansi.Strip(a.Render()), "\n")
}

func TestFrameGeometry(t *testing.T) {
	for _, sz := range [][2]int{{98, 22}, {160, 48}, {20, 6}, {57, 9}, {300, 80}} {
		a := newApp(t, sz[0], sz[1])
		lines := plain(a)
		if len(lines) != sz[1] {
			t.Fatalf("%v: %d lines", sz, len(lines))
		}
		// The compositor trims trailing blank cells, so chrome rows may be
		// shorter; bordered panel rows end in a border cell and are exact.
		for i, l := range lines {
			w := ansi.StringWidth(l)
			panelRow := i >= a.headRows() && i < sz[1]-a.footRows()
			if w > sz[0] || panelRow && w != sz[0] {
				t.Errorf("%v line %d: width %d: %q", sz, i, w, l)
			}
		}
	}
	lines := plain(newApp(t, 98, 22))
	// Mockup 1 geometry: Evidence 28, center 44, Inspector 26.
	if !strings.HasPrefix(lines[2], "┌─ Evidence ") || string([]rune(lines[2])[27]) != "┐" || string([]rune(lines[2])[28]) != "┌" {
		t.Errorf("row 2: %q", lines[2])
	}
	// The empty workbench's strip has all ten views.
	if !strings.Contains(lines[2], "┌─ Hex│Strings│") || !strings.Contains(lines[2], "┌─ Inspector ") {
		t.Errorf("row 2: %q", lines[2])
	}
	if !strings.HasPrefix(lines[20], " Cart 0") || !strings.HasPrefix(lines[21], " NORMAL ") {
		t.Errorf("footer: %q / %q", lines[20], lines[21])
	}
	small := newApp(t, 19, 6)
	if !strings.Contains(ansi.Strip(small.Render()), "too small") {
		t.Error("tiny terminal not reported")
	}
}

func TestKeyboardShell(t *testing.T) {
	a := newApp(t, 98, 22)
	if a.Focus() != PanelCenter {
		t.Fatalf("initial focus %s", a.Focus())
	}
	press(a, "ctrl+w", "h")
	if a.Focus() != PanelEvidence {
		t.Errorf("ctrl+w h → %s", a.Focus())
	}
	press(a, "ctrl+w", "l", "ctrl+w", "l")
	if a.Focus() != PanelInspector {
		t.Errorf("ctrl+w l ×2 → %s", a.Focus())
	}
	press(a, "ctrl+w", "w")
	if a.Focus() != PanelEvidence {
		t.Errorf("ctrl+w w wraps → %s", a.Focus())
	}
	// Number keys switch the center stack even from a single-view panel.
	press(a, "2")
	if a.Panel(PanelCenter).Active != 1 {
		t.Errorf("2 → active %d", a.Panel(PanelCenter).Active)
	}
	press(a, "]", "v")
	if a.Panel(PanelCenter).Active != 2 {
		t.Errorf("]v → active %d", a.Panel(PanelCenter).Active)
	}
	press(a, "7")
	if a.Panel(PanelCenter).Active != 6 {
		t.Errorf("7 → active %d, status %q", a.Panel(PanelCenter).Active, a.Status())
	}
	press(a, "1")
	// Widen the evidence panel from the keyboard.
	press(a, "ctrl+w", ">")
	if r, _ := a.Layout().Rect(PanelEvidence); r.W != 28+resizeStep {
		t.Errorf("ctrl+w > → evidence %+v", r)
	}
	// Zoom and restore.
	press(a, "ctrl+w", "l", "z")
	if a.Layout().Zoomed() != PanelCenter {
		t.Fatalf("z → zoomed %q", a.Layout().Zoomed())
	}
	lines := plain(a)
	if !strings.HasPrefix(lines[2], "┌─ Hex │ Strings") || !strings.HasSuffix(lines[2], "┐") || strings.Contains(lines[2], "Evidence") {
		t.Errorf("zoomed row 2: %q", lines[2])
	}
	if !strings.Contains(lines[21], "zoom") {
		t.Errorf("status while zoomed: %q", lines[21])
	}
	press(a, "z")
	if a.Layout().Zoomed() != "" {
		t.Error("second z did not restore")
	}
	// A pending chord shows in the status bar.
	press(a, "ctrl+w")
	if !strings.Contains(plain(a)[21], "ctrl+w …") {
		t.Errorf("pending chord not shown: %q", plain(a)[21])
	}
	press(a, "esc")
	_, cmd := a.Update(tea.KeyPressMsg{Code: 'c', Mod: tea.ModCtrl})
	if cmd == nil {
		t.Fatal("ctrl+c returned no command")
	}
	if _, ok := cmd().(tea.QuitMsg); !ok {
		t.Error("ctrl+c does not quit")
	}
}

func TestMouseShell(t *testing.T) {
	c := &clock{t: time.Unix(1_000_000, 0)}
	a := newAppClock(t, 98, 22, c)
	click(a, 85, 10) // inside the inspector
	if a.Focus() != PanelInspector {
		t.Errorf("click → focus %s", a.Focus())
	}
	// Click the "Strings" tab in the center title: "┌─ Hex │ Strings" starts at col 28.
	click(a, 28+3+6, 2)
	if a.Focus() != PanelCenter || a.Panel(PanelCenter).Active != 1 {
		t.Errorf("tab click → focus %s active %d", a.Focus(), a.Panel(PanelCenter).Active)
	}
	click(a, 28+3, 2)
	if a.Panel(PanelCenter).Active != 0 {
		t.Errorf("Hex tab click → active %d", a.Panel(PanelCenter).Active)
	}
	// Double-click the Evidence title zooms it; again restores.
	c.t = c.t.Add(time.Second)
	click(a, 10, 2)
	c.t = c.t.Add(100 * time.Millisecond)
	click(a, 10, 2)
	if a.Layout().Zoomed() != PanelEvidence {
		t.Fatalf("double-click title → zoomed %q", a.Layout().Zoomed())
	}
	c.t = c.t.Add(time.Second)
	click(a, 10, 2)
	c.t = c.t.Add(100 * time.Millisecond)
	click(a, 10, 2)
	if a.Layout().Zoomed() != "" {
		t.Fatal("second double-click did not restore")
	}
	// Two slow clicks are not a double-click.
	c.t = c.t.Add(time.Second)
	click(a, 10, 2)
	c.t = c.t.Add(time.Second)
	click(a, 10, 2)
	if a.Layout().Zoomed() != "" {
		t.Error("slow clicks zoomed")
	}
	// Drag the evidence/center border 6 columns right.
	c.t = c.t.Add(time.Second)
	a.Update(tea.MouseClickMsg{X: 27, Y: 8, Button: tea.MouseLeft})
	a.Update(tea.MouseMotionMsg{X: 30, Y: 8, Button: tea.MouseLeft})
	a.Update(tea.MouseMotionMsg{X: 33, Y: 9, Button: tea.MouseLeft})
	a.Update(tea.MouseReleaseMsg{X: 33, Y: 9, Button: tea.MouseLeft})
	if r, _ := a.Layout().Rect(PanelEvidence); r.W != 34 {
		t.Errorf("drag → evidence %+v", r)
	}
	// Motion after release does nothing.
	a.Update(tea.MouseMotionMsg{X: 50, Y: 9})
	if r, _ := a.Layout().Rect(PanelEvidence); r.W != 34 {
		t.Errorf("motion after release → evidence %+v", r)
	}
	lines := plain(a)
	if string([]rune(lines[5])[33]) != "│" || string([]rune(lines[5])[34]) != "│" {
		t.Errorf("border not redrawn at 33/34: %q", lines[5])
	}
	// Clicks on the header or status rows hit no panel.
	focus := a.Focus()
	click(a, 50, 0)
	click(a, 50, 21)
	if a.Focus() != focus {
		t.Error("click outside panels changed focus")
	}
}

func TestBusMessages(t *testing.T) {
	a := newApp(t, 98, 22)
	a.Update(bus.JobStarted{ID: 1, Name: "strings"})
	if !strings.Contains(plain(a)[20], "1 job ▸") { // the tray's jobs entry
		t.Errorf("tray %q", plain(a)[20])
	}
	a.Update(bus.JobDone{ID: 1, Name: "strings", Err: errors.New("boom")})
	if s := plain(a)[21]; strings.Contains(plain(a)[20], "job") || !strings.Contains(s, "strings failed: boom") {
		t.Errorf("tray %q, status %q", plain(a)[20], s)
	}
}

func TestMochaFrameUsesThemeColours(t *testing.T) {
	a, err := New(Options{WizardView: unfoldedWizard})
	if err != nil {
		t.Fatal(err)
	}
	a.Update(tea.WindowSizeMsg{Width: 98, Height: 22})
	out := a.Render()
	// Focus border colour (#89b4fa) appears; nothing outside the palette does.
	if !strings.Contains(out, "38;2;137;180;250") {
		t.Error("focused border not in the theme's focus colour")
	}
	if v := a.View(); !v.AltScreen || v.MouseMode != tea.MouseModeAllMotion {
		t.Errorf("view modes %+v", v)
	}
}

func isIdent(e ast.Expr, name string) bool {
	id, ok := e.(*ast.Ident)
	return ok && id.Name == name
}

// TestSurfaces: the top bars, the bottom bars, the Evidence panel, the
// Inspector and the center are each drawn on their own background, an
// overlay on the bars', and the focused panel's title is a filled tag.
func TestSurfaces(t *testing.T) {
	th := theme.Mocha()
	a, err := New(Options{WizardView: unfoldedWizard, Theme: th})
	if err != nil {
		t.Fatal(err)
	}
	a.Update(tea.WindowSizeMsg{Width: 110, Height: 30})
	lines := strings.Split(a.Render(), "\n")
	bg := func(hex string) string {
		var r, g, b int
		if _, err := fmt.Sscanf(hex, "#%02x%02x%02x", &r, &g, &b); err != nil {
			t.Fatal(err)
		}
		return fmt.Sprintf("48;2;%d;%d;%d", r, g, b)
	}
	// What each row starts on.
	for _, c := range []struct {
		y    int
		what string
		hex  string
	}{{0, "the header", th.Surfaces.Bar}, {1, "the toolbar", th.Surfaces.Bar}, {4, "the Evidence panel", th.Surfaces.Side},
		{27, "the hint line", th.Surfaces.BarLow}, {28, "the tray", th.Surfaces.BarLow}, {29, "the status line", th.Surfaces.BarLow}} {
		// The row's first background, or its second when it opens with a
		// tag (the status line's mode).
		head := lines[c.y][:min(len(lines[c.y]), 110)]
		if !strings.Contains(head, bg(c.hex)) {
			t.Errorf("%s (row %d) is not on %s: %q", c.what, c.y, c.hex, head)
		}
	}
	// A panel row holds all three panel backgrounds, left to right.
	row := lines[6]
	i, j, k := strings.Index(row, bg(th.Surfaces.Side)), strings.Index(row, bg(th.Base.BG)), strings.Index(row, bg(th.Surfaces.Info))
	if i < 0 || j < i || k < j {
		t.Errorf("a panel row's backgrounds are at %d, %d, %d: %q", i, j, k, row)
	}
	// The focused panel's title is the tag; a mono frame is not painted.
	if !strings.Contains(lines[2], bg(th.Base.Focus)+";1mHex") {
		t.Errorf("the focused panel's active tab is not a tag: %q", lines[2])
	}
	m := newApp(t, 110, 30)
	if strings.Contains(m.Render(), "48;2;") {
		t.Error("a mono frame has a background")
	}
}
