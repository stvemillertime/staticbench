package tui

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"

	"staticbench/internal/config"
)

// TestLibraryDrawerResize: the drawer's top line is
// dragged up or down to make it taller or shorter, { and } do it from the
// keys, g } puts the default back, the menu has all three, and the height
// is kept in ui.toml for the next start.
func TestLibraryDrawerResize(t *testing.T) {
	paths := config.PathsFor(t.TempDir())
	start := func() *App {
		a := layoutApp(t, paths)
		fp := &fakeProber{}
		a.probes.init(fp)
		a.publisher = &fakePublisher{fp: fp, entries: libEntries(a.buf.ID, a.buf.ID)}
		pressDrain(a, "L")
		a.LibraryView().SelectRule("MAL_Win_Alpha")
		settle(a)
		a.Render()
		return a
	}
	handle := func(a *App) (x, y int) {
		t.Helper()
		for y, l := range plain(a) {
			if i := strings.Index(l, "↕─ MAL_Win_Alpha"); i >= 0 {
				// past the rule's name and chips, on the line itself
				return len([]rune(l[:i])) + 40, y
			}
		}
		t.Fatalf("no drawer handle:\n%s", strings.Join(plain(a), "\n"))
		return 0, 0
	}
	saved := func() int {
		ui, err := readUI(paths.UIPath())
		if err != nil {
			t.Fatal(err)
		}
		return ui.LibraryDrawer
	}

	a := start()
	v := a.LibraryView()
	def := v.DrawerHeight()
	if def == 0 || v.DrawerWant() != 0 {
		t.Fatalf("start: drawer %d rows, want %d", def, v.DrawerWant())
	}

	// A drag up of 4 rows: 4 rows taller, written once, when let go, and
	// it copies no text.
	x, y := handle(a)
	_, c := a.Update(tea.MouseClickMsg{X: x, Y: y, Button: tea.MouseLeft})
	drain(a, c)
	_, c = a.Update(tea.MouseMotionMsg{X: x, Y: y - 4, Button: tea.MouseLeft})
	drain(a, c)
	a.Render()
	if got := v.DrawerHeight(); got != def+4 {
		t.Fatalf("dragged up 4: drawer %d rows, was %d", got, def)
	}
	if saved() != 0 {
		t.Error("ui.toml was written during the drag")
	}
	_, c = a.Update(tea.MouseReleaseMsg{X: x, Y: y - 4, Button: tea.MouseLeft})
	drain(a, c)
	if a.tsel != nil || strings.Contains(a.Status(), "copied") {
		t.Errorf("the drag selected text: %q", a.Status())
	}
	if saved() != def+4 {
		t.Errorf("ui.toml has %d, want %d", saved(), def+4)
	}

	// The keys.
	pressDrain(a, "}")
	a.Render()
	if got := v.DrawerHeight(); got != def+2 || saved() != def+2 {
		t.Errorf("}: drawer %d, ui.toml %d, want %d", got, saved(), def+2)
	}
	pressDrain(a, "{", "{")
	a.Render()
	if got := v.DrawerHeight(); got != def+6 {
		t.Errorf("{ {: drawer %d, want %d", got, def+6)
	}

	// Next start: the same height.
	b := start()
	if got := b.LibraryView().DrawerHeight(); got != def+6 {
		t.Errorf("after a restart: drawer %d rows, want %d", got, def+6)
	}

	// Too tall for the panel: drawn shorter, the asked-for height kept.
	pressDrain(b, "g", "}")
	b.Run("library.drawer", Args{Size: 500})
	b.Render()
	lv := b.LibraryView()
	if lv.DrawerWant() != 500 || lv.DrawerHeight() >= 500 || lv.DrawerHeight() < def {
		t.Errorf("clamp: want %d, drawn %d", lv.DrawerWant(), lv.DrawerHeight())
	}
	// And never shorter than its first rows.
	b.Run("library.drawer", Args{Size: 1})
	b.Render()
	if lv.DrawerHeight() != 5 {
		t.Errorf("shortest: drawn %d", lv.DrawerHeight())
	}

	// The menu has all three; g } puts the default back.
	hx, hy := handle(b)
	_, c = b.Update(tea.MouseClickMsg{X: hx, Y: hy, Button: tea.MouseRight})
	drain(b, c)
	b.Render()
	menu := strings.Join(plain(b), "\n")
	for _, want := range []string{"Make the drawer taller", "Make the drawer shorter", "Drawer back to its default height"} {
		if !strings.Contains(menu, want) {
			t.Errorf("no %q in the menu:\n%s", want, menu)
		}
	}
	pressDrain(b, "esc", "g", "}")
	b.Render()
	if lv.DrawerWant() != 0 || lv.DrawerHeight() != def || saved() != 0 {
		t.Errorf("g }: want %d, drawn %d, ui.toml %d", lv.DrawerWant(), lv.DrawerHeight(), saved())
	}

	// Alt-drag on the handle is a text selection, as everywhere.
	hx, hy = handle(b)
	b.Update(tea.MouseClickMsg{X: hx, Y: hy, Button: tea.MouseLeft, Mod: tea.ModAlt})
	b.Update(tea.MouseMotionMsg{X: hx + 3, Y: hy, Button: tea.MouseLeft})
	if b.tsel == nil || lv.DrawerHeight() != def {
		t.Errorf("alt-drag: selection %v, drawer %d", b.tsel != nil, lv.DrawerHeight())
	}
	b.Update(tea.MouseReleaseMsg{X: hx + 3, Y: hy, Button: tea.MouseLeft})
}

// longRule is a rule with one text string of 200 characters and 60 more
// strings: more text than a drawer is wide or tall.
func longRule() (text, long string) {
	long = strings.Repeat("0123456789", 20)
	var b strings.Builder
	b.WriteString("rule MAL_Win_Alpha\n{\n    strings:\n        $long = \"" + long + "\" ascii wide\n")
	for i := range 60 {
		fmt.Fprintf(&b, "        $s%02d = \"string number %02d\"\n", i, i)
	}
	b.WriteString("    condition:\n        any of them\n}\n")
	return b.String(), long
}

// drawerText is the rule text the drawer shows: its rows joined, a row
// that goes on from the one above (↪) put back on it.
func drawerText(a *App) string {
	var b strings.Builder
	cr, _ := a.layout.Rect(PanelCenter)
	in := false
	for _, l := range plain(a) {
		body := strings.TrimRight(ansi.Cut(l, cr.X+1, cr.X+cr.W-2), " ")
		switch {
		case strings.HasPrefix(body, "↕─ "):
			in = true
			continue
		case !in || len(body) < 5:
			continue
		}
		// A row of text starts with its line's number, or with ↪.
		if n := strings.TrimLeft(body[:5], " "); !strings.HasPrefix(body, "     ↪ ") && (n == "" || strings.Trim(n, "0123456789 ") != "" || body[3:5] != "  ") {
			continue
		}
		if rest, ok := strings.CutPrefix(body, "     ↪ "); ok {
			b.WriteString(rest)
			continue
		}
		b.WriteString("\n" + body)
	}
	return b.String()
}

// TestLibraryDrawerWraps ("the rules area does not wrap,
// and the strings scroll off the page"): a string longer than the drawer
// is wide is drawn whole, over the rows it needs; > and < scroll the text
// to its last line and back with no mouse and no typing, the menu has
// both, and the wheel stops at the end; typing in it keeps the rows, and
// a click on a row that goes on from the one above puts the cursor there.
func TestLibraryDrawerWraps(t *testing.T) {
	paths := config.PathsFor(t.TempDir())
	a := layoutApp(t, paths)
	fp := &fakeProber{}
	a.probes.init(fp)
	a.publisher = &fakePublisher{fp: fp, entries: libEntries(a.buf.ID, a.buf.ID)}
	pressDrain(a, "L")
	a.LibraryView().SelectRule("MAL_Win_Alpha")
	settle(a)
	a.Render()
	text, long := longRule()
	ed := a.lib.dr.ed
	if ed == nil {
		t.Fatalf("no rule in the drawer:\n%s", screen(a))
	}
	ed.Set(text)
	a.lib.ver++
	a.Render()
	got := drawerText(a)
	if !strings.Contains(got, `$long = "`+long+`" ascii wide`) {
		t.Fatalf("the long string is not drawn whole:\n%s", screen(a))
	}
	if strings.Contains(got, "…") {
		t.Errorf("rule text is cut:\n%s", got)
	}
	if ed.Rows() <= a.LibraryView().DrawerRows() {
		t.Fatalf("the rule fits the drawer: %d rows in %d", ed.Rows(), a.LibraryView().DrawerRows())
	}
	// > to the end: the rule's last line is on screen, and it stops there.
	if ok, why := a.Can("library.text", Args{Rows: 3}); !ok {
		t.Fatalf("library.text does not apply: %s", why)
	}
	for range 200 {
		pressDrain(a, ">")
		if a.Status() == "the rule's text ends here" {
			break
		}
	}
	if a.Status() != "the rule's text ends here" || a.textEdit != nil {
		t.Fatalf("> did not reach the end: %q", a.Status())
	}
	if got := drawerText(a); !strings.HasSuffix(got, "\n 67  }") || !strings.Contains(got, `$s59 = "string number 59"`) {
		t.Errorf("the end of the rule is not shown:\n%s", got)
	}
	if ed.Top() != ed.Rows()-a.LibraryView().DrawerRows() {
		t.Errorf("scrolled to row %d of %d (%d shown)", ed.Top(), ed.Rows(), a.LibraryView().DrawerRows())
	}
	pressDrain(a, "<")
	if !strings.HasPrefix(a.Status(), "rule text: rows ") {
		t.Errorf("<: %q", a.Status())
	}
	for range 200 {
		pressDrain(a, "<")
	}
	if ed.Top() != 0 || a.Status() != "the rule's text starts here" {
		t.Errorf("< to the start: row %d, %q", ed.Top(), a.Status())
	}
	// A click on the second row of the long string types there.
	row := slices.IndexFunc(plain(a), func(l string) bool { return strings.Contains(l, "│     ↪ ") })
	if row < 0 {
		t.Fatalf("no row goes on from the one above:\n%s", screen(a))
	}
	cr, _ := a.layout.Rect(PanelCenter)
	clickDrain(a, cr.X+1+5+2+3, row, tea.MouseLeft) // past the gutter and ↪, the fourth character
	if a.textEdit == nil {
		t.Fatalf("a click on the text: %q", a.Status())
	}
	if line, sub := ed.CursorRow(); line != 4 || sub != 1 {
		t.Fatalf("the click is on line %d, row %d of it", line, sub)
	}
	pressDrain(a, "X")
	if i := strings.Index(ed.Value(), "X"); i < 0 || !strings.Contains(strings.Replace(ed.Value(), "X", "", 1), long) {
		t.Errorf("typed in the long string: %q", ed.Value()[:120])
	}
	if got := drawerText(a); strings.Contains(got, "…") || !strings.Contains(got, "ascii wide") {
		t.Errorf("typing: the line is cut:\n%s", got)
	}
}
