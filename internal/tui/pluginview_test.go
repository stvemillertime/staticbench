package tui

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"

	"staticbench/internal/config"
	"staticbench/internal/plugin"
	"staticbench/internal/plugin/plugintest"
	"staticbench/internal/plugin/viewhost"
	"staticbench/internal/theme"
	"staticbench/internal/tui/views"
	"staticbench/internal/tui/views/pluginview"
	setview "staticbench/internal/tui/views/settings"
	"staticbench/testdata/gen"
)

// loop is the program's loop for a test: commands run on goroutines of
// their own, as Bubble Tea runs them, and their messages and the bus's
// are applied here, one at a time. A view plugin needs it: while the
// job that asks it waits, the plugin asks the host for the evidence,
// and that is answered by the App.
type loop struct {
	t    *testing.T
	a    *App
	msgs chan tea.Msg
}

func (l *loop) Send(m tea.Msg) { l.msgs <- m }

func (l *loop) start(cmd tea.Cmd) {
	if cmd == nil {
		return
	}
	go func() {
		switch m := cmd().(type) {
		case nil:
		case tea.BatchMsg:
			for _, c := range m {
				l.start(c)
			}
		default:
			l.msgs <- m
		}
	}()
}

func (l *loop) send(m tea.Msg) {
	_, cmd := l.a.Update(m)
	l.start(cmd)
}

// until applies messages until cond holds.
func (l *loop) until(what string, cond func() bool) {
	l.t.Helper()
	deadline := time.After(30 * time.Second)
	for !cond() {
		select {
		case m := <-l.msgs:
			l.send(m)
		case <-deadline:
			l.t.Fatalf("waited 30s for %s; status %q\n%s", what, l.a.Status(), strings.Join(plain(l.a), "\n"))
		}
	}
	l.a.Render()
}

func (l *loop) press(keys ...string) {
	for _, k := range keys {
		l.send(keyMsg(k))
	}
	l.a.Render()
}

func (l *loop) click(x, y int) {
	l.send(tea.MouseClickMsg{X: x, Y: y, Button: tea.MouseLeft})
	l.send(tea.MouseReleaseMsg{X: x, Y: y, Button: tea.MouseLeft})
	l.a.Render()
}

// cellOf is the screen cell where what is first drawn.
func cellOf(t *testing.T, a *App, what string) (x, y int) {
	t.Helper()
	lines := plain(a)
	for i, l := range lines {
		if at := strings.Index(l, what); at >= 0 {
			return len([]rune(l[:at])), i
		}
	}
	t.Fatalf("%q is not on screen:\n%s", what, strings.Join(lines, "\n"))
	return 0, 0
}

// TestPluginViewDoneWhen: the tab draws, a
// click jumps in Hex, and hover and Explain say what its words mean. A
// view plugin is installed and off, and there is no tab; switched on in
// Settings, its row names its tab and nothing has asked it for rows; the
// tab is in Analysis, in every sample tab, and showing it draws the
// plugin's rows, which were made from the buffer, the selection and the
// evidence the host gave it; the mouse on a word of the plugin's says
// what plugin.toml says it means, and Explain lists them; a click on an
// offset jumps in Hex and Back returns; Enter does what the cursor's
// region does (select, open-buffer, and a region the plugin
// answers, with and without an action); the palette and the menu have
// the view; a plugin that hangs is a sentence over the rows it drew
// before, while the keys go on working, and [draw again] starts it
// again; and switched off the tab is gone.
func TestPluginViewDoneWhen(t *testing.T) {
	t.Setenv(config.EnvHome, t.TempDir())
	paths, err := config.Load()
	if err != nil {
		t.Fatal(err)
	}
	if err := paths.Ensure(); err != nil {
		t.Fatal(err)
	}
	src := t.TempDir()
	var files []string
	for i, seed := range []uint64{7, 8} {
		p := filepath.Join(src, []string{"one.dll", "two.dll"}[i])
		data := gen.PE(gen.PE64, gen.Section(".rdata", gen.Variants(3000, 1, seed)[0]), gen.Imports("kernel32.dll", "Sleep"))
		if err := os.WriteFile(p, data, 0o600); err != nil {
			t.Fatal(err)
		}
		files = append(files, p)
	}
	const about = "Shows where the magic numbers are"
	dir := plugintest.Install(t, paths.Plugins, "my-view", "ok", plugintest.Manifest("my-view", "view", `about = "`+about+`"`,
		"[limits]", "timeout_ms = 400",
		"[view]", `title = "Magic"`, `follows = ["selection"]`,
		"[[glossary]]", `term = "OFFSET"`, `text = "Where the row's bytes are in the file."`,
		"[[glossary]]", `term = "BYTES"`, `text = "The first four bytes at the offset, in hex."`,
		"[[glossary]]", `term = "[more]"`, `text = "Counts one more click."`))
	vh := viewhost.New(viewhost.Options{})
	t.Cleanup(vh.Close)
	s, err := OpenSamples(context.Background(), files, Options{Theme: theme.MonoTheme(), Settings: SettingsOptions{
		UIPath: paths.UIPath(), Home: paths, Plugins: plugin.List(paths.Plugins), SweepEvery: -1, Views: vh}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	a := s.App
	l := &loop{t: t, a: a, msgs: make(chan tea.Msg, 4096)}
	s.Bus.Attach(l)
	l.send(tea.WindowSizeMsg{Width: 150, Height: 72})
	l.until("the open to settle", a.Settled)
	center := func() string { return a.Panel(PanelCenter).view().Name() }
	hasTab := func(tab *sampleTab) bool {
		return slices.ContainsFunc(tab.panels[PanelCenter].Views, func(v views.View) bool { return v.Name() == "Magic" })
	}
	frame := func() string { return strings.Join(plain(a), "\n") }

	// Off: no tab, and the command says why.
	if hasTab(a.samples[0]) || len(a.pluginViewEntries()) != 0 {
		t.Fatal("a view plugin that is off has a tab")
	}
	if ok, why := a.Can("plugin.view", Args{Step: 1}); ok || !strings.Contains(why, "no view plugin is switched on") {
		t.Errorf("plugin.view while none is on: %v %q", ok, why)
	}
	l.press("g", "Y")
	if !strings.Contains(a.Status(), "no view plugin is switched on") {
		t.Errorf("g Y: %q", a.Status())
	}

	// On, in Settings: it answers its check, the row names the tab, and
	// nothing has asked it for rows.
	bt := toolBt(t, a, "⚙")
	l.click(bt.X0, headerRows)
	l.until("the Settings page", func() bool { return a.set.loaded && !a.set.loading })
	sv := a.Panel(PanelCenter).view().(*setview.View)
	if !sv.Select("plugin:my-view") {
		t.Fatal("no row for my-view")
	}
	l.press("enter")
	l.until("the check", func() bool { return a.set.plug["my-view"].ok != "" })
	if !strings.Contains(a.Status(), "plugin my-view answers: api 1") || !strings.HasSuffix(a.Status(), "its tab in Analysis is Magic (g Y)") {
		t.Errorf("switched on: %q", a.Status())
	}
	lines := plain(a)
	for _, want := range []string{"tab: Magic in Analysis (g Y) · explains 3 of its words (hover, F1)",
		"a view that is on is a tab of Analysis (g Y), started when the tab is first shown"} {
		if !hasLine(lines, want) {
			t.Errorf("Settings has no %q in:\n%s", want, strings.Join(lines, "\n"))
		}
	}
	if _, text := hoverOn(t, a, "tab:", -1); !strings.Contains(text, "a tab of Analysis, in every sample") {
		t.Errorf("hover on tab: %q", text)
	}
	if ui, err := readUI(paths.UIPath()); err != nil || !slices.Equal(ui.Plugins, []string{"my-view"}) {
		t.Errorf("ui.toml: %+v %v", ui, err)
	}
	if !hasTab(a.samples[0]) || !hasTab(a.samples[1]) {
		t.Fatal("the tab is not in every sample tab")
	}
	if _, drawn := a.PluginView("my-view"); drawn {
		t.Error("the plugin was asked for rows before its tab was shown")
	}

	// The tab is in Analysis's strip; a click on it shows it and the
	// plugin's rows are drawn.
	bt = toolBt(t, a, "Analysis")
	l.click(bt.X0, headerRows)
	x, y := cellOf(t, a, "Magic")
	if r, _ := a.layout.Rect(PanelCenter); y != r.Y {
		t.Fatalf("Magic is at row %d, not in the center panel's tab strip (row %d)", y, r.Y)
	}
	if _, text := hoverOn(t, a, "Magic", y); !strings.Contains(text, about+". This tab is drawn by the plugin my-view 0.1.0") {
		t.Errorf("hover on the tab: %q", text)
	}
	l.click(x, y)
	if center() != "Magic" {
		t.Fatalf("the click on the tab shows %s", center())
	}
	drawn := func() bool { _, ok := a.PluginView("my-view"); return ok && a.PluginViewIdle("my-view") }
	l.until("the plugin's rows", drawn)
	pv, _ := a.PluginView("my-view")
	w, h, _ := pv.Size()
	for _, want := range []string{"plugin my-view 0.1.0  [draw again]  11 rows", "OFFSET  BYTES  clicks 0", "sel 0x0+1 (asked)  ev ", "[select] [open] [more] [jump32]", "0x0000  4d5a0000", "0x0070  "} {
		if !strings.Contains(frame(), want) {
			t.Errorf("the view has no %q:\n%s", want, frame())
		}
	}
	if !strings.Contains(frame(), "  "+strconv.Itoa(w)+"x"+strconv.Itoa(h)) {
		t.Errorf("the plugin was not told the view's room %dx%d:\n%s", w, h, frame())
	}
	if strings.Contains(frame(), "ev n/a") || strings.Contains(frame(), "ev 0") {
		t.Errorf("the plugin did not get the buffer's evidence:\n%s", frame())
	}

	// Hover: the plugin's words by its manifest, the line over them by
	// staticbench. Explain lists both.
	for what, want := range map[string]string{
		"OFFSET":       "Where the row's bytes are in the file.",
		"BYTES":        "The first four bytes at the offset, in hex.",
		"[more]":       "Counts one more click.",
		"[draw again]": "Asks the plugin for its rows again",
		"plugin":       "This tab is drawn by a plugin",
	} {
		if title, text := hoverOn(t, a, what, -1); !strings.Contains(text, want) {
			t.Errorf("hover on %q: %q %q", what, title, text)
		}
	}
	l.send(tea.KeyPressMsg{Code: tea.KeyF1})
	open, ex := a.Explain()
	exText := strings.Join(ex, "\n")
	for _, want := range []string{"WHAT MAGIC IS FOR", about + ".", "OFFSET            Where the row's bytes are in the file.", "[more]            Counts one more click.", "[draw again]      Asks the plugin"} {
		if !open || !strings.Contains(exText, want) {
			t.Errorf("Explain has no %q:\n%s", want, exText)
		}
	}
	l.press("esc")

	// A click on an offset jumps in Hex; Back returns to the view.
	x, y = cellOf(t, a, "0x0020")
	l.click(x+2, y)
	if center() != "Hex" || a.Hex().Cursor() != 0x20 || !strings.Contains(a.Status(), "jumped to 0x20") {
		t.Fatalf("the click: in %s, cursor %#x, %q", center(), a.Hex().Cursor(), a.Status())
	}
	if off, n, ok := a.Hex().CursorSpan(); !ok || off != 0x20 || n != 4 {
		t.Errorf("the jump's bytes: %#x+%d", off, n)
	}
	l.press("ctrl+o")
	if center() != "Magic" {
		t.Fatalf("Back from the jump is in %s", center())
	}

	// Keys: the cursor walks the rows and a row's regions, and Enter
	// does what the region does.
	l.press("g", "g", "j", "j")
	if got := pv.Where(); got != "Magic row 3/11 · Enter selects 0x4+8" {
		t.Errorf("where: %q", got)
	}
	l.press("enter")
	if off, n, _ := a.Hex().CursorSpan(); center() != "Magic" || off != 4 || n != 8 || !strings.Contains(a.Status(), "selected 0x4+8 in Hex") {
		t.Errorf("select: in %s, %#x+%d, %q", center(), off, n, a.Status())
	}
	// The view follows the selection: it was drawn again for it.
	l.until("the selection's rows", func() bool { return drawn() && strings.Contains(frame(), "sel 0x4+8 (asked)") })
	l.press("l", "enter") // [open]: this buffer
	if !strings.Contains(a.Status(), "is the open sample") {
		t.Errorf("open-buffer of the open sample: %q", a.Status())
	}
	if err := os.WriteFile(filepath.Join(dir, "open"), []byte(s.Buffers[1].ID.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	l.press("g", "H")
	l.until("the rows again", drawn)
	l.press("enter") // [open]: the other tab's buffer
	if a.ActiveTab() != 1 {
		t.Fatalf("open-buffer: tab %d, %q", a.ActiveTab(), a.Status())
	}
	l.press("g", "T")
	if a.ActiveTab() != 0 || center() != "Magic" {
		t.Fatalf("back in tab %d, %s", a.ActiveTab(), center())
	}
	l.press("l", "enter") // [more]: the plugin's to answer
	l.until("the event's rows", func() bool { return drawn() && strings.Contains(frame(), "clicks 1") })
	l.press("l", "enter") // [jump32]: the plugin answers with an action
	l.until("the event's jump", func() bool { return center() == "Hex" })
	if a.Hex().Cursor() != 32 {
		t.Errorf("the event's action: cursor %#x", a.Hex().Cursor())
	}

	// The palette and the menu have the view.
	if es := a.pluginViewEntries(); len(es) != 1 || es[0].Title != "Plugin view: Magic (my-view) · "+about || es[0].Args.Name != "my-view" {
		t.Fatalf("palette: %+v", es)
	}
	l.start(a.Run("plugin.view", Args{Name: "my-view"}))
	if center() != "Magic" {
		t.Fatalf("plugin.view shows %s", center())
	}
	a.Render()
	l.start(a.Run("menu.open", Args{}))
	a.Render()
	var titles []string
	for _, it := range a.MenuItems() {
		titles = append(titles, it.Title)
	}
	for _, want := range []string{"Do what this row does", "Ask the plugin to draw again", "Plugin views"} {
		if !slices.Contains(titles, want) {
			t.Errorf("the menu has no %q: %v", want, titles)
		}
	}
	if !strings.Contains(frame(), "PLUGIN ROW") {
		t.Errorf("the menu's heading:\n%s", frame())
	}
	l.press("esc")
	l.until("the view to be idle", drawn)

	// A plugin that hangs: the keys go on working while it is asked,
	// then the sentence is over the rows it drew before, in the status
	// line and under its row in Settings. It is not asked again until
	// the analyst says so.
	plugintest.SetMode(t, dir, "hang-call")
	vh.Stop("my-view")
	l.press("g", "g")
	l.press("g", "H")
	st := a.pvs["my-view"]
	if !st.rendering || !strings.Contains(frame(), "asking…") {
		t.Fatalf("g H: rendering %v\n%s", st.rendering, frame())
	}
	l.press("j", "j", "j")
	if pv.Cursor() != 3 || !st.rendering {
		t.Errorf("the keys while the plugin is asked: cursor %d, rendering %v", pv.Cursor(), st.rendering)
	}
	l.until("the hang's sentence", func() bool { return st.failed })
	const hang = "plugin my-view did not answer view.render within 400ms and was stopped"
	if !strings.Contains(a.Status(), hang) || !strings.Contains(frame(), hang) || !strings.Contains(frame(), "0x0000  4d5a0000") {
		t.Errorf("the hang: %q\n%s", a.Status(), frame())
	}
	if a.set.plug["my-view"].err != hang {
		t.Errorf("under the Settings row: %+v", a.set.plug["my-view"])
	}
	l.send(tea.WindowSizeMsg{Width: 140, Height: 64}) // a new size does not ask a plugin that failed
	if st.rendering {
		t.Error("a plugin that failed was asked again without being told to")
	}
	plugintest.SetMode(t, dir, "ok")
	x, y = cellOf(t, a, pluginview.Redraw)
	l.click(x+1, y)
	l.until("the rows after [draw again]", func() bool {
		return drawn() && !strings.Contains(frame(), hang) && strings.Contains(frame(), "clicks 0")
	})

	// Off: the tab is gone from every sample tab.
	bt = toolBt(t, a, "⚙")
	l.click(bt.X0, headerRows)
	l.until("the Settings page", func() bool { return a.set.loaded && !a.set.loading })
	sv = a.Panel(PanelCenter).view().(*setview.View)
	if !sv.Select("plugin:my-view") {
		t.Fatal("no row for my-view")
	}
	l.press("enter")
	if !strings.Contains(a.Status(), "my-view is switched off: it is not started, and its tab is gone from Analysis") {
		t.Errorf("switched off: %q", a.Status())
	}
	if hasTab(a.samples[0]) || hasTab(a.samples[1]) || len(a.pluginViewEntries()) != 0 {
		t.Error("the tab of a plugin that was switched off is still there")
	}
	if ui, err := readUI(paths.UIPath()); err != nil || len(ui.Plugins) != 0 {
		t.Errorf("ui.toml: %+v %v", ui, err)
	}
	bt = toolBt(t, a, "Analysis")
	l.click(bt.X0, headerRows)
	if strings.Contains(frame(), "Magic") {
		t.Errorf("Analysis still has the tab:\n%s", frame())
	}
}
