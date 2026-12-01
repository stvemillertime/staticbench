package tui

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"

	"staticbench/internal/evidence"
	"staticbench/internal/recent"
	"staticbench/internal/theme"
)

// pressRun types keys and runs the commands they return (the picker's
// directory read and file open are tea.Cmds).
func pressRun(a *App, keys ...string) {
	for _, k := range keys {
		_, cmd := a.Update(keyMsg(k))
		drain(a, cmd)
	}
}

func typeRun(a *App, s string) {
	for _, r := range s {
		pressRun(a, string(r))
	}
}

func jumpTo(a *App, off int64) { a.Run("jump.to", Args{Offset: off, HasOffset: true}) }

// TestTrailAcrossTabs: Back and Forward walk one list for the session,
// changing sample tab when the entry is in another one; a switch of tab
// is an entry too; a new jump drops the forward entries.
func TestTrailAcrossTabs(t *testing.T) {
	a := newEvidenceApp(t, fixtureSample(), 98, 22, nil)
	first := a.sampleTab
	jumpTo(a, 0x100)
	second := addFixtureTab(t, a, secondSample(), "/samples/second.exe")
	jumpTo(a, 0x20)
	if n := a.jumps.Len(); n != 4 { // first@0, first@0x100, second@0, second@0x20
		t.Fatalf("trail has %d entries", n)
	}
	press(a, "ctrl+o")
	if a.sampleTab != second {
		t.Fatal("the first Back left the tab")
	}
	wantCursor(t, a, 0)
	press(a, "ctrl+o")
	if a.sampleTab != first || !strings.Contains(a.Status(), "sample 1/2") {
		t.Fatalf("Back did not return to the first tab: tab %d status %q", a.ActiveTab(), a.Status())
	}
	wantCursor(t, a, 0x100)
	if !canForward(a, a.focus) || !canBack(a, a.focus) {
		t.Error("Back and Forward should both apply in the middle of the trail")
	}
	press(a, "ctrl+o")
	wantCursor(t, a, 0)
	press(a, "ctrl+o")
	if a.Status() != "at the oldest jump" || canBack(a, a.focus) {
		t.Errorf("oldest: %q", a.Status())
	}
	press(a, "alt+right", "alt+right", "alt+right")
	if a.sampleTab != second {
		t.Fatal("Forward did not reach the second tab")
	}
	wantCursor(t, a, 0x20)
	press(a, "alt+right")
	if a.Status() != "at the newest jump" || canForward(a, a.focus) {
		t.Errorf("newest: %q", a.Status())
	}
	// Each tab's own stack is what it was: the case saves it.
	if first.hist.Len() != 2 || second.hist.Len() != 2 {
		t.Errorf("tab stacks: %d and %d entries", first.hist.Len(), second.hist.Len())
	}

	// A switch of tab is an entry: Back returns to the tab it left.
	press(a, "g", "1")
	if a.sampleTab != first {
		t.Fatal("g 1")
	}
	press(a, "ctrl+o")
	if a.sampleTab != second {
		t.Error("Back after g 1 did not return to the second tab")
	}
	wantCursor(t, a, 0x20)
	// Back twice, then a new jump: nothing is ahead any more.
	press(a, "ctrl+o", "ctrl+o")
	if a.sampleTab != first {
		t.Fatal("not back in the first tab")
	}
	jumpTo(a, 0x40)
	if canForward(a, a.focus) {
		t.Error("forward entries survived a new jump")
	}
	// The mouse buttons walk the same list.
	a.Update(tea.MouseClickMsg{X: 50, Y: 10, Button: tea.MouseBackward})
	wantCursor(t, a, 0x100)
	a.Update(tea.MouseClickMsg{X: 50, Y: 10, Button: tea.MouseForward})
	wantCursor(t, a, 0x40)
}

// TestTrailUnderSavedHistory: under the session's first jump, Back goes on
// into the history the tab already had, and Forward comes back up.
func TestTrailUnderSavedHistory(t *testing.T) {
	a := newEvidenceApp(t, fixtureSample(), 98, 22, nil)
	// A stack as a case brings it: three places, the tab at the newest.
	for range 2 { // 0x10, then 0x20
		before := a.here()
		p := a.Hex().Pos()
		p.Cur += 0x10
		a.Hex().SetPos(p)
		a.hist.push(before, a.here())
	}
	if a.hist.Len() != 3 || a.jumps.Len() != 0 {
		t.Fatalf("setup: %d and %d", a.hist.Len(), a.jumps.Len())
	}
	jumpTo(a, 0x100)
	press(a, "ctrl+o")
	wantCursor(t, a, 0x20)
	press(a, "ctrl+o")
	wantCursor(t, a, 0x10)
	press(a, "ctrl+o")
	wantCursor(t, a, 0)
	press(a, "alt+right", "alt+right", "alt+right")
	wantCursor(t, a, 0x100)
	press(a, "alt+right")
	if a.Status() != "at the newest jump" {
		t.Errorf("status %q", a.Status())
	}
}

// TestHistoryList: g j lists the trail with the current entry marked;
// Enter or a click goes to an entry and keeps the ones after it.
func TestHistoryList(t *testing.T) {
	a := newEvidenceApp(t, fixtureSample(), 98, 22, nil)
	press(a, "g", "j")
	if open, _, _ := a.HistoryList(); open || a.Status() != "no jumps yet" {
		t.Fatalf("empty history: open %v status %q", open, a.Status())
	}
	first := a.sampleTab
	jumpTo(a, 0x100)
	second := addFixtureTab(t, a, secondSample(), "/samples/second.exe")
	jumpTo(a, 0x20)
	press(a, "g", "j")
	open, rows, sel := a.HistoryList()
	if !open || len(rows) != 4 || sel != 3 || !strings.HasPrefix(rows[3], "▸ ") {
		t.Fatalf("list: open %v sel %d rows %q", open, sel, rows)
	}
	if !strings.Contains(rows[1], "0x100") || !strings.Contains(rows[3], "second.exe") || !strings.Contains(rows[3], "0x20") {
		t.Errorf("rows %q", rows)
	}
	frame := strings.Join(plain(a), "\n")
	if !strings.Contains(frame, "History · 4 of 4") || !strings.Contains(frame, "second.exe") {
		t.Errorf("the list is not drawn:\n%s", frame)
	}
	// Keys go to the list, not the views under it.
	press(a, "k", "k", "enter")
	if open, _, _ := a.HistoryList(); open || a.sampleTab != first {
		t.Fatalf("Enter on entry 2: open %v tab %d", open, a.ActiveTab())
	}
	wantCursor(t, a, 0x100)
	if a.jumps.Len() != 4 || !canForward(a, a.focus) {
		t.Error("going to an entry dropped the ones after it")
	}
	press(a, "alt+right")
	if a.sampleTab != second {
		t.Error("Forward after the list")
	}
	// A click on a row; a click outside closes.
	press(a, "alt+right", "g", "j")
	r := a.histList.rect
	click(a, r.X+5, r.Y+1) // the first row
	if a.sampleTab != first || a.histList != nil {
		t.Fatalf("click on row 1: tab %d", a.ActiveTab())
	}
	wantCursor(t, a, 0)
	press(a, "g", "j")
	click(a, 0, a.h-1)
	if a.histList != nil {
		t.Error("a click outside did not close the list")
	}
	// A spot reached by moving is listed, so the list can return to it.
	press(a, "alt+right", "alt+right", "alt+right", "j", "j")
	press(a, "g", "j")
	if _, rows, _ := a.HistoryList(); len(rows) != 5 {
		t.Errorf("the hand-made spot is not listed: %q", rows)
	}
	press(a, "esc")
	// The palette has it.
	if !slices.ContainsFunc(a.Registry().Palette(), func(e PaletteEntry) bool { return e.Command == "history.list" }) {
		t.Error("no palette entry")
	}
}

// TestTabNumbersAndClose: g 1 … g 9 and alt+1 … alt+9 go to a tab; g q,
// the tab's × and a middle click close one; the last one closes to the
// empty frame.
func TestTabNumbersAndClose(t *testing.T) {
	a := newEvidenceApp(t, fixtureSample(), 98, 22, nil)
	first := a.sampleTab
	second := addFixtureTab(t, a, secondSample(), "/samples/second.exe")
	third := addFixtureTab(t, a, thirdSample(), "/samples/third.exe")
	press(a, "g", "1")
	if a.sampleTab != first {
		t.Fatal("g 1")
	}
	press(a, "g", "3")
	if a.sampleTab != third {
		t.Fatal("g 3")
	}
	press(a, "g", "7")
	if a.sampleTab != third || a.Status() != "3 samples open" {
		t.Errorf("g 7 with three tabs: %q", a.Status())
	}
	if act, ok := a.Keymap().Lookup("alt+2"); !ok || act.Command != "tab.goto" || act.Args.View != 2 {
		t.Errorf("alt+2 resolves to %+v", act)
	}
	// The chord popup lists the digits as one row.
	press(a, "g")
	if e := whichEntry(t, a, "1–9"); e.Label != "Go to sample tab 1–9" {
		t.Errorf("popup row: %+v", e)
	}
	press(a, "esc")

	// Every tab has a close button in the header.
	head := plain(a)[0]
	if strings.Count(head, "×") != 3 || len(a.closeSpans) != 3 {
		t.Fatalf("header %q", head)
	}
	// g q closes the active tab and returns to the one it was reached from.
	press(a, "g", "q")
	if a.Tabs() != 2 || a.sampleTab != first || !strings.HasPrefix(a.Status(), "closed ") {
		t.Fatalf("g q: %d tabs, active %d, status %q", a.Tabs(), a.ActiveTab(), a.Status())
	}
	for _, l := range a.jumps.locs {
		if l.buffer == third.buf.ID {
			t.Error("the closed tab is still in the trail")
		}
	}
	// × on the other tab closes it and leaves the active one alone.
	a.Render()
	click(a, a.closeSpans[1].x0+1, 0)
	if a.Tabs() != 1 || a.sampleTab != first {
		t.Fatalf("×: %d tabs, active %d", a.Tabs(), a.ActiveTab())
	}
	_ = second
	// A middle click on a tab closes it; the last one leaves the empty frame.
	a.Render()
	a.Update(tea.MouseClickMsg{X: a.sampleSpans[0].x0, Y: 0, Button: tea.MouseMiddle})
	if a.Tabs() != 1 || a.buf != nil || a.jumps.Len() != 0 {
		t.Fatalf("last tab: %d tabs, buf %v", a.Tabs(), a.buf != nil)
	}
	if head := plain(a)[0]; !strings.Contains(head, "no sample open") {
		t.Errorf("header %q", head)
	}
	press(a, "g", "q")
	if a.Status() != "no sample open" {
		t.Errorf("g q with nothing open: %q", a.Status())
	}
	// Open… still works there.
	press(a, "o")
	if open, _, _, _ := a.OpenPicker(); !open {
		t.Error("o with no sample open")
	}
}

// TestOpenPicker: o lists the open tabs, the recent files and a
// directory; typing filters, a path lists its directory, Enter opens a
// file in a new tab and adds it to the recent files.
func TestOpenPicker(t *testing.T) {
	dir := t.TempDir()
	if d, err := filepath.EvalSymlinks(dir); err == nil {
		dir = d
	}
	write := func(rel string, data []byte) string {
		p := filepath.Join(dir, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, data, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	pa := write("a.dll", fixtureSample())
	pb := write("b.exe", secondSample())
	pc := write("sub/c.bin", []byte("just some bytes, not an executable\n"))
	write(".hidden", []byte("x"))

	a := newEvidenceApp(t, fixtureSample(), 98, 30, nil)
	a.path = pa
	store := recent.Open(filepath.Join(dir, "home", "recent.toml"))
	a.recent = store

	pressRun(a, "o")
	open, _, rows, sel := a.OpenPicker()
	if !open || rows[0] != "OPEN TABS" || !strings.Contains(rows[1], "a.dll") || sel != 1 {
		t.Fatalf("picker: open %v sel %d rows %q", open, sel, rows)
	}
	if i := slices.Index(rows, "FILES in "+a.picker.tilde(dir)); i != 2 || rows[3] != "sub/" || !strings.HasPrefix(rows[4], "a.dll") || !strings.HasPrefix(rows[5], "b.exe") || len(rows) != 6 {
		t.Fatalf("directory rows (dot files hidden, directories first): %q", rows)
	}
	frame := strings.Join(plain(a), "\n")
	if !strings.Contains(frame, "─ Open ─") || !strings.Contains(frame, "b.exe") {
		t.Errorf("the picker is not drawn:\n%s", frame)
	}

	// Typing filters every section; Enter opens the file in a new tab.
	typeRun(a, "b.e")
	if _, q, rows, sel := a.OpenPicker(); q != "b.e" || len(rows) != 2 || !strings.HasPrefix(rows[sel], "b.exe") {
		t.Fatalf("filter: %q sel %d rows %q", q, sel, rows)
	}
	pressRun(a, "enter")
	if a.picker != nil || a.Tabs() != 2 || a.ActiveTab() != 1 || a.path != pb {
		t.Fatalf("open b.exe: %d tabs, active %d, path %q, status %q", a.Tabs(), a.ActiveTab(), a.path, a.Status())
	}
	if l, err := store.Load(); err != nil || len(l) != 1 || l[0].Path != pb || len(l[0].SHA256) != 64 || l[0].Format != "PE32" {
		t.Fatalf("recent.toml: %+v %v", l, err)
	}
	// Back returns to the tab the file was opened from.
	press(a, "ctrl+o")
	if a.ActiveTab() != 0 {
		t.Error("Back after an open did not return to the first tab")
	}

	// A pasted path lists that directory; ../ goes up; Tab completes.
	pressRun(a, "o")
	_, cmd := a.Update(tea.PasteMsg{Content: filepath.Join(dir, "sub") + "/"})
	drain(a, cmd)
	_, _, rows, sel = a.OpenPicker()
	if len(rows) != 3 || rows[1] != "../" || !strings.HasPrefix(rows[2], "c.bin") || sel != 1 {
		t.Fatalf("sub/: sel %d rows %q", sel, rows)
	}
	pressRun(a, "tab") // on ../: lists the parent
	if _, q, rows, _ := a.OpenPicker(); !strings.HasSuffix(q, "/") || !slices.Contains(rows, "sub/") {
		t.Fatalf("../: query %q rows %q", q, rows)
	}
	pressRun(a, "ctrl+u")
	_, cmd = a.Update(tea.PasteMsg{Content: filepath.Join(dir, "sub") + "/c"})
	drain(a, cmd)
	if _, _, rows, sel := a.OpenPicker(); len(rows) != 2 || !strings.HasPrefix(rows[sel], "c.bin") {
		t.Fatalf("sub/c: %q", rows)
	}
	pressRun(a, "enter")
	if a.Tabs() != 3 || a.path != pc {
		t.Fatalf("open c.bin: %d tabs, path %q, status %q", a.Tabs(), a.path, a.Status())
	}

	// The open files are tabs, not recent files; a closed one is recent.
	pressRun(a, "o")
	if _, _, rows, _ := a.OpenPicker(); slices.Contains(rows, "RECENT") || !strings.Contains(rows[3], "c.bin") {
		t.Fatalf("with every recent file open: %q", rows)
	}
	pressRun(a, "esc", "g", "q", "o")
	_, _, rows, _ = a.OpenPicker()
	i := slices.Index(rows, "RECENT")
	if i < 0 || !strings.Contains(rows[i+1], "c.bin") || !strings.Contains(rows[i+1], "today") {
		t.Fatalf("recent rows: %q", rows)
	}
	// A click on the recent row opens it again.
	a.Render()
	r := a.picker.rect
	_, cmd = a.Update(tea.MouseClickMsg{X: r.X + 6, Y: r.Y + 2 + (i + 1 - a.picker.top), Button: tea.MouseLeft})
	drain(a, cmd)
	if a.Tabs() != 3 || a.path != pc {
		t.Fatalf("click on the recent row: %d tabs, path %q, status %q", a.Tabs(), a.path, a.Status())
	}

	// A tab row switches; a file already open is switched to, not opened twice.
	pressRun(a, "o", "enter")
	if a.ActiveTab() != 0 {
		t.Errorf("Enter on the first tab row: active %d", a.ActiveTab())
	}
	drain(a, a.openPath(pb))
	if a.Tabs() != 3 || a.ActiveTab() != 1 || !strings.Contains(a.Status(), "already open in tab 2") {
		t.Errorf("open an open file: %d tabs, active %d, %q", a.Tabs(), a.ActiveTab(), a.Status())
	}
	// A path that is not there says so; a directory is not opened.
	pressRun(a, "o")
	_, cmd = a.Update(tea.PasteMsg{Content: filepath.Join(dir, "nope", "x.bin")})
	drain(a, cmd)
	pressRun(a, "enter")
	if a.Tabs() != 3 || !strings.HasPrefix(a.Status(), "open x.bin: ") {
		t.Errorf("missing file: %q", a.Status())
	}
	drain(a, a.openPath(filepath.Join(dir, "sub")))
	if a.Tabs() != 3 || !strings.Contains(a.Status(), "directory") {
		t.Errorf("directory: %q", a.Status())
	}
	// Esc and a click outside close it.
	pressRun(a, "o")
	click(a, 0, a.h-1)
	if a.picker != nil {
		t.Error("a click outside did not close the picker")
	}
}

// TestGoldenNav: the history list over two tabs.
func TestGoldenNav(t *testing.T) {
	for _, sz := range goldenSizes {
		a := newEvidenceApp(t, fixtureSample(), sz[0], sz[1], nil)
		press(a, "n", "n")
		jumpTo(a, 0x100)
		addFixtureTab(t, a, secondSample(), "/samples/second.exe")
		jumpTo(a, 0x20)
		press(a, "ctrl+o", "g", "j")
		checkGolden(t, "nav_history", sz[0], sz[1], a.Render())
	}
}

// TestOpenPathInSession: a file opened at run time in a real session gets
// its own tab, scheduler group and jobs, as the files on the command line
// do, and both kinds are in the recent files. Closing its tab cancels the
// group and the session still shuts down cleanly.
func TestOpenPathInSession(t *testing.T) {
	dir := t.TempDir()
	p1, p2 := filepath.Join(dir, "a.dll"), filepath.Join(dir, "b.exe")
	for p, d := range map[string][]byte{p1: fixtureSample(), p2: secondSample()} {
		if err := os.WriteFile(p, d, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	store := recent.Open(filepath.Join(dir, "home", "recent.toml"))
	s, err := OpenSamples(context.Background(), []string{p1}, Options{Theme: theme.MonoTheme(), Recent: store})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := s.Close(); err != nil {
			t.Error(err)
		}
	}()
	a := s.App
	ch := make(chan tea.Msg, 4096)
	s.Bus.Attach(chanSender(ch))
	a.Update(tea.WindowSizeMsg{Width: 98, Height: 22})
	if len(a.recents) != 1 || a.recents[0].Path != p1 {
		t.Fatalf("recent files at start: %+v", a.recents)
	}
	cmd := a.openPath(p2)
	if cmd == nil {
		t.Fatalf("openPath: %q", a.Status())
	}
	a.Update(cmd())
	if a.Tabs() != 2 || a.ActiveTab() != 1 || a.path != p2 || a.group == nil || a.group == a.samples[0].group {
		t.Fatalf("after the open: %d tabs, active %d, status %q", a.Tabs(), a.ActiveTab(), a.Status())
	}
	if l, _ := store.Load(); len(l) != 2 || l[0].Path != p2 || l[1].Path != p1 {
		t.Fatalf("recent.toml: %+v", l)
	}
	// The new tab's strings arrive from its own jobs.
	second := a.sampleTab
	key := evidence.StringValueKey(evidence.EncASCII, "second-sample-marker").String()
	pump(t, a, ch, func() bool { _, ok := second.ev.Key(key); return ok })
	press(a, "ctrl+o")
	if a.ActiveTab() != 0 {
		t.Error("Back did not return to the first tab")
	}
	press(a, "g", "2", "g", "q")
	if a.Tabs() != 1 || a.path != p1 {
		t.Fatalf("after closing: %d tabs, path %q", a.Tabs(), a.path)
	}
}
