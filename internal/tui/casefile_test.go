package tui

import (
	"context"
	"crypto/sha256"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"

	"staticbench/internal/buffer"
	"staticbench/internal/bus"
	"staticbench/internal/cases"
	"staticbench/internal/evidence"
	"staticbench/internal/format"
	"staticbench/internal/theme"
)

// withCases gives a test App a case store in a temporary directory and
// loads every open tab's case from it, as OpenSamples does.
func withCases(t testing.TB, a *App) *cases.Store {
	t.Helper()
	st := cases.Open(filepath.Join(t.TempDir(), "cases"))
	a.cases = st
	for _, tab := range a.allTabs() {
		c, err := st.Load(tab.buf.ID)
		a.applyCase(tab, c, err, false)
	}
	return st
}

// typeText types s into whatever has the keyboard.
func typeText(a *App, s string) {
	for _, r := range s {
		k := string(r)
		if r == ' ' {
			k = "space"
		}
		press(a, k)
	}
}

func itemByID(t *testing.T, a *App, id evidence.CartID) evidence.CartItem {
	t.Helper()
	f, ok := a.cs.kase.Item(id)
	if !ok {
		t.Fatalf("no %v in %+v", id, a.CaseItems())
	}
	return *f
}

// TestCartNote: e on a cart item opens the note editor (the note field
// and nothing else); Enter saves, Esc and a click outside cancel; D
// takes the item out as c does; IDs are never reused.
func TestCartNote(t *testing.T) {
	a := newEvidenceApp(t, fixtureSample(), 98, 22, nil)
	withCases(t, a)
	evFeature(t, a)
	pressDrain(a, "c") // F-0001, a feature
	if len(a.CaseItems()) != 1 || len(a.CartItems()) != 1 {
		t.Fatalf("c: %+v", a.CaseItems())
	}
	press(a, "e")
	if id, open := a.EditorOpen(); !open || id != 1 {
		t.Fatalf("e did not open the note editor: %v %v (%q)", id, open, a.Status())
	}
	typeText(a, "C2 config blob")
	a.Render()
	lines := plain(a)
	if !hasLine(lines, "▸ note     C2 config blob") || !hasLine(lines, "[enter] save  [esc] cancel") {
		t.Errorf("the editor:\n%s", strings.Join(lines, "\n"))
	}
	for _, gone := range []string{"purpose", "severity", "triage"} {
		if hasLine(lines, gone) {
			t.Errorf("the editor still shows %q:\n%s", gone, strings.Join(lines, "\n"))
		}
	}
	pressDrain(a, "enter")
	if _, open := a.EditorOpen(); open || itemByID(t, a, 1).Note != "C2 config blob" || !strings.Contains(a.Status(), "F-0001: note saved") {
		t.Fatalf("enter: %+v %q", a.CaseItems(), a.Status())
	}
	// Esc leaves the note; so does a click outside the overlay.
	press(a, "e")
	typeText(a, " more")
	press(a, "esc")
	if itemByID(t, a, 1).Note != "C2 config blob" || a.Status() != "edit cancelled" {
		t.Errorf("esc: %q %q", itemByID(t, a, 1).Note, a.Status())
	}
	press(a, "e")
	typeText(a, "x")
	a.Render()
	click(a, 0, a.h-1)
	if a.editor != nil || itemByID(t, a, 1).Note != "C2 config blob" {
		t.Error("a click outside did not cancel")
	}
	// A click on [enter] save saves.
	press(a, "e", "ctrl+u")
	typeText(a, "loader")
	a.Render()
	var save editorHit
	for _, h := range a.editor.hits {
		if h.field == -1 {
			save = h
		}
	}
	click(a, save.x0+1, save.y)
	if a.editor != nil || itemByID(t, a, 1).Note != "loader" {
		t.Errorf("[enter] save: %q", itemByID(t, a, 1).Note)
	}
	// e on what is not in the cart says so.
	press(a, "ctrl+w", "l", "g", "g", "e")
	if _, open := a.EditorOpen(); open || !strings.Contains(a.Status(), "not in the cart") {
		t.Errorf("e on plain bytes: %q", a.Status())
	}
	// D takes the item out (ctrl+z puts it back); the next item's ID goes on.
	pressDrain(a, "ctrl+w", "h", "D")
	if len(a.CaseItems()) != 0 || !strings.Contains(a.Status(), "F-0001 out of the cart") {
		t.Fatalf("D: %+v %q", a.CaseItems(), a.Status())
	}
	pressDrain(a, "c")
	if got := a.CaseItems(); len(got) != 1 || got[0].ID != 2 {
		t.Fatalf("the ID was reused: %+v", got)
	}
}

// TestFlagAndMarkKeysGone: flags and marks are removed, so m and ' are no
// keys at all, flag: is no goto kind, and nothing of them is in the
// palette or the tray. f and F, once the flag keys, are the search's next
// and previous match: with nothing searched they
// do nothing.
func TestFlagAndMarkKeysGone(t *testing.T) {
	a := newEvidenceApp(t, fixtureSample(), 98, 22, nil)
	withCases(t, a)
	for _, k := range []string{"m", "'", "] p", "[ p", "] s", "[ s", "m a", "' a", "-"} {
		if cmd := lookup(a, k); cmd != "" {
			t.Errorf("%s is still bound to %s", k, cmd)
		}
	}
	at := a.Hex().Cursor()
	pressDrain(a, "f", "F", "m", "a", "'", "a")
	if len(a.CaseItems()) != 0 || a.editor != nil || a.Hex().Cursor() != at || a.panels[PanelCenter].view().Name() != "Hex" {
		t.Errorf("the keys did something: %+v, view %s", a.CaseItems(), a.panels[PanelCenter].view().Name())
	}
	if got := a.gotoItems("flag:F1"); len(got) != 1 || got[0].runnable {
		t.Errorf("flag: is still a goto kind: %+v", got)
	}
	for _, e := range a.reg.Palette() {
		if strings.HasPrefix(string(e.Command), "flag.add") || strings.HasPrefix(string(e.Command), "flags.") || strings.HasPrefix(string(e.Command), "mark.") {
			t.Errorf("palette still has %s", e.Command)
		}
	}
	if tray := plain(a)[a.h-2]; strings.Contains(tray, "Flags") || !strings.Contains(tray, "Cart 0") {
		t.Errorf("tray %q", tray)
	}
	for _, v := range a.panels[PanelCenter].Views {
		if v.Name() == "Flags" {
			t.Error("the strip still has a Flags view")
		}
	}
	// What is left on screen is explained: the Inspector's "cart N" and a
	// marked row's hover, which no longer names f.
	if _, ok := explainTerm("Inspector", "CART"); !ok {
		t.Error(`Inspector: "cart" has no glossary entry`)
	}
	for _, g := range glossary {
		if strings.Contains(g.text, "and f, c, K and y act") {
			t.Errorf("the glossary still says f acts on marked rows: %q", g.text)
		}
	}
	if n := len(a.panels[PanelCenter].Views); n != 8 {
		t.Errorf("Analysis has %d views, want 8", n)
	}
}

// TestCasePersistence: the cart and the history go to
// cases/<sha256>.case through tea.Cmds (atomic, off the UI goroutine)
// and come back when the sample opens again.
func TestCasePersistence(t *testing.T) {
	home := t.TempDir()
	path := filepath.Join(home, "fixture.dll")
	if err := os.WriteFile(path, fixtureSample(), 0o600); err != nil {
		t.Fatal(err)
	}
	st := cases.Open(filepath.Join(home, "cases"))
	open := func() *Session {
		s, err := OpenSample(context.Background(), path, Options{Theme: theme.MonoTheme(), Cases: st})
		if err != nil {
			t.Fatal(err)
		}
		s.App.Update(tea.WindowSizeMsg{Width: 98, Height: 22})
		s.App.Render()
		return s
	}
	s := open()
	a := s.App
	if !a.cs.ready || a.cs.noSave != "" {
		t.Fatalf("case state %+v", a.cs)
	}
	// c returns no command (the write is queued); Update hands it out.
	pressDrain(a, ":", "0", "x", "4", "0", "8", "enter", "v", "l", "l", "c", "e")
	typeText(a, "xor key")
	pressDrain(a, "enter")
	c, err := st.Load(a.buf.ID)
	if err != nil || c == nil || len(c.Items) != 1 || c.Items[0].Note != "xor key" {
		t.Fatalf("not written by the save command: %+v %v", c, err)
	}
	pressDrain(a, "v", "g", "g", ":", "0", "x", "1", "0", "0", "enter")
	if err := s.Close(); err != nil { // FlushCases writes the history
		t.Fatal(err)
	}
	c, _ = st.Load(a.buf.ID)
	if len(c.History.Entries) < 2 {
		t.Fatalf("history not flushed: %+v", c)
	}

	s2 := open()
	defer s2.Close()
	b := s2.App
	if len(b.CaseItems()) != 1 || b.CaseItems()[0].Note != "xor key" || len(b.CartItems()) != 1 {
		t.Fatalf("not restored: %+v", b.CaseItems())
	}
	pressDrain(b, "ctrl+o")
	if b.Hex().Cursor() == 0 && b.hist.Len() == 0 {
		t.Error("history not restored")
	}
	drain(b, b.Run("jump.to", Args{Item: 1}))
	if p := b.Hex().Pos(); p.Cur != 0x408 || p.Anchor != 0x40a {
		t.Errorf("F-0001 after reopen: %+v", p)
	}
	// The next item continues the IDs.
	pressDrain(b, "1", ":", "0", "x", "2", "0", "enter", "c")
	if n := len(b.CaseItems()); n != 2 || b.CaseItems()[1].ID != 2 {
		t.Errorf("IDs after reopen: %+v", b.CaseItems())
	}
}

// TestRVTEST009FlushWritesAQueuedSave: a change whose write was queued
// as a command the program never ran (the gate's driver had not run it;
// at quit Bubble Tea drops what is pending) is still written by
// FlushCases, and once a queued write has landed there is nothing left
// to flush. It used to find nothing dirty, since saveCase clears the mark
// when it queues the write.
func TestRVTEST009FlushWritesAQueuedSave(t *testing.T) {
	a := newEvidenceApp(t, fixtureSample(), 98, 22, nil)
	st := withCases(t, a)
	evFeature(t, a)
	press(a, "c") // the commands, the queued save among them, are not run
	if len(a.CaseItems()) != 1 || a.cs.dirty || a.cs.queued == 0 {
		t.Fatalf("%d items, dirty %v, queued %d", len(a.CaseItems()), a.cs.dirty, a.cs.queued)
	}
	if c, _ := st.Load(a.buf.ID); c != nil {
		t.Fatal("the case was written before the flush")
	}
	if err := a.FlushCases(); err != nil {
		t.Fatal(err)
	}
	if c, err := st.Load(a.buf.ID); err != nil || c == nil || len(c.Items) != 1 {
		t.Fatalf("after the flush: %+v, %v", c, err)
	}
	// A write that lands clears the mark: the flush has nothing to do.
	pressDrain(a, "j", "c")
	if a.cs.queued != 0 || a.cs.dirty {
		t.Fatalf("after the save landed: queued %d, dirty %v", a.cs.queued, a.cs.dirty)
	}
}

// TestCaseUnreadable: a damaged case is not loaded and never
// overwritten; a newer version's neither.
func TestCaseUnreadable(t *testing.T) {
	for name, content := range map[string]string{
		"damaged": "{not json",
		"newer":   `{"format":"staticbench.case/7","sample":"x"}`,
	} {
		t.Run(name, func(t *testing.T) {
			a := newEvidenceApp(t, fixtureSample(), 98, 22, nil)
			st := cases.Open(t.TempDir())
			if err := os.WriteFile(st.Path(a.buf.ID), []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
			a.cases = st
			c, err := st.Load(a.buf.ID)
			a.applyCase(a.sampleTab, c, err, false)
			if a.cs.noSave == "" || !strings.Contains(a.Status(), "not saved") {
				t.Fatalf("noSave %q status %q", a.cs.noSave, a.Status())
			}
			evFeature(t, a)
			pressDrain(a, "c")
			if len(a.CaseItems()) != 1 {
				t.Fatal("the cart should still work")
			}
			if err := a.FlushCases(); err != nil {
				t.Fatal(err)
			}
			if b, _ := os.ReadFile(st.Path(a.buf.ID)); string(b) != content {
				t.Error("unreadable case overwritten")
			}
		})
	}
}

// TestCaseProvisional: a provisional sample's cart takes nothing until
// its sha256 lands; then its case is read in a tea.Cmd.
func TestCaseProvisional(t *testing.T) {
	a := newEvidenceApp(t, fixtureSample(), 98, 22, nil)
	st := withCases(t, a)
	data := secondSample()
	sum := sha256.Sum256(data)
	pre := cases.New(sum, time.Unix(0, 0))
	pre.Add(evidence.CartItem{Key: "k", Note: "from before"}, time.Unix(0, 0))
	if err := st.Save(pre, 1); err != nil {
		t.Fatal(err)
	}
	buf := evidence.NewBuffer(evidence.BufferID{0xEE}, data, nil)
	buf.Format = format.Sniff(data)
	tab := a.addTab(buf, true, "/samples/big.bin")
	a.Render()
	press(a, "c")
	if len(a.CaseItems()) != 0 || !strings.Contains(a.Status(), "hashing") {
		t.Fatalf("c on a provisional sample: %v %q", a.CaseItems(), a.Status())
	}
	_, cmd := a.Update(bus.DigestsMsg{DigestResult: busDigest(t, buf.ID, data)})
	if tab.cs.ready {
		t.Fatal("case applied on the UI goroutine")
	}
	drain(a, cmd)
	if !tab.cs.ready || len(tab.cs.kase.Items) != 1 || tab.cs.kase.Items[0].Note != "from before" {
		t.Fatalf("provisional case: %+v", tab.cs.kase)
	}
}

// TestCaseAsyncOpen: a pivot sample's case is read in the open's
// tea.Cmd; an in-place open keeps the tab's history (Ctrl-O returns) and
// writes the sample's saved history back ahead of the new entries; O on
// a parked sample gives it a tab with its own entries.
func TestCaseAsyncOpen(t *testing.T) {
	pw := newPivotWorld(t, 160, 48)
	a := pw.a
	st := withCases(t, a)
	second := pw.real[0]
	pre := cases.New(second, time.Unix(0, 0))
	pre.Add(evidence.CartItem{Key: "k", Note: "second's item"}, time.Unix(0, 0))
	pre.History = cases.History{Entries: []cases.Location{{View: "Hex", Cursor: 0x20, Match: -1}}}
	if err := st.Save(pre, 1); err != nil {
		t.Fatal(err)
	}
	pressDrain(a, "c") // a cart item on the first sample
	first := a.buf.ID
	pressDrain(a, "n", "n", "p")
	pv := pw.pivotView(t)
	for i := 0; i < 8; i++ {
		if id, ok := pv.CursorSample(); ok && id == second {
			break
		}
		pressDrain(a, "j")
	}
	pressDrain(a, "enter")
	if a.buf.ID != second {
		t.Fatalf("did not open the second sample in place")
	}
	if len(a.CaseItems()) != 1 || a.CaseItems()[0].Note != "second's item" {
		t.Fatalf("second's case not loaded: %+v", a.CaseItems())
	}
	h := a.caseHistory(a.sampleTab)
	if len(h.Entries) < 2 || h.Entries[0].Cursor != 0x20 {
		t.Errorf("saved history not kept ahead: %+v", h)
	}
	pressDrain(a, "ctrl+o")
	if a.buf.ID != first || len(a.CaseItems()) != 1 || a.CaseItems()[0].Note != "" {
		t.Fatalf("Ctrl-O: back on %v with %+v", a.buf.ID, a.CaseItems())
	}
	// The parked second sample still gets its case written.
	if err := a.FlushCases(); err != nil {
		t.Fatal(err)
	}
	// O on the parked sample: its own tab, its own history.
	pressDrain(a, "O")
	if a.Tabs() != 2 || a.buf.ID != second {
		t.Fatalf("O on the parked sample: %d tabs, on %v", a.Tabs(), a.buf.ID)
	}
	for _, l := range a.hist.locs {
		if l.buffer != second {
			t.Errorf("foreign entry in the new tab's history: %+v", l)
		}
	}
	if len(a.hist.locs) == 0 {
		t.Error("the new tab lost the sample's history")
	}
	// A sample is not detection content: c on a pivot row adds nothing.
	pressDrain(a, "g", "T") // back to the first tab, on its Pivot view
	if a.buf.ID != first {
		t.Fatal("g T")
	}
	pressDrain(a, "3", "7") // Struct, then the Pivot view (the COMPARE group starts at 7)
	pressDrain(a, "c")
	if len(a.CaseItems()) != 1 || !strings.Contains(a.Status(), "a sample is not detection content") {
		t.Errorf("c on a pivot row: %+v %q", a.CaseItems(), a.Status())
	}
}

// TestCartKeys: the Evidence panel's "●" and the Inspector's lines
// follow the case's version.
func TestCartKeys(t *testing.T) {
	a := newEvidenceApp(t, fixtureSample(), 98, 22, nil)
	withCases(t, a)
	evFeature(t, a)
	key := a.sel.key
	if key == "" || a.carted(key) || a.keyItems(key) != nil {
		t.Fatalf("before c: key %q", key)
	}
	pressDrain(a, "c", "e")
	typeText(a, "gate")
	pressDrain(a, "enter")
	if !a.carted(key) || !slices.Equal(a.keyItems(key), []string{"F-0001 · gate"}) {
		t.Fatalf("after c: %v %v", a.carted(key), a.keyItems(key))
	}
	pressDrain(a, "c")
	if a.carted(key) || a.keyItems(key) != nil {
		t.Errorf("after the take-out: %v", a.keyItems(key))
	}
}

func TestGoldenCartNote(t *testing.T) {
	// The note editor over a cart item, a note typed.
	goldenEvidence(t, "cart_note", func(a *App) {
		withCases(t, a)
		evFeature(t, a)
		pressDrain(a, "c", "e")
		typeText(a, "RC4 key schedule")
	})
}

func busDigest(t *testing.T, id evidence.BufferID, data []byte) buffer.DigestResult {
	t.Helper()
	return buffer.DigestResult{ID: id, Digests: digestsOf(t, data)}
}
