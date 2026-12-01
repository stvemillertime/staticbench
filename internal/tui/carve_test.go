package tui

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"

	"staticbench/internal/cases"
	"staticbench/internal/derive"
	"staticbench/internal/derive/brute"
	"staticbench/internal/derive/carve"
	"staticbench/internal/evidence"
	"staticbench/internal/index"
	"staticbench/internal/theme"
	"staticbench/internal/tui/views"
	"staticbench/testdata/gen"
)

// corpusDB is the test index with a few samples known by hash: the
// lookup a carved file's hash gets (the real index answers the rest).
type corpusDB struct {
	*index.DB
	known map[evidence.BufferID]bool
}

func (c corpusDB) SampleBySHA256(_ context.Context, sha evidence.BufferID) (index.Sample, error) {
	if _, ok := c.known[sha]; ok {
		return index.Sample{SHA256: sha}, nil
	}
	return index.Sample{}, index.ErrNotFound
}

// newCarveHarness opens data as a file in the shell with the real YARA-X
// engine pool, a case store and a sidecar store. SB_Stage matches only
// gen's inner PE (StageMarker); SB_Payload only a PE of payloadLen bytes.
func newCarveHarness(t *testing.T, name string, data []byte, payloadLen int, known map[evidence.BufferID]bool, passwords []string) *recipeHarness {
	t.Helper()
	eng := testEngines(t, fmt.Sprintf(`
rule SB_Stage { strings: $a = %q condition: is_pe and $a }
rule SB_Payload { condition: is_pe and filesize == %d }`, gen.StageMarker, payloadLen))
	eng.Lookup = corpusDB{DB: eng.Lookup.(*index.DB), known: known}
	home := t.TempDir()
	h := &recipeHarness{t: t, recipes: filepath.Join(home, "recipes"), kases: cases.Open(filepath.Join(home, "cases"))}
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := OpenSample(context.Background(), p, Options{Theme: theme.MonoTheme(), Engines: eng, Cases: h.kases, Passwords: passwords,
		Derived: derive.Open(filepath.Join(home, "cache")), Recipes: &Recipes{Set: derive.NewSet(), Dir: h.recipes}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	h.a = s.App
	h.a.Update(tea.WindowSizeMsg{Width: 160, Height: 48})
	h.ch = make(chan tea.Msg, 4096)
	s.Bus.Attach(chanSender(h.ch))
	h.settle()
	if !h.a.cv.done {
		t.Fatal("the carver did not run when the sample opened")
	}
	return h
}

// showStruct makes the Structure view the center's active view, with the
// cursor on the carved row that match picks.
func showStruct(t *testing.T, a *App, match func(carveRow) bool) {
	t.Helper()
	p := a.panels[PanelCenter]
	p.Active = slices.Index(p.Views, views.View(a.structView))
	a.focus = PanelCenter
	i := slices.IndexFunc(a.cv.rows, match)
	if i < 0 || !a.structView.SelectCarved(i+1) {
		t.Fatalf("no such carved row among %+v", a.cv.rows)
	}
	a.Render()
}

func objectAt(t *sampleTab, off int64) func(carveRow) bool {
	return func(r carveRow) bool { return r.obj >= 0 && r.member < 0 && t.cv.res.Objects[r.obj].Offset == off }
}

func screenRow(a *App, s string) (x, y int, ok bool) {
	lines := plain(a)
	for i := len(lines) - 1; i >= 0; i-- {
		if c := strings.Index(lines[i], s); c >= 0 {
			return len([]rune(lines[i][:c])), i, true
		}
	}
	return 0, 0, false
}

// TestCarveDoneWhen: the embedded PE in
// gen.DetectPE's overlay opens from the Map strip and from the Structure
// view and shows prevalence, and a zip protected with "infected" expands
// into children. (The carver's fuzz target is in internal/derive/carve;
// the open budget is bench.TestBudgetCarve.)
func TestCarveDoneWhen(t *testing.T) {
	t.Run("the overlay's PE", func(t *testing.T) {
		img, in := gen.DetectPE()
		payload := img[in.PayloadOff:]
		id := evidence.BufferID(sha256.Sum256(payload))
		h := newCarveHarness(t, "detect.exe", img, len(payload), map[evidence.BufferID]bool{id: true}, nil)
		a := h.a
		parent := a.sampleTab
		recipe := derive.SliceRecipe(in.PayloadOff, int64(len(payload)))
		if _, ok := parent.ev.Key("yara:prod/SB_Payload"); ok {
			t.Fatal("SB_Payload matches the outer file: the fixture cannot show what carving adds")
		}
		o, _ := parent.cv.res.At(in.PayloadOff)
		if o == nil || o.Kind != carve.PE || o.Offset != in.PayloadOff || o.End() != int64(len(img)) {
			t.Fatalf("the carver's objects: %+v", parent.cv.res.Objects)
		}
		wantPayload := func(how string) *sampleTab {
			t.Helper()
			h.settle()
			d := a.sampleTab
			if !a.isDerived() || d.buf.ID != id || !bytes.Equal(d.buf.Data, payload) || d.buf.Lineage.Recipe != recipe {
				t.Fatalf("%s: tab %d of %d is not the overlay's PE (%q)", how, a.ActiveTab()+1, a.Tabs(), a.Status())
			}
			return d
		}

		// 1. The Structure view lists it with offset, size, type and the
		// corpus lookup of its hash.
		showStruct(t, a, objectAt(parent, in.PayloadOff))
		for _, want := range []string{"carved (2)", "overlay: data", "PE32 x86", fmt.Sprintf("%#x %s", in.PayloadOff, humanSize(int64(len(payload)))),
			"in the corpus"} {
			if !rowsHave(ansi.Strip(a.Render()), want) {
				t.Errorf("the Structure view does not show %q:\n%s", want, ansi.Strip(a.Render()))
			}
		}
		if obj := a.structView.CursorObject(); obj != views.ObjCarved {
			t.Errorf("the carved row is object %v", obj)
		}
		// X opens it: a derived buffer, scanned like a file, its hash
		// looked up, its rule hits with their prevalence.
		pressRun(a, "X")
		d := wantPayload("X in the Structure view")
		if d.der.corpus != "in the corpus" || !frameHas(a, "in the corpus") {
			t.Errorf("the derived tab's corpus note: %q", d.der.corpus)
		}
		e, ok := d.ev.Key("yara:prod/SB_Payload")
		if !ok || !e.Resolved {
			t.Errorf("auto-scan and prevalence in the carved PE: found %v, entry %+v", ok, e)
		}
		if len(d.der.lineage) != 1 || d.der.lineage[0].Recipe != recipe || d.cs.kase == nil || len(d.cs.kase.Lineage) != 1 {
			t.Errorf("the carved PE's lineage: %+v", d.der.lineage)
		}
		// The carver ran on the derived buffer too: nothing more inside.
		if !d.cv.done || d.carvedCount() != 0 {
			t.Errorf("the carver on the derived buffer: done %v, %d objects", d.cv.done, d.carvedCount())
		}
		h.closeDerived()
		// The parent's Evidence panel has the buffer's group.
		if !frameHas(a, "DERIVED") {
			t.Errorf("no DERIVED group in the parent:\n%s", ansi.Strip(a.Render()))
		}

		// 2. From the Map strip: a double-click on a payload row.
		a.focusHex()
		a.focus = PanelCenter
		a.Render()
		if !a.hexView.MapShown() {
			t.Fatalf("no Map column:\n%s", ansi.Strip(a.Render()))
		}
		x, y, ok := screenRow(a, "ovly ▓▓")
		if !ok {
			t.Fatalf("no payload row on the strip:\n%s", ansi.Strip(a.Render()))
		}
		clickDrain(a, x, y, tea.MouseLeft)
		if a.Tabs() != 1 {
			t.Fatal("one click on the strip opened a tab")
		}
		clickDrain(a, x, y, tea.MouseLeft)
		wantPayload("a double-click on the Map strip")
		h.closeDerived()

		// 3. From the hex cursor: g K anywhere inside the payload, and
		// ] e to get there.
		a.focus = PanelCenter
		a.jumpHex(0, 1)
		pressRun(a, "]", "e")
		if got := int64(a.hexView.Cursor()); got != in.PayloadOff-512 || !strings.Contains(a.Status(), "carved 1 of 2: overlay: data") {
			t.Errorf("] e: cursor %#x, status %q", got, a.Status())
		}
		pressRun(a, "]", "e")
		if got := int64(a.hexView.Cursor()); got != in.PayloadOff || !strings.Contains(a.Status(), "carved 2 of 2: PE32 x86") {
			t.Errorf("] e again: cursor %#x, status %q", got, a.Status())
		}
		a.jumpHex(in.PayloadOff+0x80, 1)
		pressRun(a, "g", "K")
		wantPayload("g K in the hex view")
	})

	t.Run("a zip protected with infected", func(t *testing.T) {
		inner := gen.Carved().Inner
		zip := gen.InfectedZip(inner)
		h := newCarveHarness(t, "sample.zip", zip, 0, nil, nil)
		a := h.a
		parent := a.sampleTab
		if a.file != nil || len(parent.cv.res.Objects) != 1 || !parent.cv.res.Objects[0].Self {
			t.Fatalf("the archive as a file: %+v", parent.cv.res)
		}
		if pw := parent.cv.pw[0]; string(pw) != gen.CarvePassword {
			t.Fatalf("the password list did not open the archive: %q", pw)
		}
		// The Structure view has the archive's own parse (sb.zip,
		// Its entries and features; no object file, so
		// a.file stays nil) and under it the carved archive with its
		// members, which is where the password opens them.
		showStruct(t, a, func(r carveRow) bool { return r.member == 0 })
		for _, want := range []string{"▾ ZIP archive", "entries (2)", "features (8)", "ZIP archive (this file)", `2 members, encrypted · password "infected"`,
			"payload.bin", "deflate · zipcrypto", "note.txt", "stored · zipcrypto"} {
			if !rowsHave(ansi.Strip(a.Render()), want) {
				t.Errorf("the Structure view does not show %q:\n%s", want, ansi.Strip(a.Render()))
			}
		}
		// g E expands it: each member a derived buffer in its own tab,
		// scanned; the analyst stays on the archive.
		pressRun(a, "g", "E")
		h.settle()
		if a.Tabs() != 3 || a.ActiveTab() != 0 || !strings.Contains(a.Status(), "2 members: 2 opened and scanned") {
			t.Fatalf("g E: %d tabs, active %d, status %q", a.Tabs(), a.ActiveTab()+1, a.Status())
		}
		want := fmt.Sprintf(`slice(0x0,%#x) | unzip(entry=0,password="infected")`, len(zip))
		c0, c1 := a.samples[1], a.samples[2]
		if !c0.isDerived() || !bytes.Equal(c0.buf.Data, inner) || c0.buf.Lineage.Recipe != want || c0.buf.Parent.BufferID != parent.buf.ID {
			t.Errorf("child 1: %d bytes, recipe %q, want %q", len(c0.buf.Data), c0.buf.Lineage.Recipe, want)
		}
		if string(c1.buf.Data) != gen.CarveNote || !strings.Contains(c1.buf.Lineage.Recipe, "unzip(entry=1,") {
			t.Errorf("child 2: %q, recipe %q", c1.buf.Data, c1.buf.Lineage.Recipe)
		}
		if _, ok := c0.ev.Key("yara:prod/SB_Stage"); !ok {
			t.Error("auto-scan did not find SB_Stage in the extracted PE")
		}
		if c0.cs.kase == nil || len(c0.cs.kase.Lineage) != 1 || c0.cs.kase.Lineage[0].Recipe != want {
			t.Errorf("child 1's case lineage: %+v", c0.der.lineage)
		}
		if len(parent.der.known) != 2 {
			t.Errorf("the parent lists %d derived buffers", len(parent.der.known))
		}
		for _, s := range []string{"DERIVED", "+SB_Stage", "1 found · 1 new here"} {
			if !frameHas(a, s) {
				t.Errorf("the parent's Evidence panel does not show %q:\n%s", s, ansi.Strip(a.Render()))
			}
		}
		// X on a member row goes to its tab; it is not made twice.
		showStruct(t, a, func(r carveRow) bool { return r.member == 0 })
		pressRun(a, "X")
		h.settle()
		if a.Tabs() != 3 || a.sampleTab != c0 {
			t.Errorf("X on the member: %d tabs, active %d", a.Tabs(), a.ActiveTab()+1)
		}
	})
}

// TestCarvePasswordPrompt: an archive the list does not open says so,
// asks for a password when a member is opened or the archive expanded,
// refuses a wrong one and carries on with the right one.
func TestCarvePasswordPrompt(t *testing.T) {
	inner := gen.Carved().Inner
	zip := gen.InfectedZip(inner)
	h := newCarveHarness(t, "sample.zip", zip, 0, nil, []string{"letmein", "malware"})
	a := h.a
	parent := a.sampleTab
	if _, ok := parent.cv.pw[0]; ok {
		t.Fatal("a wrong password opened the archive")
	}
	showStruct(t, a, func(r carveRow) bool { return r.member == 0 })
	if !frameHas(a, "no password yet (g P)") {
		t.Errorf("the archive row does not ask for a password:\n%s", ansi.Strip(a.Render()))
	}
	// X on a member: the palette asks.
	pressRun(a, "X")
	if !a.PaletteOpen() || a.palette.query != ":password " || a.Tabs() != 1 {
		t.Fatalf("X on a locked member: palette %v, %d tabs (%q)", a.PaletteOpen(), a.Tabs(), a.Status())
	}
	typeRun(a, "nope")
	pressRun(a, "enter")
	h.settle()
	if a.Tabs() != 1 || !strings.Contains(a.Status(), "wrong password") {
		t.Fatalf("a wrong password: %d tabs, status %q", a.Tabs(), a.Status())
	}
	// g P asks again; the right one opens the member that was waiting.
	showStruct(t, a, func(r carveRow) bool { return r.member == 0 })
	pressRun(a, "g", "P")
	if !a.PaletteOpen() || a.palette.query != ":password " {
		t.Fatalf("g P: palette %v", a.PaletteOpen())
	}
	typeRun(a, gen.CarvePassword)
	pressRun(a, "enter")
	h.settle()
	if a.Tabs() != 2 || !bytes.Equal(a.buf.Data, inner) {
		t.Fatalf("the right password: %d tabs, status %q", a.Tabs(), a.Status())
	}
	if string(parent.cv.pw[0]) != gen.CarvePassword || !slices.ContainsFunc(a.passwords, func(p []byte) bool { return string(p) == gen.CarvePassword }) {
		t.Errorf("the password was not kept: %q, list %q", parent.cv.pw[0], a.passwords)
	}
	h.closeDerived()
	showStruct(t, a, func(r carveRow) bool { return r.obj == 0 && r.member < 0 })
	if !frameHas(a, `password "infected"`) || frameHas(a, "no password yet") {
		t.Errorf("the archive row after the password:\n%s", ansi.Strip(a.Render()))
	}
	// The archive itself is the open file: X on its row says so.
	if ok, why := a.Can("derive.open", Args{}); ok || !strings.Contains(why, "this archive is the open file") {
		t.Errorf("X on the archive's own row: %v %q", ok, why)
	}
	if ok, why := a.Can("carve.password", Args{}); !ok {
		t.Errorf("g P on an encrypted archive: %q", why)
	}
}

// TestCarvedRows: everything gen.Carved plants is a carved row; the
// embedded archive's member opens from its row; a carved object's own
// carve finds what is inside it; and every way to the commands works.
func TestCarvedRows(t *testing.T) {
	in := gen.Carved()
	h := newCarveHarness(t, "carved.exe", in.Outer, int(in.PELen), nil, nil)
	a := h.a
	parent := a.sampleTab
	showStruct(t, a, objectAt(parent, in.ZipOff))
	for _, want := range []string{"carved (6)", "ELF64 x86_64", "ZIP archive", "payload.bin", "note.txt", "PDF document", "X.509 certificate",
		"staticbench carve fixture (self-signed)", "overlay: data", "PE32 x86", "not in the corpus"} {
		if !frameHas(a, want) {
			t.Errorf("the Structure view does not show %q:\n%s", want, ansi.Strip(a.Render()))
		}
	}
	// Enter on a carved row goes to its bytes.
	pressRun(a, "enter")
	if got := int64(a.hexView.Cursor()); got != in.ZipOff {
		t.Errorf("enter on the archive row: cursor %#x, want %#x", got, in.ZipOff)
	}
	// The member of the embedded archive, from its row.
	showStruct(t, a, func(r carveRow) bool { return r.member == 0 })
	pressRun(a, "X")
	h.settle()
	want := fmt.Sprintf(`slice(%#x,%#x) | unzip(entry=0,password="infected")`, in.ZipOff, in.ZipLen)
	if !a.isDerived() || !bytes.Equal(a.buf.Data, in.Inner) || a.buf.Lineage.Recipe != want {
		t.Fatalf("X on the member: %q", a.Status())
	}
	if _, ok := a.ev.Key("yara:prod/SB_Stage"); !ok {
		t.Error("auto-scan did not find SB_Stage in the member")
	}
	h.closeDerived()

	// The overlay as a derived buffer: its own carve finds the PE in it.
	showStruct(t, a, objectAt(parent, in.PEOff-512))
	pressRun(a, "X")
	h.settle()
	d := a.sampleTab
	if !a.isDerived() || d.buf.Size != 512+in.PELen || !d.cv.done || d.cv.res == nil || len(d.cv.res.Objects) != 1 ||
		d.cv.res.Objects[0].Offset != 512 || d.cv.res.Objects[0].Kind != carve.PE {
		t.Fatalf("the overlay's own carve: %+v (%q)", d.cv.res, a.Status())
	}
	h.closeDerived()

	// The context menu of a carved row.
	showStruct(t, a, objectAt(parent, in.ZipOff))
	_, y, ok := screenRow(a, "2 members, encrypted")
	cr, _ := a.layout.Rect(PanelCenter)
	if !ok {
		t.Fatal("the archive row is not on screen")
	}
	a.Update(tea.MouseClickMsg{X: cr.X + 12, Y: y, Button: tea.MouseRight})
	a.Render()
	if a.menu == nil || a.menu.head != "CARVED" {
		t.Fatalf("right-click on a carved row: menu %+v", a.menu)
	}
	for _, cmd := range []CommandID{"derive.open", "jump.to", "carve.expand", "carve.password", "view.fold", "cart.toggle"} {
		if !slices.ContainsFunc(a.menu.items, func(it menuItem) bool { return it.cmd == cmd && !it.off }) {
			t.Errorf("the carved row's menu has no enabled %s", cmd)
		}
	}
	pressRun(a, "esc")
	// The bytes menu inside a carved object, and outside one.
	a.focusHex()
	a.jumpHex(in.ELFOff+4, 1)
	a.Render()
	a.openMenu(PanelCenter, nil, 10, 10)
	if !slices.ContainsFunc(a.menu.items, func(it menuItem) bool { return it.cmd == "carve.open" && !it.off }) ||
		!slices.ContainsFunc(a.menu.items, func(it menuItem) bool { return it.cmd == "carve.step" }) {
		t.Error("the bytes menu inside the ELF has no carve items")
	}
	a.menu = nil
	a.jumpHex(0x10, 1)
	a.openMenu(PanelCenter, nil, 10, 10)
	if slices.ContainsFunc(a.menu.items, func(it menuItem) bool { return it.cmd == "carve.open" }) {
		t.Error("the bytes menu in the headers offers to carve")
	}
	a.menu = nil
	if ok, why := a.Can("carve.open", Args{}); ok || !strings.Contains(why, "no carved object here") {
		t.Errorf("Can carve.open in the headers: %v %q", ok, why)
	}
	// The palette has the four commands.
	for _, title := range []string{"Carve: open the embedded file", "Next carved object", "Carve: expand the ZIP archive", "Carve: set the password"} {
		if !slices.ContainsFunc(a.Registry().Palette(), func(e PaletteEntry) bool { return strings.HasPrefix(e.Title, title) }) {
			t.Errorf("no palette entry %q", title)
		}
	}
	// g E inside the embedded archive expands it.
	a.jumpHex(in.ZipOff+8, 1)
	a.focus = PanelCenter
	pressRun(a, "g", "E")
	h.settle()
	if a.Tabs() != 3 || a.ActiveTab() != 0 {
		t.Errorf("g E in the hex view: %d tabs, active %d (%q)", a.Tabs(), a.ActiveTab()+1, a.Status())
	}
}

// TestCarvedXOR: the whole-file XOR scan runs with the carver, and its
// candidates are carved rows that open decoded.
func TestCarvedXOR(t *testing.T) {
	key := []byte{0xde, 0xad, 0xbe, 0xef}
	st := gen.XORed(key)
	h := newCarveHarness(t, "outer.exe", st.Outer, 0, nil, nil)
	a := h.a
	parent := a.sampleTab
	if !parent.xs.scanned || len(parent.xs.hits) != 1 || parent.xs.hits[0].Kind != brute.KindPE {
		t.Fatalf("the XOR scan at open: scanned %v, hits %+v", parent.xs.scanned, parent.xs.hits)
	}
	showStruct(t, a, func(r carveRow) bool { return r.hit == 0 })
	for _, want := range []string{"carved (1)", "XOR-encoded PE", "key 0xdeadbeef"} {
		if !frameHas(a, want) {
			t.Errorf("the Structure view does not show %q:\n%s", want, ansi.Strip(a.Render()))
		}
	}
	pressRun(a, "X")
	h.settle()
	want := fmt.Sprintf("slice(%#x,%#x) | xor(key=0xdeadbeef)", st.Off, len(st.Inner))
	if !a.isDerived() || !bytes.Equal(a.buf.Data, st.Inner) || a.buf.Lineage.Recipe != want {
		t.Fatalf("X on the XOR candidate: %q", a.Status())
	}
	h.closeDerived()
	// g Z lists the same candidate without scanning again, and g K opens
	// it from the hex cursor.
	if cmd := a.Run("xor.scan", Args{}); cmd != nil {
		t.Error("g Z scans again after the carver's scan")
	}
	pressRun(a, "esc")
	a.focusHex()
	a.focus = PanelCenter
	a.jumpHex(st.Off+0x20, 1)
	pressRun(a, "g", "K")
	h.settle()
	if !a.isDerived() || !bytes.Equal(a.buf.Data, st.Inner) {
		t.Errorf("g K on the XOR candidate: %q", a.Status())
	}
}
