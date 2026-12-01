package tui

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"

	"staticbench/internal/code"
	"staticbench/internal/code/funcmap"
	"staticbench/internal/evidence"
	"staticbench/internal/parsers"
	"staticbench/internal/theme"
	"staticbench/internal/triage"
	"staticbench/internal/tui/layout"
	"staticbench/internal/tui/views"
	"staticbench/testdata/gen"
)

// newXrefApp opens gen.XrefPE(bits) with every engine's evidence (the
// native features adapter gives the sb.pe.imports evidence) and feeds the
// funcmap and xrefs jobs' results as the bus would.
func newXrefApp(t *testing.T, bits int) (*App, gen.XrefInfo) {
	t.Helper()
	data, in := gen.XrefPE(bits)
	a := newEvidenceApp(t, data, 160, 48, nil)
	f, err := parsers.Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	m, err := funcmap.Build(context.Background(), data, f)
	if err != nil {
		t.Fatal(err)
	}
	fm := funcMapMsg{ID: a.buf.ID, FuncMaps: triage.FuncMaps{Model: m}}
	a.Update(fm)
	a.Update(scanXrefs(context.Background(), fm, data, a.file))
	a.Render()
	if a.xrefs == nil {
		t.Fatalf("no xref index (err %v)", a.xrefErr)
	}
	return a, in
}

// importKey is the sb.pe.imports evidence for lib!fn.
func importKey(t *testing.T, a *App, imp string) string {
	t.Helper()
	for _, e := range a.ev.All() {
		if e.Kind == evidence.KindFeature && strings.HasSuffix(e.Key, "imports="+imp) {
			return e.Key
		}
	}
	t.Fatalf("no import evidence for %s", imp)
	return ""
}

func inspectorText(a *App) string { return panelText(a, PanelInspector) }
func centerText(a *App) string    { return panelText(a, PanelCenter) }

func panelText(a *App, id layout.ID) string {
	r, _ := a.layout.Rect(id)
	var b strings.Builder
	for _, l := range plain(a) {
		if rs := []rune(l); len(rs) >= r.X+r.W {
			b.WriteString(string(rs[r.X:r.X+r.W]) + "\n")
		}
	}
	return b.String()
}

// An import lists its calling functions (a call
// through its IAT slot and a call through a thunk), every xref is
// tagged, and Enter opens the referencing function on the reference.
func TestXrefImportCallers(t *testing.T) {
	a, in := newXrefApp(t, 64)
	a.selectEvidence(importKey(t, a, "kernel32.dll!GetProcAddress"))
	l := a.xrefList()
	if l.State != "ready" || len(l.To) != 2 {
		t.Fatalf("xrefs %+v", l)
	}
	f1, th := "sub_"+strings.TrimPrefix(fmtHex(in.F1), "0x"), "sub_"+strings.TrimPrefix(fmtHex(in.Thunk), "0x")
	if l.To[0].Text != f1+" +0x7 call" || l.To[1].Text != th+" +0x0 jmp" {
		t.Errorf("rows %+v", l.To)
	}
	for _, r := range l.To {
		if r.Tag != "~" && r.Tag != "=" {
			t.Errorf("untagged %+v", r)
		}
	}
	// The Xrefs view lists them (the Inspector has no xref section);
	// Enter on the first row: f1's listing, the
	// cursor on the call.
	a.focus = PanelCenter
	if !a.showXrefs(a.sampleTab).Seek() {
		t.Fatal("no xref row")
	}
	a.Render()
	if text := centerText(a); !strings.Contains(text, f1+" +0x7") {
		t.Errorf("Xrefs view lacks %q:\n%s", f1+" +0x7", text)
	}
	if text := inspectorText(a); strings.Contains(text, "xrefs to") {
		t.Errorf("the Inspector still has an xref section:\n%s", text)
	}
	pressDrain(a, "enter")
	v := checkFunction(t, a, in.F1, in.F1+0x20, in.F1+7, theme.Selection)
	if ln, _ := v.Cursor(); ln.Mnemonic != "call" {
		t.Errorf("cursor on %q", ln.Text())
	}
	// Ctrl-O comes back: the jump was a history entry.
	if a.hist.at == 0 {
		t.Error("opening an xref is not a history entry")
	}
	// xrefs from fn: the string and the import, each named.
	l = a.xrefList()
	var from []string
	for _, r := range l.From {
		from = append(from, r.Text)
	}
	if got := strings.Join(from, ","); got != `"krnl32.dll" str,GetProcAddress iat` {
		t.Errorf("xrefs from fn: %s", got)
	}
}

// Strings and imports are annotated inline in the function view.
func TestXrefAnnotations(t *testing.T) {
	for _, bits := range []int{64, 32} {
		a, in := newXrefApp(t, bits)
		s := textSection(t, a.file)
		a.cmdJump(Args{HasOffset: true, Offset: s.Offset + int64(in.Refs[1]-in.Text), Length: 1})
		a.focus = PanelCenter
		pressDrain(a, "g", "F")
		frame := strings.Join(plain(a), "\n")
		for _, want := range []string{`; "krnl32.dll"`, "; kernel32.dll!VirtualAlloc"} {
			if !strings.Contains(frame, want) {
				t.Errorf("PE%d: function view lacks %q:\n%s", bits, want, frame)
			}
		}
	}
}

// Disassemble function on a string in .rdata lists the functions that
// reference it, and Enter opens one.
func TestXrefDataHit(t *testing.T) {
	a, in := newXrefApp(t, 64)
	rd, _ := a.file.Section(".rdata")
	a.cmdJump(Args{HasOffset: true, Offset: rd.Offset + 2, Length: 1}) // inside "krnl32.dll"
	a.focus = PanelCenter
	pressDrain(a, "g", "F")
	if !strings.Contains(a.Status(), "referenced by 2 functions") || a.focus != PanelCenter ||
		a.Panel(PanelCenter).view().Name() != "Xrefs" {
		t.Fatalf("status %q focus %s center %s", a.Status(), a.focus, a.Panel(PanelCenter).view().Name())
	}
	if c := centerText(a); !strings.Contains(c, `xrefs to "krnl32.dll" str (3)`) || !strings.Contains(c, "strings[3] +0x0") {
		t.Errorf("Xrefs view:\n%s", c)
	}
	for _, want := range []string{`"krnl32.dll" str`, "entry +0x0", "strings[3] +0x0"} {
		if c := centerText(a); !strings.Contains(c, want) {
			t.Errorf("Xrefs view lacks %q:\n%s", want, c)
		}
	}
	pressDrain(a, "enter")
	checkFunction(t, a, in.F0, in.F0+0x30, in.F0, theme.Selection)
}

// g x on a Dis instruction lists the references to what it references;
// a click on a row opens it; the row's menu offers it.
func TestXrefListMouseMenu(t *testing.T) {
	a, in := newXrefApp(t, 64)
	s := textSection(t, a.file)
	a.cmdJump(Args{HasOffset: true, Offset: s.Offset, Length: 1})
	a.focus = PanelCenter
	pressDrain(a, "g", "F") // f0, the cursor on its lea of "krnl32.dll"
	pressDrain(a, "g", "x") // lists the three references to the string
	if a.focus != PanelCenter || a.Panel(PanelCenter).view().Name() != "Xrefs" || !strings.Contains(a.Status(), "3 xrefs") {
		t.Fatalf("g x: focus %s, status %q", a.focus, a.Status())
	}
	// The row's menu.
	press(a, "g", "m")
	if f := strings.Join(plain(a), "\n"); !strings.Contains(f, "Open referencing function") {
		t.Errorf("xref menu:\n%s", f)
	}
	press(a, "esc")
	// Click the second "to" row (f1's lea).
	r, _ := a.layout.Rect(PanelCenter)
	y := -1
	f1 := "sub_" + strings.TrimPrefix(fmtHex(in.F1), "0x") + " +0x0"
	for i, l := range plain(a) {
		if rs := []rune(l); len(rs) >= r.X+r.W && strings.Contains(string(rs[r.X:r.X+r.W]), f1) {
			y = i
		}
	}
	if y < 0 {
		t.Fatalf("no row %q:\n%s", f1, centerText(a))
	}
	clickDrain(a, r.X+3, y, tea.MouseLeft)
	pressDrain(a, "enter")
	checkFunction(t, a, in.F1, in.F1+0x20, in.F1, theme.Selection)
	// Palette parity: both commands are listed.
	for _, id := range []CommandID{"xref.list", "xref.open"} {
		found := false
		for _, e := range a.Registry().Palette() {
			found = found || e.Command == id
		}
		if !found {
			t.Errorf("%s not in the palette", id)
		}
	}
	if !hasXrefs(a, PanelCenter) {
		t.Error("hasXrefs")
	}
}

// TestXrefsTab: g x opens the Xrefs view, a view of the
// Analysis page, always in its strip: each reference with its address, where it
// is, how it is made and the referencing instruction, and under them
// what the function in Dis refers to. Enter, a double click and g r open
// the referencing function; the Inspector lists the same rows.
func TestXrefsTab(t *testing.T) {
	a, in := newXrefApp(t, 64)
	s := textSection(t, a.file)
	a.cmdJump(Args{HasOffset: true, Offset: s.Offset, Length: 1})
	a.focus = PanelCenter
	// Before anything is picked there is no view, and xref.open says why.
	if ok, why := a.Can("xref.open", Args{Panel: PanelCenter}); ok || !strings.Contains(why, "g x") {
		t.Errorf("xref.open with no list: %v %q", ok, why)
	}
	p := a.Panel(PanelCenter)
	a.Run("view.select", Args{Panel: PanelCenter, View: 6})
	if text := centerText(a); p.view().Name() != "Xrefs" || !strings.Contains(text, "nothing picked yet") {
		t.Errorf("Xrefs before g x: %s\n%s", p.view().Name(), text)
	}
	a.Run("view.select", Args{Panel: PanelCenter, View: 1})
	pressDrain(a, "g", "F") // f0, the cursor on its lea of "krnl32.dll"
	pressDrain(a, "g", "x")
	xv := a.xview
	if xv == nil || p.view() != views.View(xv) || a.focus != PanelCenter {
		t.Fatalf("g x: center %s, focus %s (%q)", p.view().Name(), a.focus, a.Status())
	}
	// It is a view of Analysis: in the strip (always, with no ×),
	// Analysis lit.
	edge := string([]rune(plain(a)[a.headRows()]))
	if !strings.Contains(edge, "Xrefs") || strings.Contains(edge, "×") || strings.Join(litPages(a), ",") != "Analysis" || isPage(xv) {
		t.Errorf("edge %q, lit %q", edge, litPages(a))
	}
	text := centerText(a)
	f0, f1 := "entry", "sub_"+strings.TrimPrefix(fmtHex(in.F1), "0x")
	for _, want := range []string{
		`xrefs  3 to "krnl32.dll" str · `, "address", "where", "how", "instruction",
		`── xrefs to "krnl32.dll" str (3) ──`,
		fmtHex(in.F0), f0 + " +0x0", "rip lea", "lea rcx, [rip+",
		f1 + " +0x0", "strings[3] +0x0", "table ptr",
		"── xrefs from fn " + f0, "= exact  ~ pattern",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("Xrefs view lacks %q:\n%s", want, text)
		}
	}
	st := a.xrefTab()
	l := a.xrefList()
	if len(st.To) != 3 || len(st.To) != len(l.To) || len(st.From) != len(l.From) || len(st.From) == 0 {
		t.Fatalf("view %d to, %d from; Inspector %d, %d", len(st.To), len(st.From), len(l.To), len(l.From))
	}
	if st.To[2].Ins != "" || st.To[0].Ins == "" { // the table's pointer is data
		t.Errorf("instructions %+v", st.To)
	}
	// The cursor is on the first reference and steps over the headings.
	if n, ok := xv.CursorXref(); !ok || n != 0 {
		t.Fatalf("cursor %d %v", n, ok)
	}
	press(a, "k")
	if n, _ := xv.CursorXref(); n != 0 {
		t.Errorf("k from the first row: %d", n)
	}
	press(a, "j", "j", "j") // the fourth reference is the first "from"
	if n, _ := xv.CursorXref(); n != 3 {
		t.Errorf("j j j: row %d", n)
	}
	press(a, "g", "g", "j")
	// Enter opens the referencing function on the reference: f1's lea.
	pressDrain(a, "enter")
	checkFunction(t, a, in.F1, in.F1+0x20, in.F1, theme.Selection)
	// Back is the Xrefs view, with the list as it was.
	pressDrain(a, "ctrl+o")
	if p.view() != views.View(xv) {
		t.Fatalf("Back: center %s", p.view().Name())
	}
	// A double click on a row opens it too; one click moves the cursor.
	r, _ := a.layout.Rect(PanelCenter)
	y := -1
	for i, ln := range plain(a) {
		if rs := []rune(ln); len(rs) >= r.X+r.W && strings.Contains(string(rs[r.X:r.X+r.W]), f0+" +0x0") && i > r.Y+2 {
			y = i
			break
		}
	}
	if y < 0 {
		t.Fatalf("no row for %s:\n%s", f0, centerText(a))
	}
	clickDrain(a, r.X+8, y, tea.MouseLeft)
	if n, _ := xv.CursorXref(); n != 0 || p.view() != views.View(xv) {
		t.Fatalf("one click: row %d, center %s", n, p.view().Name())
	}
	clickDrain(a, r.X+8, y, tea.MouseLeft)
	checkFunction(t, a, in.F0, in.F0+0x30, in.F0, theme.Selection)
	// g r and the palette's command from the view; the menu offers it.
	a.Run("view.select", Args{Panel: PanelCenter, View: 6})
	if p.view() != views.View(xv) {
		t.Fatalf("view 6 is %s", p.view().Name())
	}
	press(a, "g", "m")
	if f := strings.Join(plain(a), "\n"); !strings.Contains(f, "Open referencing function") {
		t.Errorf("xref menu:\n%s", f)
	}
	press(a, "esc")
	pressDrain(a, "g", "r")
	if p.view().Name() != "Dis" {
		t.Errorf("g r: center %s (%q)", p.view().Name(), a.Status())
	}
	// Every heading it draws is explained on hover.
	a.Run("view.select", Args{Panel: PanelCenter, View: 6})
	lines := plain(a)
	for _, word := range []string{"address", "where", "how", "instruction", "rip", "lea"} {
		found := false
		for y := r.Y + 1; y < r.Y+8 && !found; y++ {
			rs := []rune(lines[y])
			if i := strings.Index(string(rs[r.X:r.X+r.W]), word); i >= 0 {
				x := r.X + len([]rune(string(rs[r.X : r.X+r.W])[:i]))
				_, text, ok := a.explainAt(x+1, y)
				found = ok && text != ""
			}
		}
		if !found {
			t.Errorf("hovering %q explains nothing", word)
		}
	}
	// It is always there.
	press(a, "ctrl+w", "c")
	if !slices.Contains(p.Views, views.View(xv)) {
		t.Fatalf("ctrl+w c closed Xrefs (%q)", a.Status())
	}
}

// Code pointers found in data join the seeds, from a new model.
func TestXrefSeeds(t *testing.T) {
	a, in := newXrefApp(t, 64)
	sd, ok := a.CodeModel().SeedAt(in.Loose)
	if !ok || sd.Source&code.SrcDataPtr == 0 {
		t.Errorf("loose function seed %+v %v", sd, ok)
	}
	if s, _ := a.CodeModel().SeedAt(in.F0); s.Source&code.SrcEntry == 0 || s.Source&code.SrcDataPtr == 0 {
		t.Errorf("entry seed %+v", s)
	}
}

// The xrefs job runs on the bus after the funcmap job, and the open does
// not settle before it lands.
func TestXrefJob(t *testing.T) {
	data, in := gen.XrefPE(64)
	p := filepath.Join(t.TempDir(), "sample.bin")
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := OpenSamples(context.Background(), []string{p}, Options{Theme: theme.MonoTheme()})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	ch := make(chan tea.Msg, 1024)
	s.Bus.Attach(chanSender(ch))
	deadline := time.After(30 * time.Second)
	for !s.App.Settled() {
		select {
		case m := <-ch:
			s.App.Update(m)
		case <-deadline:
			t.Fatal("the open did not settle")
		}
	}
	x := s.App.xrefs
	if x == nil || len(x.To(in.SlotAlloc, in.SlotAlloc+1)) != 1 {
		t.Fatalf("xrefs %v (err %v)", x.Summary(), s.App.xrefErr)
	}
	if _, ok := s.App.CodeModel().SeedAt(in.Loose); !ok {
		t.Error("data seeds not merged")
	}
}

// Mockup 9: a string selected, its function open with strings and
// imports named inline, and the Inspector's xrefs to and from.
func TestGoldenXrefs(t *testing.T) {
	for _, sz := range goldenSizes {
		a, in := newXrefApp(t, 64)
		a.Update(tea.WindowSizeMsg{Width: sz[0], Height: sz[1]})
		s := textSection(t, a.file)
		a.cmdJump(Args{HasOffset: true, Offset: s.Offset + int64(in.Refs[1]-in.Text), Length: 1})
		a.focus = PanelCenter
		pressDrain(a, "g", "F")
		rd, _ := a.file.Section(".rdata")
		a.cmdJump(Args{HasOffset: true, Offset: rd.Offset, Length: 1})
		a.Run("view.select", Args{Panel: PanelCenter, View: 5}) // Dis (4 is Fns)
		a.focus = PanelCenter
		a.Run("xref.list", Args{Panel: PanelCenter})
		checkGolden(t, "xrefs", sz[0], sz[1], a.Render())
	}
}
