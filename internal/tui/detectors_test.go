package tui

import (
	"context"
	"errors"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"

	"staticbench/internal/bus"
	"staticbench/internal/code/funcmap"
	"staticbench/internal/code/region"
	"staticbench/internal/engine/adapters"
	"staticbench/internal/evidence"
	"staticbench/internal/parsers"
	"staticbench/internal/triage"
	"staticbench/internal/tui/views/hex"
	"staticbench/testdata/gen"
)

// newDetectApp opens gen.DetectPE with its evidence and feeds the
// structure, funcmap, xrefs, regions and detectors jobs' results as the
// bus would. before runs after the evidence and before the detectors
// land (to plant FLOSS results).
func newDetectApp(t *testing.T, w, h int, before func(*App)) (*App, gen.DetectInfo) {
	t.Helper()
	data, in := gen.DetectPE()
	a := newEvidenceApp(t, data, w, h, nil)
	f, err := parsers.Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	m, err := funcmap.Build(context.Background(), data, f)
	if err != nil {
		t.Fatal(err)
	}
	if before != nil {
		before(a)
	}
	fm := funcMapMsg{ID: a.buf.ID, FuncMaps: triage.FuncMaps{Model: m}}
	a.Update(fm)
	xm := scanXrefs(context.Background(), fm, data, a.file)
	a.Update(xm)
	a.Update(classifyRegions(a.buf.ID, data, a.file))
	a.Update(detect(context.Background(), fm, xm, data, a.file))
	a.Render()
	if !a.det.done || a.det.regions == nil {
		t.Fatal("detectors did not land")
	}
	return a, in
}

func stackEntry(a *App, text, enc string) (*evidence.Evidence, bool) {
	e, ok := a.ev.Key(evidence.StringValueKey(enc, text).String())
	if !ok {
		return nil, false
	}
	return &e.Evidence, true
}

// A region strip, stack strings, constants
// linked to their functions, boilerplate collapsed.
func TestDetectorsDoneWhen(t *testing.T) {
	a, in := newDetectApp(t, 160, 48, nil)

	// The strip in Hex's Map column.
	if !a.hexView.MapShown() {
		t.Fatalf("no Map column:\n%s", strings.Join(plain(a), "\n"))
	}
	frame := strings.Join(plain(a), "\n")
	for _, want := range []string{"map", "text ██", "rdat ", "ndat ▒▒", "ovly ▓▓", "code", "packed", "payload"} {
		if !strings.Contains(frame, want) {
			t.Errorf("strip lacks %q:\n%s", want, frame)
		}
	}
	tx, _ := a.file.Section(".text")
	if r, ok := a.det.regions.At(tx.Offset); !ok || r.Class != region.Code {
		t.Errorf(".text region %+v", r)
	}

	// Stack strings are string Evidence with a child per run.
	for _, s := range in.Stack {
		enc := evidence.EncASCII
		if s == "kernel32" {
			enc = evidence.EncUTF16LE
		}
		e, ok := stackEntry(a, s, enc)
		if !ok {
			t.Errorf("no evidence for stack string %q", s)
			continue
		}
		if len(e.Children) != 1 || e.Children[0].Source != "stackstr" || e.Children[0].Value != "stack" ||
			!strings.Contains(e.Children[0].Spans[0].Label, "stack in sub_") {
			t.Errorf("%q children %+v", s, e.Children)
		}
		if e.Meta["type"] != "stack" {
			t.Errorf("%q meta %+v", s, e.Meta)
		}
	}

	// Constants are region:const Evidence naming their functions.
	main := "sub_" + strings.TrimPrefix(fmtHex(in.Main), "0x")
	crypt := "sub_" + strings.TrimPrefix(fmtHex(in.Crypt), "0x")
	consts := map[string]*evidence.Evidence{}
	for _, e := range a.ev.Kind(evidence.KindRegion) {
		if strings.HasPrefix(e.Key, "region:const:") {
			consts[e.Value] = &e.Evidence
		}
	}
	for name, fns := range map[string]string{
		"AES S-box": main, "CRC32 table": main + ", " + crypt, "TEA/RC5 golden ratio": main,
		"ror13(LoadLibraryA)": main, "FNV-1 32 offset basis": main, "MurmurHash2 m": crypt,
	} {
		e := consts[name]
		if e == nil {
			t.Errorf("no evidence for %s (have %v)", name, consts)
			continue
		}
		if e.Source != "detectors" || e.Meta["functions"] != fns || len(e.Spans) != 1 {
			t.Errorf("%s: %+v", name, e)
		}
	}
	// A constant in code opens its function with g F.
	a.selectEvidence(consts["ror13(LoadLibraryA)"].Key)
	a.focus = PanelEvidence
	pressDrain(a, "g", "F")
	if g := disView(t, a).Function(); g == nil || g.Func.Start != in.Main {
		t.Fatalf("g F on the constant opened %+v (status %q)", g, a.Status())
	}

	// The CRT stub is collapsed in the Fns view.
	if a.boilerOf(-1, in.Entry).String() != "C runtime" || a.boilerOf(-1, in.Cookie).String() != "C runtime" {
		t.Fatalf("entry %s, cookie %s", a.boilerOf(-1, in.Entry), a.boilerOf(-1, in.Cookie))
	}
	pressDrain(a, "g", "i")
	v := hoodView(t, a)
	frame = strings.Join(plain(a), "\n")
	// Both of them: the entry stub scores nothing and is a function all the same.
	if !strings.Contains(frame, "C runtime: 2 functions collapsed") || !strings.Contains(frame, "2 boilerplate collapsed") {
		t.Errorf("Fns view does not collapse the CRT:\n%s", frame)
	}
	cookie := "sub_" + strings.TrimPrefix(fmtHex(in.Cookie), "0x")
	if strings.Contains(frame, " "+cookie+" ") {
		t.Errorf("the collapsed cookie is listed:\n%s", frame)
	}
	if f, _ := v.CursorFunc(); f.VA != in.Main {
		t.Errorf("first row %+v, want main", f)
	}
	// Enter on the group row lists its functions; g z collapses them again.
	v.Bottom()
	if f, _ := v.CursorFunc(); f.Group != "C runtime" {
		t.Fatalf("last row %+v", f)
	}
	pressDrain(a, "enter")
	if !a.det.showBoiler || !strings.Contains(strings.Join(plain(a), "\n"), "[C runtime]") {
		t.Errorf("enter on the group did not list it:\n%s", strings.Join(plain(a), "\n"))
	}
	pressDrain(a, "g", "z")
	if a.det.showBoiler || !strings.Contains(a.Status(), "collapsed") {
		t.Errorf("g z: show %v, status %q", a.det.showBoiler, a.Status())
	}
}

// ] r and [ r step through regions, a click on the strip moves the
// cursor, and the bytes menu and palette have the commands.
func TestRegionStepMouseMenuPalette(t *testing.T) {
	a, _ := newDetectApp(t, 160, 48, nil)
	a.focus = PanelCenter
	tx, _ := a.file.Section(".text")
	a.jumpHex(tx.Offset, 1)
	pressDrain(a, "]", "r")
	rd, _ := a.file.Section(".rdata")
	// The S-box and CRC table make .rdata's first block high entropy.
	if got := int64(a.hexView.Cursor()); got != rd.Offset || !strings.Contains(a.Status(), "in .rdata") {
		t.Fatalf("] r: cursor %#x, want %#x; status %q", got, rd.Offset, a.Status())
	}
	nd, _ := a.file.Section(".ndata")
	for range 8 {
		if int64(a.hexView.Cursor()) >= nd.Offset {
			break
		}
		pressDrain(a, "]", "r")
	}
	if got := int64(a.hexView.Cursor()); got != nd.Offset || !strings.Contains(a.Status(), "packed in .ndata") {
		t.Errorf("] r to .ndata: cursor %#x, want %#x; status %q", got, nd.Offset, a.Status())
	}
	pressDrain(a, "[", "r")
	if got := int64(a.hexView.Cursor()); got >= nd.Offset || got < rd.Offset {
		t.Errorf("[ r from .ndata: cursor %#x", got)
	}
	// A click on the strip's last row moves the cursor near the end.
	cr, _ := a.layout.Rect(PanelCenter)
	lines := plain(a)
	row := -1
	for i, l := range lines {
		if strings.Contains(l, "ovly ▓▓") {
			row = i
		}
	}
	if row < 0 {
		t.Fatalf("no overlay row:\n%s", strings.Join(lines, "\n"))
	}
	col := strings.Index(lines[row], "ovly ▓▓")
	col = len([]rune(lines[row][:col]))
	clickDrain(a, col, row, tea.MouseLeft)
	if got := int64(a.hexView.Cursor()); got < int64(len(a.buf.Data))*3/4 {
		t.Errorf("a click on the strip put the cursor at %#x of %#x (panel %+v)", got, len(a.buf.Data), cr)
	}
	// The bytes menu.
	a.Update(tea.MouseClickMsg{X: cr.X + 12, Y: cr.Y + 3, Button: tea.MouseRight})
	a.Render()
	fr := strings.Join(plain(a), "\n")
	for _, want := range []string{"Next region", "Previous region"} {
		if !strings.Contains(fr, want) {
			t.Errorf("bytes menu lacks %q:\n%s", want, fr)
		}
	}
	press(a, "esc")
	for _, id := range []CommandID{"region.step", "code.boiler"} {
		found := false
		for _, e := range a.Registry().Palette() {
			found = found || e.Command == id
		}
		if !found {
			t.Errorf("%s not in the palette", id)
		}
	}
	// The row menu in the Fns view offers the boilerplate toggle.
	pressDrain(a, "g", "i")
	v := hoodView(t, a)
	v.Top()
	lines = plain(a)
	for i, l := range lines {
		if strings.Contains(l, "▸") && strings.Contains(l, "sub_") {
			row = i
			break
		}
	}
	a.Update(tea.MouseClickMsg{X: cr.X + 4, Y: row, Button: tea.MouseRight})
	a.Render()
	if fr := strings.Join(plain(a), "\n"); !strings.Contains(fr, "Show or collapse boilerplate") {
		t.Errorf("row menu:\n%s", fr)
	}
	press(a, "esc")
}

// The stack strings' dedupe: a stack string a FLOSS install already found is no
// new string, and gets the run's span as an occurrence, which is what
// Enter shows (FLOSS's own is one byte). The string's
// FLOSS child is what says so, however the install's run ended
// (the slot's gaps said it before, wrongly
// after a crash); with no FLOSS string, all are applied.
func TestStackStringsFLOSSDedupe(t *testing.T) {
	slot := adapters.FLOSSSlot("flogg")
	floss := func(end error) func(*App) {
		return func(a *App) {
			k := evidence.StringValueKey(evidence.EncASCII, "cmd.exe /c whoami")
			e := evidence.New(k, "flogg", "cmd.exe /c whoami")
			e.Meta = map[string]string{"type": "stack", "encoding": "ascii"}
			e.Children = []evidence.Evidence{{Kind: evidence.KindString, Source: "flogg", Value: "stack", Meta: map[string]string{"type": "stack"}}}
			a.Update(bus.EvidenceBatch{Buffer: a.buf.ID, Engine: slot, Impl: "floss", Evidence: []evidence.Evidence{e}})
			a.Update(bus.EvidenceBatch{Buffer: a.buf.ID, Engine: slot, Impl: "floss", Done: true, Err: end})
		}
	}
	a, _ := newDetectApp(t, 120, 40, floss(nil))
	e, ok := stackEntry(a, "cmd.exe /c whoami", evidence.EncASCII)
	if !ok || len(e.Children) != 2 || e.Children[0].Source != "flogg" || e.Children[1].Source != "stackstr" {
		t.Fatalf("FLOSS's stack string %+v", e)
	}
	if sp, known, ok := e.BuildSpan(); !ok || !known || sp.Length <= 1 || sp != e.Children[1].Spans[0] {
		t.Errorf("build span %+v known %v ok %v", sp, known, ok)
	}
	if a.det.stackDup != 1 || a.det.stackKept != 3 {
		t.Errorf("kept %d, dup %d", a.det.stackKept, a.det.stackDup)
	}
	if _, ok := stackEntry(a, "VirtualAlloc", evidence.EncASCII); !ok {
		t.Error("a string FLOSS missed was dropped")
	}
	// A run that crashed after it sent the string: the string is FLOSS's still.
	b, _ := newDetectApp(t, 120, 40, floss(errors.New("floss: exit status 1")))
	if b.det.stackDup != 1 || b.det.stackKept != 3 {
		t.Errorf("a FLOSS that failed: kept %d, dup %d", b.det.stackKept, b.det.stackDup)
	}
	c, _ := newDetectApp(t, 120, 40, nil)
	if c.det.stackDup != 0 || c.det.stackKept != 4 {
		t.Errorf("no FLOSS string: kept %d, dup %d", c.det.stackKept, c.det.stackDup)
	}
}

// The strip's rows: classes by priority, sections, the hits.
func TestStripRows(t *testing.T) {
	a, in := newDetectApp(t, 160, 48, nil)
	rows := mapper{a.sampleTab}.MapRows(40)
	if len(rows) != 40 || rows[0].Off != 0 || rows[39].End != int64(len(a.buf.Data)) {
		t.Fatalf("rows %d, %+v … %+v", len(rows), rows[0], rows[len(rows)-1])
	}
	var k bool
	for _, r := range rows {
		k = k || r.Hit == 'k'
	}
	if !k {
		t.Error("no constant hit marked on the strip")
	}
	if again := (mapper{a.sampleTab}).MapRows(40); &again[0] != &rows[0] {
		t.Error("strip rebuilt with nothing changed")
	}
	_ = in
	if got := stripLabel(".rdata"); got != "rdat" {
		t.Errorf("label %q", got)
	}
	var _ hex.Mapper = mapper{}
}

// Through the real bus: the regions and detectors jobs run after the
// open, and it settles with their evidence in.
func TestDetectorsThroughBus(t *testing.T) {
	data, in := gen.DetectPE()
	s, _ := openSettled(t, data)
	a := s.App
	if a.det.regions == nil || !a.det.done {
		t.Fatalf("regions %v, detectors %v", a.det.regions != nil, a.det.done)
	}
	if _, ok := stackEntry(a, in.Stack[0], evidence.EncASCII); !ok {
		t.Error("no stack string evidence")
	}
	if !strings.Contains(a.det.regions.Summary(), "1 embedded header") {
		t.Errorf("regions %s", a.det.regions.Summary())
	}
}

// The hex view with its Map column, at both golden sizes (the strip only
// fits at the larger).
func TestGoldenRegions(t *testing.T) {
	for _, sz := range goldenSizes {
		a, _ := newDetectApp(t, sz[0], sz[1], nil)
		a.focus = PanelCenter
		a.focusHex()
		checkGolden(t, "regions", sz[0], sz[1], a.Render())
	}
}
