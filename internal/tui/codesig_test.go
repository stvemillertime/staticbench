package tui

import (
	"context"
	"crypto/sha256"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"
	yara_x "github.com/VirusTotal/yara-x/go"

	"staticbench/internal/abdiff"
	"staticbench/internal/code/codesig"
	"staticbench/internal/corpus"
	"staticbench/internal/evidence"
	"staticbench/internal/index"
	"staticbench/internal/ruletest"
	"staticbench/internal/tui/views/pivot"
	"staticbench/testdata/gen"
)

// variant is fnFixture's function rebuilt: another immediate, call target
// and data after it (the bytes a masked rule wildcards or ignores), or
// another opcode (jne for je) that it must not match.
func variant(imm, call, fill byte, jne bool) []byte {
	t := fnText()
	t[0x10] = imm  // mov eax, imm
	t[0x09] = call // call rel32
	for i := 0x18; i < 0x22; i++ {
		t[i] = fill
	}
	if jne {
		t[0x06] = 0x75
	}
	return gen.PE(gen.PE64, gen.Section(".text", t), gen.Functions(gen.Func{Off: 0, Size: 0x20}, gen.Func{Off: 0x40, Size: 0x10}))
}

type corpusSample struct {
	data      []byte
	mal, good bool
}

// codeHome is an index and store holding samples as PE files.
func codeHome(t *testing.T, samples []corpusSample) (*index.DB, *corpus.Store) {
	t.Helper()
	ctx := context.Background()
	dir := t.TempDir()
	db, err := index.Open(ctx, filepath.Join(dir, "index.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	st, err := corpus.OpenStore(filepath.Join(dir, "store"))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_700_000_000, 0)
	if err := db.Write(ctx, func(tx *index.Tx) error {
		mal, err := tx.AddCorpus(ctx, index.Corpus{Name: "malware", Polarity: index.Mal, Root: "/m"})
		if err != nil {
			return err
		}
		good, err := tx.AddCorpus(ctx, index.Corpus{Name: "goodware", Polarity: index.Good, Root: "/g"})
		if err != nil {
			return err
		}
		g, _, err := tx.BeginGeneration(ctx, "ingest", now)
		if err != nil {
			return err
		}
		for i, s := range samples {
			sha := evidence.BufferID(sha256.Sum256(s.data))
			if _, err := st.Put("", s.data, sha); err != nil {
				return err
			}
			id, _, err := tx.InsertSample(ctx, index.Sample{SHA256: sha, Size: int64(len(s.data)), Format: "pe", IngestedGen: g})
			if err != nil {
				return err
			}
			if s.mal {
				if err := tx.AddMember(ctx, mal, id, fmt.Sprintf("m%d", i), ""); err != nil {
					return err
				}
			}
			if s.good {
				if err := tx.AddMember(ctx, good, id, fmt.Sprintf("g%d", i), "win11"); err != nil {
					return err
				}
			}
		}
		return tx.FinishGeneration(ctx, g, now)
	}); err != nil {
		t.Fatal(err)
	}
	return db, st
}

// newCodeApp opens fnFixture's function view (g F on SB_Code's hit) over
// a corpus where three malware files share the function, relinked, one
// goodware file has a near copy (jne) and one malware file is unrelated.
func newCodeApp(t *testing.T) (*App, *index.DB) {
	t.Helper()
	db, st := codeHome(t, []corpusSample{
		{data: variant(7, 0x40, 'B', false), mal: true},
		{data: variant(9, 0x50, 'C', false), mal: true},
		{data: variant(3, 0x60, 'D', false), mal: true},
		{data: variant(1, 0x33, 'A', true), good: true},
		{data: gen.Random(4096, 9), mal: true},
	})
	a, _, key := newFnApp(t, fnFixture(), fnHit)
	a.wizTester = abdiff.NewTester(&ruletest.Tester{Env: ruletest.Env{DB: db, Store: st}})
	a.pivotDB = db
	a.selectEvidence(key)
	a.focus = PanelEvidence
	pressDrain(a, "g", "F")
	if v := disView(t, a); v.Function() == nil {
		t.Fatalf("no function: %s", a.Status())
	}
	return a, db
}

// A function's masked rule reports mal/good
// counts from an on-demand corpus scan, and "find this code elsewhere"
// lists the matching samples in the Pivot view.
func TestCodeFindElsewhere(t *testing.T) {
	a, _ := newCodeApp(t)
	pressDrain(a, "g", "c")
	s := a.csig.scan
	if s == nil || !s.done {
		t.Fatalf("no finished scan: %q", a.Status())
	}
	if s.err != "" {
		t.Fatalf("scan error %s", s.err)
	}
	rr := s.report.Rule(s.sig.Name)
	if rr == nil || rr.Metrics.TPFiles != 3 || rr.Metrics.FPFiles != 0 || !rr.Sample.Matched {
		t.Fatalf("report %+v", rr)
	}
	if !strings.Contains(a.Status(), "3 mal / 0 good") {
		t.Errorf("status %q", a.Status())
	}
	if !strings.Contains(s.sig.Rule, "is_pe and all of them") {
		t.Errorf("rule:\n%s", s.sig.Rule)
	}
	// The Pivot view lists them, from the index (polarity, format).
	pv, ok := a.panels[PanelInspector].view().(*pivot.View)
	if !ok || pv.Rows() != 3 || !onPivotList(a) || !a.pinned() {
		t.Fatalf("pivot list: %T, focus %s", a.panels[PanelInspector].view(), a.focus)
	}
	res := a.pivotResult(a.sampleTab)
	for _, r := range res.Res.Rows {
		if !r.Mal || r.Good || r.Format != "pe" {
			t.Errorf("row %+v", r)
		}
	}
	pressDrain(a, "z") // the pane zoomed: the head whole
	frame := strings.Join(plain(a), "\n")
	pressDrain(a, "z")
	for _, want := range []string{"find code: entry: 4 blocks", "3 mal / 0 good"} {
		if !strings.Contains(frame, want) {
			t.Errorf("frame lacks %q:\n%s", want, frame)
		}
	}
	// The probes were held for the scan and released.
	if s.release == nil {
		t.Error("no hold")
	}
	// An evidence pivot takes the view back.
	a.showPivot("yara:prod/SB_Code")
	if a.pivotCode || a.pivotResult(a.sampleTab).Title != "" {
		t.Error("evidence pivot still shows the code scan")
	}
}

// Marked blocks, the strict masking level, copy, the cart's masked item
// and g L's way to the wizard.
func TestCodeMarksCartRule(t *testing.T) {
	a, _ := newCodeApp(t)
	v := disView(t, a)
	// g v on the cursor's block (the hit's), then a click on the first
	// block's separator.
	pressDrain(a, "g", "v")
	if got := v.Marked(); len(got) != 1 {
		t.Fatalf("marked %v", got)
	}
	g := v.Function()
	x, y := screenAt(t, a, fmt.Sprintf("── block %#x", g.Blocks[0].Start))
	clickDrain(a, x+3, y, tea.MouseLeft)
	if got := v.Marked(); len(got) != 2 || got[0] != g.Blocks[0].Start {
		t.Fatalf("marked after click %v (status %q)", got, a.Status())
	}
	if !strings.Contains(strings.Join(plain(a), "\n"), "● block") {
		t.Error("marked separator not drawn")
	}
	sig, err := a.codeSig(a.sampleTab)
	if err != nil || sig.Blocks != 2 || sig.Of != 4 {
		t.Fatalf("sig %+v %v", sig, err)
	}
	// ] m: the strict level keeps the immediate (mov eax, 1).
	pressDrain(a, "]", "m")
	if a.csig.level != codesig.MaskAddresses || !strings.Contains(a.Status(), "addresses only") {
		t.Fatalf("level %v %q", a.csig.level, a.Status())
	}
	sig, _ = a.codeSig(a.sampleTab)
	if !strings.Contains(sig.Strings[len(sig.Strings)-1].Hex, "B8 01 00 00 00") {
		t.Errorf("strict pattern %+v", sig.Strings)
	}
	pressDrain(a, "[", "m")
	// g y copies the rule.
	_, c := a.Update(keyMsg("g"))
	drain(a, c)
	_, c = a.Update(keyMsg("y"))
	if c == nil || !strings.Contains(a.Status(), "copied CODE_entry_") {
		t.Errorf("copy: %q", a.Status())
	}
	// g C: the marked blocks go to the cart as masked hex.
	pressDrain(a, "g", "C")
	items := a.cartItems(a.sampleTab)
	if len(items) != 1 || items[0].Kind != 2 || !strings.Contains(items[0].Snippet, "?? [") || !strings.Contains(items[0].Warn, "disasm-masked (operands)") {
		t.Fatalf("cart %+v (status %q)", items, a.Status())
	}
	if f := a.cs.kase.Items[0]; f.Mask != "operands" || f.Span == nil {
		t.Fatalf("item %+v", f)
	}
	// Again: the same cart item, not a second one.
	pressDrain(a, "g", "C")
	if len(a.cs.kase.Items) != 1 {
		t.Fatalf("%d items", len(a.cs.kase.Items))
	}
	// g L before a scan: a new rule from the code alone.
	pressDrain(a, "g", "L")
	if !strings.Contains(a.Status(), "new rule from entry") || a.wiz.draft == nil {
		t.Fatalf("g L before a scan: %q", a.Status())
	}
	// The automatic name ends with the function, so it is not the
	// sample's string rule's name, and the description names it.
	if d := a.wiz.draft; d.Name != fmt.Sprintf("MAL_Win_%x_Code_entry", a.buf.ID[:4]) || d.Meta.Get("description") != "code of entry" ||
		len(a.wiz.problems) != 0 {
		t.Errorf("g L: name %q, status %q, problems %v", d.Name, a.Status(), a.wiz.problems)
	}
	for _, e := range a.wiz.r.Entries {
		if e.Used() != (e.Item.ID == a.cs.kase.Items[0].ID) {
			t.Errorf("g L: %v used %v", e.Item.ID, e.Used())
		}
	}

	// After a scan of the whole function, g L again: its code joins the
	// cart and the draft still names the function.
	v.ClearMarks()
	pressDrain(a, "g", "c")
	if s := a.csig.scan; s == nil || !s.done || s.err != "" {
		t.Fatalf("scan %+v", s)
	}
	pressDrain(a, "g", "L")
	if a.wiz.draft == nil || a.wiz.draft.Meta.Get("description") != "code of entry" {
		t.Fatalf("wizard draft %+v (status %q)", a.wiz.draft, a.Status())
	}
	if n := a.cartCount(); n != 2 {
		t.Errorf("cart %d", n)
	}
}

// Every code command is in a menu (mouse parity) and in the palette.
func TestCodeMenus(t *testing.T) {
	a, _ := newCodeApp(t)
	a.focus = PanelCenter
	press(a, "g", "m")
	_, got := a.MenuOpen()
	for _, want := range []string{"Mark or unmark block", "Find this code elsewhere", "Add as masked hex", "Copy masked code rule", "Next masking level"} {
		if !slices.Contains(got, want) {
			t.Errorf("instruction menu lacks %q: %v", want, got)
		}
	}
	// Running the menu's "Find this code elsewhere" scans.
	i := slices.Index(got, "Find this code elsewhere")
	drain(a, a.runMenuItem(i))
	_, c := a.Update(keyMsg("esc")) // an Update runs the queued scan
	drain(a, c)
	if a.csig.scan == nil || !a.csig.scan.done {
		t.Fatalf("menu find: %q", a.Status())
	}
	pal := a.Registry().Palette()
	for _, id := range []CommandID{"code.find", "code.cart", "code.copy", "code.mark", "code.mask", "code.label"} {
		if !slices.ContainsFunc(pal, func(e PaletteEntry) bool { return e.Command == id }) {
			t.Errorf("palette lacks %s", id)
		}
	}
	// Outside a function view, g c says how to get one.
	a.focus = PanelEvidence
	a.panels[PanelCenter].Active = 0
	a.dis.landed = false
	pressDrain(a, "g", "c")
	if !strings.Contains(a.Status(), "g F on a hit opens one") {
		t.Errorf("status %q", a.Status())
	}
}

// screenAt is the cell where s first appears on screen.
func screenAt(t *testing.T, a *App, s string) (x, y int) {
	t.Helper()
	for i, l := range plain(a) {
		if k := strings.Index(l, s); k >= 0 {
			return len([]rune(l[:k])), i
		}
	}
	t.Fatalf("%q is not on screen", s)
	return 0, 0
}

// g C on marked blocks writes those blocks and a jump over what lies
// between them, as g y's rule does: the item was a
// sweep of everything from the first block to the last, so a block that
// was not marked, and padding, were bytes of the pattern.
func TestCodeCartSkipsGaps(t *testing.T) {
	a, _ := newCodeApp(t)
	v := disView(t, a)
	g := v.Function()
	if len(g.Blocks) < 3 {
		t.Fatalf("%d blocks", len(g.Blocks))
	}
	first, last := g.Blocks[0], g.Blocks[len(g.Blocks)-1]
	for _, b := range []uint64{first.Start, last.Start} {
		x, y := screenAt(t, a, fmt.Sprintf("── block %#x", b))
		clickDrain(a, x+3, y, tea.MouseLeft)
	}
	if got := v.Marked(); len(got) != 2 {
		t.Fatalf("marked %v", got)
	}
	sig, err := a.codeSig(a.sampleTab)
	if err != nil || len(sig.Parts) != 2 || len(sig.Strings) != 1 {
		t.Fatalf("sig %+v %v", sig, err)
	}
	pressDrain(a, "g", "C")
	f := a.cs.kase.Items[0]
	if len(f.Parts) != 2 || f.Parts[0].Offset != f.Span.Offset || f.Parts[1].End() != f.Span.End() {
		t.Fatalf("item %+v", f)
	}
	items := a.cartItems(a.sampleTab)
	if len(items) != 1 || items[0].Problem != "" {
		t.Fatalf("cart %+v", items)
	}
	// The same pattern as the rule g y copies.
	if got, want := items[0].Body, "{ "+strings.Join(strings.Fields(sig.Strings[0].Hex), " ")+" }"; got != want {
		t.Errorf("cart item %s\n     g y is %s", got, want)
	}
	if !strings.Contains(items[0].Body, "[") || !strings.Contains(items[0].Warn, "1 jump") {
		t.Errorf("no jump: %s (%s)", items[0].Body, items[0].Warn)
	}
	// It matches the function with other code between the two blocks,
	// which the sweep's bytes did not.
	data := slices.Clone(a.buf.Data)
	for i := f.Parts[0].End(); i < f.Parts[1].Offset; i++ {
		data[i] ^= 0x5a
	}
	rules, err := yara_x.Compile("rule t { strings: " + items[0].Snippet + " condition: all of them }")
	if err != nil {
		t.Fatal(err)
	}
	for name, b := range map[string][]byte{"the sample": a.buf.Data, "other code between the blocks": data} {
		if res, err := rules.Scan(b); err != nil || len(res.MatchingRules()) != 1 {
			t.Errorf("%s: no match (%v): %s", name, err, items[0].Body)
		}
	}
	// Marked again the same way: the same item. All of the function: one
	// stretch of code, no parts, another item.
	pressDrain(a, "g", "C")
	v.ClearMarks()
	pressDrain(a, "g", "C")
	if its := a.cs.kase.Items; len(its) != 2 || len(its[1].Parts) != 0 {
		t.Fatalf("items %+v", its)
	}
}
