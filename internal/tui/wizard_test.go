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
	"staticbench/internal/index"
	"staticbench/internal/probe"
	"staticbench/internal/rulesets"
	"staticbench/internal/ruletest"
	wizview "staticbench/internal/tui/views/wizard"
	"staticbench/internal/wizard"
	"staticbench/internal/wizard/wizhome"
)

// wizardCart fills the fixture's cart with a string ($s1 krnl32.dll), an
// 8-byte hex selection ($h1) and the imphash feature, as TestCart does.
func wizardCart(t *testing.T, a *App) {
	t.Helper()
	press(a, "2", "j", "j", "j")
	pressDrain(a, "c")
	press(a, "1", "v")
	a.Run("jump.to", Args{Offset: 0x408, Length: 8, HasOffset: true})
	pressDrain(a, "c")
	for _, e := range a.ev.Kind(evidence.KindFeature) {
		if strings.HasPrefix(e.Key, "feature:pe.imphash=") {
			a.Run("jump.to", Args{Key: e.Key})
			drain(a, a.Run("cart.toggle", Args{Panel: PanelInspector}))
		}
	}
	if n := len(a.CartItems()); n != 3 {
		t.Fatalf("cart %d items: %+v", n, a.CartItems())
	}
}

// chipAt is the screen cell of the first chip in the Wizard view whose
// text contains s, on a row that contains row.
func chipAt(t *testing.T, a *App, row, s string) (int, int) {
	t.Helper()
	for y, l := range plain(a) {
		if !strings.Contains(l, row) {
			continue
		}
		at := strings.Index(l, row)
		if i := strings.Index(l[at:], s); i >= 0 {
			return len([]rune(l[:at+i])) + 1, y
		}
	}
	t.Fatalf("no %q on a %q row:\n%s", s, row, strings.Join(plain(a), "\n"))
	return 0, 0
}

// TestWizard: W opens the wizard over the cart with the suggested
// template; ] t, ] c, w n / w x, ] g, ] f and ] n tune the rule and the
// rule text follows; the lint compiles it against the prelude off the UI
// goroutine; i edits the name, metadata and the condition; S is blocked
// until the metadata is valid and the rule compiles, then writes
// rulesets/drafts/<name>.yar; the cart's changes reach the draft;
// clicks on chips, the context menu and the palette run the same
// commands.
func TestWizard(t *testing.T) {
	a := newEvidenceApp(t, fixtureSample(), 199, 48, nil) // the center is 158 wide beside the Cart pane
	withCases(t, a)
	home := t.TempDir()
	a.wizHome = &wizhome.Home{Rulesets: home, Author: "sm"}
	wizardCart(t, a)

	pressDrain(a, "W")
	v := a.WizardView()
	if v == nil || a.panels[PanelCenter].view() != v {
		t.Fatal("W did not show the wizard")
	}
	d, r, lint := a.Wizard()
	if d == nil || d.Template != wizard.FeatureAnchor || !lint.Compiles {
		t.Fatalf("draft %+v lint %+v\n%s", d, lint, r.Text)
	}
	lines := plain(a)
	// The Rules page: the Cart pane with the rule's items ticked, the
	// rule's row under IN PROGRESS, and the wizard in the drawer.
	for _, want := range []string{"CART · fixture.dll · 3 items · [W rule]", `[N of] F-0001 $s1 = "krnl32.dll" ascii`, "ascii+wide  nocase  xor  base64", "IN PROGRESS · 1",
		"● MAL_Win_5057250e · fixture.dll", "↕─ MAL_Win_5057250e in progress · fixture.dll",
		"[i type in it] [T test] [S save] [P publish] [+ A/B] [× close]", "CONDITION 3 of the cart's 3 items · [feature-anchor]",
		`$s1 = "krnl32.dll" ascii`, "guard [is_pe", "TEST · [T run test]",
		"goals     fp_files == 0", "REFERENCES · 1 must match, 0 must not"} {
		if !hasLine(lines, want) {
			t.Errorf("no %q in\n%s", want, strings.Join(lines, "\n"))
		}
	}
	// The lint is under the rule's text: the cursor on it scrolls to it.
	v.SelectRow(wizview.RowLintHead)
	if want := "▸ LINT ✓ compiles · 1 warning · [show the findings] · ⚠ line 14: hex patt"; !hasLine(plain(a), want) {
		t.Errorf("no %q in\n%s", want, strings.Join(plain(a), "\n"))
	}
	v.Top()
	lines = plain(a)
	// The metadata is the rule's own meta section: there is no second
	// list of it.
	if hasLine(lines, "METADATA") || !hasLine(lines, `author = "sm"`) {
		t.Errorf("metadata:\n%s", strings.Join(lines, "\n"))
	}
	if !strings.Contains(r.Text, `pe.imphash() == "`) || !strings.Contains(r.Text, "any of ($s1, $h1)") {
		t.Errorf("rule:\n%s", r.Text)
	}

	// Template, then the string's modifiers and clause.
	pressDrain(a, "]", "t")
	if d, _, _ := a.Wizard(); d.Template != wizard.ConfigBlob {
		t.Errorf("] t: %s", d.Template)
	}
	pressDrain(a, "[", "t", "[", "t")
	if d, r, _ := a.Wizard(); d.Template != wizard.StringsNofM || !strings.Contains(r.Text, "all of ($s1, $h1)") {
		t.Errorf("[ t: %s\n%s", d.Template, r.Text)
	}
	cartItem(a, 2) // F-0002 is $h1 (F-0001 the string)
	pressDrain(a, "w", "n")
	if !strings.Contains(a.status, "only text strings take modifiers") {
		t.Errorf("w n on hex: %q", a.status)
	}
	cartItem(a, 1)
	pressDrain(a, "w", "n")
	if _, r, _ := a.Wizard(); !strings.Contains(r.Text, `$s1 = "krnl32.dll" ascii nocase`) {
		t.Errorf("w n:\n%s", r.Text)
	}
	pressDrain(a, "w", "x")
	if _, r, _ := a.Wizard(); !strings.Contains(r.Text, `$s1 = "krnl32.dll" ascii xor`) || !strings.Contains(a.status, "nocase and base64 off") {
		t.Errorf("w x: %q\n%s", a.status, r.Text)
	}
	pressDrain(a, "]", "c")
	if _, r, _ := a.Wizard(); !strings.Contains(r.Text, "and $s1\n") || !strings.Contains(r.Text, "and $h1\n") {
		t.Errorf("] c (must):\n%s", r.Text)
	}
	pressDrain(a, "]", "c")
	if _, r, _ := a.Wizard(); strings.Contains(r.Text, "$s1") {
		t.Errorf("] c (off):\n%s", r.Text)
	}
	pressDrain(a, "[", "c", "[", "c")
	// The fixture is a 2 KB DLL: is_pe_dll and 256KB by default.
	if d, r, _ := a.Wizard(); d.GuardNow() != "is_pe_dll" || !strings.Contains(r.Text, "is_pe_dll\n        and filesize < 256KB") {
		t.Errorf("auto guard %s:\n%s", d.GuardNow(), r.Text)
	}
	pressDrain(a, "[", "g")
	if d, r, _ := a.Wizard(); d.GuardNow() != "is_pe" || !strings.Contains(r.Text, "is_pe\n") {
		t.Errorf("[ g: %s", d.GuardNow())
	}
	pressDrain(a, "]", "f")
	if d, _, _ := a.Wizard(); d.SizeNow() != 512<<10 {
		t.Errorf("] f: %d", d.SizeNow())
	}
	pressDrain(a, "[", "n")
	if _, r, _ := a.Wizard(); !strings.Contains(r.Text, "any of ($s1, $h1)") {
		t.Errorf("[ n:\n%s", r.Text)
	}

	// The name, then save: blocked until the description is valid.
	// i on the first row types in the rule, on its first line; no box
	// opens over the screen. A name typed there is the rule's name, and
	// the rule is still built from the cart.
	v.SelectRow(wizview.RowTitle)
	pressDrain(a, "i")
	if _, ok := a.WizEditOpen(); ok || a.textEdit == nil {
		t.Fatalf("i on the name: editing %v (%q)", a.textEdit != nil, a.status)
	}
	if line, _ := a.textEdit.ed.Cursor(); line != 1 {
		t.Errorf("i on the name: line %d", line)
	}
	pressDrain(a, "esc")
	old := a.wiz.r.Name
	wizRetype(a, func(s string) string { return strings.Replace(s, "rule "+old, "rule MAL_Test_Gate", 1) })
	if d, _, _ := a.Wizard(); d.Name != "MAL_Test_Gate" || !d.NameSet || d.Hand != "" {
		t.Errorf("name %q set %v hand %v", d.Name, d.NameSet, d.Hand != "")
	}
	// A value out of range blocks the save and takes the cursor to its
	// field; an empty description does not (it is optional).
	wizRetype(a, func(s string) string {
		return wizMetaLine(s, "score", `999`)
	})
	pressDrain(a, "S")
	if !strings.Contains(a.status, "blocked: metadata score") || v.CursorTarget().Field != "score" {
		t.Errorf("S with a score out of range: %q, cursor %+v", a.status, v.CursorTarget())
	}
	// The finding is on the rule's score line, in the lint.
	if !hasLine(plain(a), "✗ line 11: score") {
		t.Errorf("no score finding:\n%s", strings.Join(plain(a), "\n"))
	}
	wizRetype(a, func(s string) string {
		return wizMetaLine(s, "score", `50`)
	})
	wizRetype(a, func(s string) string {
		return wizMetaLine(s, "description", `"Gate string and a hex pattern, for the wizard test"`)
	})
	if d, _, _ := a.Wizard(); d.Hand != "" || d.Meta.Get("description") == "" {
		t.Fatalf("typed metadata: hand %v, description %q", d.Hand != "", d.Meta.Get("description"))
	}
	// A save writes drafts and nowhere else: a folder
	// beside it is not a rule set and gets no copy.
	if err := os.MkdirAll(filepath.Join(home, "team"), 0o700); err != nil {
		t.Fatal(err)
	}
	pressDrain(a, "S")
	path := filepath.Join(home, "drafts", "MAL_Test_Gate.yar")
	b, err := os.ReadFile(path)
	if err != nil || !strings.Contains(a.wiz.saved, "saved drafts/MAL_Test_Gate.yar") || strings.Contains(a.wiz.saved, "team") {
		t.Fatalf("save: %q %v", a.wiz.saved, err)
	}
	if ents, _ := os.ReadDir(filepath.Join(home, "team")); len(ents) != 0 {
		t.Errorf("a copy was written beside drafts: %v", ents[0].Name())
	}
	// The save wrote the test file and ran the unit test (no index: the
	// sample is the only reference, scanned from its mapping).
	if spec, ok, err := ruletest.Load(filepath.Join(home, "drafts", "MAL_Test_Gate"+ruletest.TestSuffix)); err != nil || !ok ||
		len(spec.Match) != 1 || spec.Goals[0] != "fp_files == 0" || !strings.Contains(a.wiz.saved, "MAL_Test_Gate.test.toml") {
		t.Errorf("test file: %+v %v %v %q", spec, ok, err, a.wiz.saved)
	}
	if !strings.HasPrefix(a.status, "unit test: PASS") {
		t.Errorf("unit test on save: %q", a.status)
	}
	if !strings.Contains(string(b), `description = "Gate string and a hex pattern, for the wizard test"`) ||
		!strings.Contains(string(b), `cart_flags = "F-0001,F-0002,F-0003"`) || !strings.Contains(string(b), `$s1 = "krnl32.dll" ascii xor`) {
		t.Errorf("saved:\n%s", b)
	}
	v.SelectRow(wizview.RowSave)
	if !hasLine(plain(a), "saved drafts/MAL_Test_Gate.yar") {
		t.Error("the view does not show the save")
	}
	src, err := rulesets.Load(rulesets.Set{Name: "drafts", Dir: filepath.Join(home, "drafts")}, writeTestPrelude(t, home))
	if err == nil {
		_, err = rulesets.Compile(src, t.TempDir())
	}
	if err != nil {
		t.Fatalf("the drafts set does not compile: %v", err)
	}

	// A hand-written condition the prelude cannot compile: lint shows it,
	// S is blocked.
	// (Typed in the rule's text: a condition typed over makes the text
	// the rule.)
	wizRetype(a, func(s string) string {
		ls := strings.Split(s, "\n")
		i := slices.Index(ls, "    condition:")
		ls[i+1] = "        lnk.is_lnk"
		return strings.Join(ls, "\n")
	})
	pressDrain(a, "esc") // an Update for the lint
	if d, _, l := a.Wizard(); l.Compiles || d.Hand == "" {
		t.Error("lnk compiled")
	}
	lines = plain(a)
	if !hasLine(lines, "✗ does not compile") || !hasLine(lines, "module lnk is not imported by the prelude") {
		t.Errorf("lint:\n%s", strings.Join(lines, "\n"))
	}
	pressDrain(a, "S")
	if !strings.Contains(a.status, "blocked:") || !strings.Contains(a.status, "lint error") {
		t.Errorf("S with lint errors: %q", a.status)
	}
	pressDrain(a, "w", "E")
	pressDrain(a, "esc")
	if d, _, l := a.Wizard(); d.Hand != "" || !l.Compiles {
		t.Errorf("w E restores the generated rule: hand %v %+v", d.Hand != "", l)
	}

	// The cart's changes reach the draft: c in the Cart takes F-0002 out.
	cartItem(a, 2)
	pressDrain(a, "C")
	pressDrain(a, "c")
	if _, r, _ := a.Wizard(); len(r.Entries) != 2 || strings.Contains(r.Text, "$h1") {
		t.Errorf("after c: %d entries\n%s", len(r.Entries), r.Text)
	}

	// y: the item under the cursor, or the whole rule.
	cartItem(a, 1)
	if c := a.Run("cart.copy", Args{}); c == nil || !strings.Contains(a.status, `copied $s1 = "krnl32.dll"`) {
		t.Errorf("y on an item: %q", a.status)
	}
	pressDrain(a, "W")
	v.SelectRow(wizview.RowRule)
	if c := a.Run("cart.copy", Args{}); c == nil || !strings.Contains(a.status, "copied rule MAL_Test_Gate") {
		t.Errorf("y on the rule: %q", a.status)
	}

	// Mouse: the template chip, a modifier chip, the save button.
	v.Top()
	x, y := chipAt(t, a, "CONDITION ", "[strings-n-of-m]")
	clickDrain(a, x, y, tea.MouseLeft)
	if d, _, _ := a.Wizard(); d.Template != wizard.FeatureAnchor {
		t.Errorf("template click: %s", d.Template)
	}
	// The item's chips are the Cart's: a modifier, then the clause.
	x, y = chipAt(t, a, " ascii+wide ", " base64 ")
	clickDrain(a, x+1, y, tea.MouseLeft)
	if _, r, _ := a.Wizard(); !strings.Contains(r.Text, `"krnl32.dll" ascii base64`) {
		t.Errorf("base64 click:\n%s", r.Text)
	}
	x, y = chipAt(t, a, "[N of] F-0001", "[N of")
	clickDrain(a, x, y, tea.MouseLeft)
	if d, _, _ := a.Wizard(); d.Tunes[1].Slot != wizard.SlotRequired {
		t.Errorf("slot click: %+v", d.Tunes[1])
	}
	// Right-click on an item, in the Cart: its menu has the rule's part.
	x, y = chipAt(t, a, "] F-0001", "F-0001")
	a.Update(tea.MouseClickMsg{X: x + 2, Y: y, Button: tea.MouseRight})
	a.Render()
	open, items := a.MenuOpen()
	for _, want := range []string{"Leave out of the rule", "Use only this item in the rule", "Next clause in the rule", "Previous clause in the rule", "Toggle ascii+wide", "Toggle nocase", "Toggle xor", "Toggle base64"} {
		if !open || !slices.Contains(items, want) {
			t.Errorf("item menu %v: no %q in %v", open, want, items)
		}
	}
	press(a, "esc")
	// A click on the rule's score line types there; no box opens.
	v.SelectRow(wizview.RowRule)
	a.Render()
	x, y = chipAt(t, a, "score = 50", "score")
	clickDrain(a, x, y, tea.MouseLeft)
	if _, ok := a.WizEditOpen(); ok || a.textEdit == nil {
		t.Errorf("score click: typing %v (%q)", a.textEdit != nil, a.status)
	}
	clickDrain(a, 1, a.h-1, tea.MouseLeft) // elsewhere: back to the keys
	if a.textEdit != nil {
		t.Error("a click elsewhere did not end the typing")
	}
	press(a, "esc") // the click was on the status line: its history opened (card C-16)

	// The palette runs the same commands.
	press(a, "ctrl+p")
	typeText(a, "Wizard: next template")
	pressDrain(a, "enter")
	if d, _, _ := a.Wizard(); d.Template != wizard.ConfigBlob {
		t.Errorf("palette: %s (%q)", d.Template, a.status)
	}

	// Wizard keys outside the wizard say so.
	press(a, "1")
	pressDrain(a, "]", "t")
	if !strings.Contains(a.status, "W opens it") {
		t.Errorf("] t in hex: %q", a.status)
	}
}

func writeTestPrelude(t *testing.T, home string) string {
	t.Helper()
	p := filepath.Join(home, "prod", "_global", "prelude.yar")
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(rulesets.DefaultPrelude), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// TestWizardNoHome: without a home the wizard runs on the default prelude
// and schema, and S says drafts cannot be saved.
func TestWizardNoHome(t *testing.T) {
	a := newEvidenceApp(t, fixtureSample(), 98, 22, nil)
	withCases(t, a)
	pressDrain(a, "W")
	if !strings.Contains(a.status, "the cart is empty") {
		t.Errorf("W on an empty cart: %q", a.status)
	}
	d, _, l := a.Wizard()
	if d == nil || d.Meta.Get("author") == "" || l.Errors() == 0 {
		t.Fatalf("draft %+v lint %+v", d, l)
	}
	if l.Findings[0].Code != "no_items" {
		t.Errorf("empty rule lint: %+v", l.Findings)
	}
	wizardCart(t, a)
	pressDrain(a, "W")
	wizRetype(a, func(s string) string {
		return wizMetaLine(s, "description", `"a description long enough"`)
	})
	pressDrain(a, "S")
	if !strings.Contains(a.status, "no staticbench home") {
		t.Errorf("S without a home: %q", a.status)
	}
}

// TestGoldenWizard: the wizard over a three-item cart (feature-anchor),
// with the cursor on the string.
func TestGoldenWizard(t *testing.T) {
	goldenEvidence(t, "wizard", func(a *App) {
		a.wizOpts = wizview.Options{} // drawn as the wizard opens: the cart is one row
		withCases(t, a)
		a.wizHome = &wizhome.Home{Author: "sm"} // no rule sets: the default prelude and schema
		wizardCart(t, a)
		pressDrain(a, "W")
		cartItem(a, 1)
		a.Render()
	})
}

// memberProber is a fakeProber whose stored probes matched members.
type memberProber struct {
	fakeProber
	members func(hashes [][32]byte) []index.ProbeMember
	asked   int
}

func (m *memberProber) MalwareMembers(_ context.Context, hashes [][32]byte) ([]index.ProbeMember, error) {
	m.asked++
	return m.members(hashes), nil
}

// TestWizardGuardFromCluster: while the cart's probes run
// the guard is the 2 KB DLL's own (is_pe_dll, 256KB) and the hint says
// so; once they are done, the probes' malware hits choose it — is_pe and
// a bound over the largest member — and narrowing the size by hand names
// the members left out.
func TestWizardGuardFromCluster(t *testing.T) {
	a := newEvidenceApp(t, fixtureSample(), 199, 48, nil) // the center is 158 wide beside the Cart pane
	withCases(t, a)
	mp := &memberProber{}
	a.probes.init(mp)
	a.painted = true
	wizardCart(t, a)
	pressDrain(a, "W")
	pressDrain(a, "[", "t") // strings-n-of-m: $s1 and $h1 counted, the imphash a condition
	specs := mp.specs()
	if len(specs) != 2 {
		t.Fatalf("probes %d", len(specs))
	}
	d, r, _ := a.Wizard()
	if d.Template != wizard.StringsNofM || d.GuardNow() != "is_pe_dll" || !strings.Contains(r.GuardHint(), "2 string probes still running") {
		t.Fatalf("%s %s %q", d.Template, d.GuardNow(), r.GuardHint())
	}
	if !hasLine(plain(a), "guard from this sample; 2 string probes still running") {
		t.Errorf("no hint in\n%s", strings.Join(plain(a), "\n"))
	}

	// Both probes finish: four other malware files matched, one at 900 KB.
	mp.members = func(hashes [][32]byte) []index.ProbeMember {
		var out []index.ProbeMember
		for i, sz := range []int64{64 << 10, 300 << 10, 900 << 10, 40 << 10} {
			m := index.ProbeMember{SampleID: int64(i + 1), Format: "pe", Size: sz}
			for j := range hashes {
				m.Probes = append(m.Probes, j)
			}
			m.SHA256[0] = byte(i + 1)
			out = append(out, m)
		}
		return out
	}
	for _, sp := range specs {
		_, c := a.Update(probe.Update{Status: probe.Status{Hash: sp.Hash, State: probe.Done, Mal: 5}})
		drain(a, c)
	}
	d, r, _ = a.Wizard()
	if d.GuardNow() != "is_pe" || d.SizeNow() != 2<<20 || !strings.Contains(r.Text, "is_pe\n        and filesize < 2MB") {
		t.Fatalf("cluster guard %s %d:\n%s", d.GuardNow(), d.SizeNow(), r.Text)
	}
	if want := "guard from 5 cluster members (≥ 2 of 2 probed strings; pe 5)"; !hasLine(plain(a), want) {
		t.Errorf("no %q in\n%s", want, strings.Join(plain(a), "\n"))
	}
	asked := mp.asked
	pressDrain(a, "[", "f", "[", "f") // 2MB → 1MB → 512KB
	if d, r, _ := a.Wizard(); d.SizeNow() != 512<<10 || !strings.Contains(r.GuardHint(), "1 cluster member is larger than 512KB") || !r.HintWarns() {
		t.Errorf("size hint %d %q", d.SizeNow(), r.GuardHint())
	}
	if mp.asked != asked {
		t.Errorf("the members were read again (%d → %d) with no probe change", asked, mp.asked)
	}
}
