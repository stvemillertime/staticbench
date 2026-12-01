package tui

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"

	"staticbench/internal/cases"
	"staticbench/internal/mutate"
	"staticbench/internal/tui/views"
	"staticbench/internal/wizard/wizhome"
)

// settleJobs runs the jobs a rule tab starts (the setup, the lint) to the end.
func settleJobs(a *App) {
	for range 6 {
		_, c := a.Update(nil)
		drain(a, c)
	}
}

func mutApp(t *testing.T, w, h int) *App {
	t.Helper()
	a := newSampleApp(t, fixtureSample(), w, h, nil)
	a.wizHome = &wizhome.Home{Rulesets: t.TempDir(), Author: "sm"}
	a.cases = cases.Open(filepath.Join(t.TempDir(), "cases"))
	return a
}

// TestMutateFlow: two marked strings open the picker with their text;
// a dropped mutation stays out of the rule and is remembered; Make rule
// opens a rule tab whose rule lints clean and names every input; and Add
// to this rule keeps the rule's strings and adds $mut_ ones.
func TestMutateFlow(t *testing.T) {
	a := mutApp(t, 130, 40)
	press(a, "2", "space", "j", "space")
	_, keys := a.marksOf(Args{})
	if len(keys) != 2 {
		t.Fatalf("marked %d rows", len(keys))
	}
	if ok, why := a.Can("strings.mutate", Args{}); !ok {
		t.Fatalf("strings.mutate: %s", why)
	}
	km, _ := a.marksOf(Args{})
	want := km.MarkedText()
	pressDrain(a, "M")
	got, open := a.MutatePickerOpen()
	if !open || !slices.Equal(got, want) {
		t.Fatalf("picker: open %v, strings %q, want %q", open, got, want)
	}
	p := a.mutPick
	if p.pane != mutPaneList || p.res == nil || p.res.st.Patterns == 0 {
		t.Fatalf("picker: pane %d, counts %+v", p.pane, p.res)
	}
	// Drop "wide" (the first group's first mutation).
	pressDrain(a, "j")
	if r := p.rows[p.cur]; r.m == nil || r.m.ID != "wide" {
		t.Fatalf("the cursor is on %+v", r)
	}
	pressDrain(a, "space")
	if p.picked["wide"] || p.res.pickVer != p.pickVer {
		t.Fatalf("wide still picked, or the counts are old")
	}
	frame := strings.Join(plain(a), "\n")
	for _, w := range []string{"Mutations · 2 strings", "STRINGS", "MUTATIONS", "PREVIEW · wide (UTF-16LE)", "make rule", "patterns"} {
		if !strings.Contains(frame, w) {
			t.Errorf("the picker lacks %q:\n%s", w, frame)
		}
	}
	pressDrain(a, "ctrl+s")
	settleJobs(a)
	if a.mutPick != nil || !a.wizTab().scratch || a.wizTab().wiz.draft == nil {
		t.Fatalf("after Make rule: picker %v, scratch %v (status %q)", a.mutPick != nil, a.wizTab().scratch, a.Status())
	}
	if want := slices.DeleteFunc(mutate.Default(), func(id string) bool { return id == "wide" }); !slices.Equal(a.set.ui.Mutations.Picked, want) {
		t.Errorf("remembered picks: %v", a.set.ui.Mutations.Picked)
	}
	d, r, lint := a.Wizard()
	if !strings.Contains(r.Text, "rule NEW_Mutations_1") || d.Hand == "" {
		t.Fatalf("the rule:\n%s", r.Text)
	}
	if !lint.Compiles || lint.Errors() > 0 {
		t.Errorf("the rule does not lint clean: %+v\n%s", lint, r.Text)
	}
	for _, s := range want {
		if !strings.Contains(r.Text, `of "`+s+`"`) {
			t.Errorf("no comment names %q", s)
		}
	}
	if strings.Contains(r.Text, "wide (UTF-16LE) of") {
		t.Errorf("the dropped mutation is in the rule")
	}
	if !strings.Contains(a.Status(), "NEW_Mutations_1:") || !strings.Contains(a.Status(), "patterns from 2 strings") {
		t.Errorf("status: %q", a.Status())
	}
	before := d.Hand

	// Add to this rule, from the wizard bar's button.
	if !clickWizChip(a, "[+ mutations]") || a.mutPick == nil {
		t.Fatalf("the wizard's [+ mutations] did not open the picker (status %q)", a.Status())
	}
	if p := a.mutPick; p.pane != mutPaneInput || len(p.lines()) != 0 {
		t.Fatalf("rule.mutate: pane %d, strings %q", p.pane, p.lines())
	}
	pasteDrain(a, "VirtualProtect\nNtUnmapViewOfSection\n")
	if got := a.mutPick.lines(); !slices.Equal(got, []string{"VirtualProtect", "NtUnmapViewOfSection"}) {
		t.Fatalf("pasted: %q", got)
	}
	pressDrain(a, "ctrl+r")
	settleJobs(a)
	d, r, lint = a.Wizard()
	if a.mutPick != nil {
		t.Fatalf("Add to this rule: still open (%q)", a.Status())
	}
	for _, l := range strings.Split(before, "\n") {
		if strings.Contains(l, " = ") && !strings.Contains(d.Hand, l) {
			t.Errorf("Add to this rule lost %q", l)
		}
	}
	if !strings.Contains(d.Hand, "$mut_VirtualProtect_") || !strings.Contains(d.Hand, `of "NtUnmapViewOfSection"`) {
		t.Errorf("the added strings:\n%s", d.Hand)
	}
	if !strings.Contains(a.Status(), "the condition already covers them") || !lint.Compiles {
		t.Errorf("status %q, lint %+v", a.Status(), lint)
	}
}

// TestMutateEntries: the string under the cursor (no marks), the menus
// and the Library's button open the picker; Esc closes it; Add to this
// rule is refused in a sample tab with no hand-written rule.
func TestMutateEntries(t *testing.T) {
	a := mutApp(t, 130, 40)
	press(a, "2", "j")
	sv := a.panels[PanelCenter].view()
	key, _ := sv.(interface{ CursorKey() (string, bool) }).CursorKey()
	e, _ := a.ev.Key(key)
	pressDrain(a, "M")
	if got, _ := a.MutatePickerOpen(); !slices.Equal(got, []string{e.Value}) {
		t.Fatalf("the cursor's string: %q, want %q", got, e.Value)
	}
	pressDrain(a, "ctrl+r")
	if a.mutPick == nil || !strings.Contains(a.Status(), "no rule here to add to") && !strings.Contains(a.Status(), "built from the cart") {
		t.Errorf("Add to this rule with no hand rule: %q", a.Status())
	}
	press(a, "esc")
	if a.mutPick != nil {
		t.Fatal("esc did not close the picker")
	}
	// The mark bar's button.
	press(a, "space")
	lines := plain(a)
	found := false
	for y, l := range lines {
		if i := strings.Index(l, "[mutate]"); i >= 0 {
			clickDrain(a, ansi.StringWidth(l[:i])+1, y, tea.MouseLeft)
			found = true
			break
		}
	}
	if !found || a.mutPick == nil {
		t.Fatalf("[mutate] in the mark bar: found %v, open %v (%q)", found, a.mutPick != nil, a.Status())
	}
	press(a, "esc")
	// The menu items.
	has := func(list []menuSpec, id CommandID) bool {
		return slices.ContainsFunc(list, func(m menuSpec) bool { return m.Command == id })
	}
	if !has(menuTable[views.ObjString], "strings.mutate") || !has(panelMenu, "rule.mutate") || !has(menuTable[views.ObjLibrary], "rule.mutate") {
		t.Error("a menu lacks strings.mutate or rule.mutate")
	}
	// The key.
	pressDrain(a, "w", "M")
	if a.mutPick == nil {
		t.Fatal("w M did not open the picker")
	}
	press(a, "esc")
	pressDrain(a, "L") // at 130 columns the header's buttons have a row of their own
	if frame := strings.Join(plain(a), "\n"); !strings.Contains(frame, "sorted by [") {
		t.Errorf("the Library's header is cut:\n%s", frame)
	}
	if !clickWizChip(a, "[+ mutations]") || a.mutPick == nil {
		t.Fatalf("the Library's [+ mutations] did not open the picker (%q)", a.Status())
	}
}

// TestMutatePicksNotKept: a ui.toml that cannot be written is said in the
// rule tab's status line, which comes after the save.
func TestMutatePicksNotKept(t *testing.T) {
	a := mutApp(t, 130, 40)
	blocker := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(blocker, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	a.set.opts.UIPath = filepath.Join(blocker, "ui.toml") // a file is not a folder
	pressDrain(a, "w", "M")
	pasteDrain(a, "kernel32.dll")
	pressDrain(a, "tab", "j", "space", "ctrl+s") // drop "wide", then make the rule
	settleJobs(a)
	if !a.wizTab().scratch || !strings.Contains(a.Status(), "the picks were not kept (not saved:") || !strings.Contains(a.Status(), "NEW_Mutations_1:") {
		t.Errorf("status: %q", a.Status())
	}
}

// TestMutateStaleCounts: the counts of a picker that was closed do not
// land in the next one.
func TestMutateStaleCounts(t *testing.T) {
	a := mutApp(t, 130, 40)
	pressDrain(a, "w", "M")
	_, old := a.Update(tea.PasteMsg{Content: "kernel32.dll"})
	press(a, "esc")
	pressDrain(a, "w", "M")
	p := a.mutPick
	_, c := a.Update(tea.PasteMsg{Content: "VirtualAlloc\nLoadLibraryA"})
	drain(a, old) // the first picker's counts, late
	if p.res != nil && p.res.ver == p.ed.Ver() && p.res.st.Inputs != 2 {
		t.Fatalf("the closed picker's counts landed: %+v", p.res.st)
	}
	drain(a, c)
	if p.res == nil || p.res.st.Inputs != 2 {
		t.Errorf("counts: %+v", p.res)
	}
}

// TestMutatePickerKeys: a group's box picks all of it and a partial group
// reads [-]; all and none; the condition and the PE gate; and a rule over
// too many patterns is refused with the cap named.
func TestMutatePickerKeys(t *testing.T) {
	a := mutApp(t, 130, 40)
	pressDrain(a, "w", "M")
	p := a.mutPick
	pasteDrain(a, "kernel32.dll")
	pressDrain(a, "tab") // to the list, on the first group
	if p.pane != mutPaneList || p.rows[p.cur].m != nil {
		t.Fatalf("pane %d, row %+v", p.pane, p.rows[p.cur])
	}
	pressDrain(a, "space")
	if p.box(p.rows[0]) != "[ ]" {
		t.Errorf("the group's box after space: %s", p.box(p.rows[0]))
	}
	pressDrain(a, "j", "space")
	if p.box(p.rows[0]) != "[-]" || !strings.Contains(strings.Join(plain(a), "\n"), "[-] YARA-X modifiers") {
		t.Errorf("a partial group: %s", p.box(p.rows[0]))
	}
	pressDrain(a, "n")
	if len(p.ids()) != 0 {
		t.Errorf("none left %d picked", len(p.ids()))
	}
	pressDrain(a, "ctrl+s")
	if a.mutPick == nil || !strings.Contains(a.Status(), "pick a mutation first") {
		t.Errorf("Make rule with no pick: %q", a.Status())
	}
	pressDrain(a, "a", "tab", "right", "right", "space")
	if p.n != 3 || !p.pe || p.opts().Condition(10) != "is_pe and 3 of them" {
		t.Errorf("options: n %d, pe %v", p.n, p.pe)
	}
	// Past the cap.
	var many []string
	for i := range 60 {
		many = append(many, fmt.Sprintf("SomeLongerApiName%02dExW", i))
	}
	pasteDrain(a, "\n"+strings.Join(many, "\n"))
	if !p.res.st.OverCap || !strings.Contains(strings.Join(plain(a), "\n"), "over the cap of 5,000") {
		t.Fatalf("over the cap: %+v", p.res.st)
	}
	pressDrain(a, "ctrl+s")
	if a.mutPick == nil || !strings.Contains(a.Status(), "one rule takes 5,000 at most") {
		t.Errorf("Make rule over the cap: %q", a.Status())
	}
}

// TestGoldenMutatePicker: the picker over two marked Strings rows, and
// from New rule from mutations with a pasted list of three.
func TestGoldenMutatePicker(t *testing.T) {
	goldenScenario(t, "mutate_marked", func(a *App) {
		press(a, "2", "space", "j", "space")
		pressDrain(a, "M", "j", "j")
	})
	goldenScenario(t, "mutate_pasted", func(a *App) {
		pressDrain(a, "w", "M")
		pasteDrain(a, "kernel32.dll\nVirtualAlloc\nhttp://evil.example/gate.php\n")
		pressDrain(a, "tab")
		for a.mutPick.rows[a.mutPick.cur].group != "Stack strings (x86/x64)" {
			pressDrain(a, "]")
		}
	})
}

// TestGlossaryOnScreen (the picker's scope): every term the glossary has
// for the mutation picker is drawn by it in some state, every group has
// a sentence, and hovering a mutation's label or a group's name says its
// story.
func TestGlossaryOnScreen(t *testing.T) {
	a := mutApp(t, 160, 48)
	var frames []string
	shot := func() { frames = append(frames, strings.Join(plain(a), "\n")) }
	_, c := a.Update(keyMsg("w"))
	drain(a, c)
	_, c = a.Update(keyMsg("M"))
	drain(a, c)
	_, counts := a.Update(tea.PasteMsg{Content: "ab\nkernel32.dll\nVirtualAlloc\n"})
	shot() // the counts are not in yet
	drain(a, counts)
	pressDrain(a, "tab", "j", "space") // a partial group
	shot()
	for range len(a.mutPick.rows) {
		pressDrain(a, "j")
		shot()
	}
	var many []string
	for i := range 60 {
		many = append(many, fmt.Sprintf("SomeLongerApiName%02dExW", i))
	}
	pressDrain(a, "a")
	pasteDrain(a, strings.Join(many, "\n"))
	shot()
	all := strings.Join(frames, "\n")
	for _, g := range glossary {
		if g.scope != "Mutations" {
			continue
		}
		for _, term := range g.terms {
			if !strings.Contains(all, term) {
				t.Errorf("Mutations: %q is never drawn", term)
			}
		}
	}
	for _, g := range mutate.Groups() {
		if !strings.HasSuffix(mutGroupText[g], ".") {
			t.Errorf("group %q has no sentence", g)
		}
	}
	for _, m := range mutate.All() {
		if m.Story == "" {
			t.Errorf("%s: story %q", m.ID, m.Story)
		}
	}
	// Hover: the first mutation row and the first group row on screen.
	pressDrain(a, "tab", "g")
	lines := plain(a)
	for _, want := range []string{"YARA-X modifiers", mutate.All()[0].Label} {
		hit := false
		for y, l := range lines {
			if i := strings.Index(l, " "+want); i >= 0 && strings.Contains(l, "[") {
				x := len([]rune(l[:i])) + 1
				title, text, ok := a.mutExplainAt(x, y)
				if !ok || title != want || text == "" {
					t.Errorf("hover over %q: %q %q %v", want, title, text, ok)
				}
				hit = true
				break
			}
		}
		if !hit {
			t.Errorf("%q is not on screen", want)
		}
	}
	// F1 explains the picker.
	a.Update(tea.KeyPressMsg{Code: tea.KeyF1})
	if open, _ := a.Explain(); !open || !strings.Contains(strings.Join(plain(a), "\n"), "FALLCHILL") {
		t.Errorf("F1 in the picker: open %v", open)
	}
}
