package tui

// The R5 UX review's mechanical checks. A check that
// holds runs; one that found a finding is skipped with its ID until the
// fix branch removes the skip.

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"staticbench/internal/triage"
	"staticbench/internal/wizard/wizhome"
	"staticbench/testdata/gen"
	"strconv"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"
)

// rvOverlays open each overlay that takes the keys in front of the
// keymap (App.keyPress), on the evidence fixture at 120×40.
var rvOverlays = []struct {
	name string
	keys []string
	open func(a *App) bool
}{
	{"explain", []string{"f1"}, func(a *App) bool { return a.explain != nil }},
	{"filter", []string{"/"}, func(a *App) bool { return a.filter != nil }},
	{"palette", []string{"ctrl+p"}, func(a *App) bool { return a.palette != nil }},
	{"key sheet", []string{"?"}, func(a *App) bool { return a.sheet != nil }},
	{"open picker", []string{"o"}, func(a *App) bool { return a.picker != nil }},
	{"menu", []string{"shift+f10"}, func(a *App) bool { return a.menu != nil }},
	{"note editor", []string{"2", "j", "c", "e"}, func(a *App) bool { return a.editor != nil }},
	{"recipe editor", []string{"v", "l", "l", "l", "g", "X"}, func(a *App) bool { return a.recipeEd != nil }},
	{"xor list", []string{"v", "l", "l", "l", "g", "B"}, func(a *App) bool { return a.xor != nil }},
}

// TestRVUX001QuitFromEveryOverlay: ctrl+q and ctrl+c quit whatever is in
// front, as the key sheet's EVERYWHERE section says ("ctrl+c/q Quit").
// Each overlay's key handler calls app.quit itself: on ctrl+c only, and
// Explain's and the filter's not even on that.
func TestRVUX001QuitFromEveryOverlay(t *testing.T) {
	for _, o := range rvOverlays {
		for _, quit := range []tea.KeyPressMsg{{Code: 'q', Mod: tea.ModCtrl}, {Code: 'c', Mod: tea.ModCtrl}} {
			a := newEvidenceApp(t, fixtureSample(), 120, 40, nil)
			a.Run("panel.focus", Args{Panel: PanelCenter})
			pressDrain(a, o.keys...)
			if !o.open(a) {
				t.Errorf("%s: %v did not open it", o.name, o.keys)
				continue
			}
			_, cmd := a.Update(quit)
			if cmd == nil {
				t.Errorf("%s: %s returned nothing", o.name, quit.String())
				continue
			}
			if _, ok := cmd().(tea.QuitMsg); !ok {
				t.Errorf("%s: %s does not quit", o.name, quit.String())
			}
		}
	}
}

// rvSynonyms are pairs of words for one thing: a command's hints use one
// side of each pair, never both.
var rvSynonyms = [][2]*regexp.Regexp{
	{regexp.MustCompile(`\bmark\b`), regexp.MustCompile(`\bselect\b`)},
	{regexp.MustCompile(`\bjump\b`), regexp.MustCompile(`\bgo\b`)},
}

// TestRVUX002VerbsAgree: the same key runs the same command everywhere
// (one keymap), and its hint says it in the same words. Space and a tick
// a row: "mark" in Strings and Common, "select" in Pivot and Near;
// Enter is "jump to it" in six lists and "go to
// it" in two.
func TestRVUX002VerbsAgree(t *testing.T) {
	a := newApp(t, 98, 22)
	labels := map[CommandID][]string{}
	for _, hs := range hintTable {
		for _, h := range hs {
			act, ok := a.Keymap().Lookup(h.Key)
			if !ok || h.Label == "" {
				continue
			}
			labels[act.Command] = append(labels[act.Command], h.Label)
		}
	}
	for cmd, ls := range labels {
		for _, pair := range rvSynonyms {
			var left, right []string
			for _, l := range ls {
				if pair[0].MatchString(l) {
					left = append(left, l)
				}
				if pair[1].MatchString(l) {
					right = append(right, l)
				}
			}
			if len(left) > 0 && len(right) > 0 {
				t.Errorf("%s: hints say %q and %q", cmd, left, right)
			}
		}
	}
}

// TestRVUX003MouseReachesEveryCommand: every command is in a right-click
// menu or is a mouse gesture (CLAUDE.md "Every action is reachable by
// keyboard, by mouse … and from the command palette"). The palette can
// be clicked, so it reaches everything; this asks for a path that
// doesn't go through typing. 166 of 167 commands have one; Quit has none
// (no menu item, no button, and the window's own close is the terminal's).
func TestRVUX003MouseReachesEveryCommand(t *testing.T) {
	a := newApp(t, 98, 22)
	reach := map[CommandID]bool{}
	for _, specs := range menuTable {
		for _, s := range specs {
			reach[s.Command] = true
		}
	}
	for _, list := range [][]menuSpec{profileMenu, searchMenu, panelMenu, selectionMenu} {
		for _, s := range list {
			reach[s.Command] = true
		}
	}
	for _, mb := range mouseBindings {
		reach[mb.Command] = true
	}
	for _, b := range toolButtons {
		reach[b.cmd] = true
	}
	for _, c := range a.Registry().All() {
		if !reach[c.ID] {
			t.Errorf("%s (%s): no menu item, toolbar button or mouse gesture", c.ID, c.Title)
		}
	}
}

// rvOverlayGoldens draw an overlay over the chrome rows, so their chrome
// rows are not the chrome's.
var rvOverlayGoldens = []string{"menu", "keysheet", "whichkey", "nav_history", "goto", "cart_note", "recipe_editor", "mutate_", "palette", "jumpany", "explain", "xor", "tabs_"}

// TestRVUX004GlossaryFromGoldens: every token the golden frames draw in
// the toolbar, a panel's title row (the tab strip) and the tray has a
// glossary entry, so hovering it says what it is (CLAUDE.md "Every word,
// letter or mark a view draws … gets an entry"). Profile names and the
// cart's items are the analyst's data. Misses today: the strip's "›N",
// a sample tab's cut hash ("f7f7…"), the "*" of a changed profile, the
// Agent page's title, and the tray's counts.
func TestRVUX004GlossaryFromGoldens(t *testing.T) {
	files, err := filepath.Glob("testdata/*.golden")
	if err != nil || len(files) < 50 {
		t.Fatalf("%d goldens, %v", len(files), err)
	}
	data := map[string]bool{"default": true, "rare-mal": true}
	miss := map[string][]string{}
	for _, f := range files {
		base := filepath.Base(f)
		if slices.ContainsFunc(rvOverlayGoldens, func(o string) bool { return strings.HasPrefix(base, o) }) {
			continue
		}
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		lines := strings.Split(strings.TrimRight(string(b), "\n"), "\n")
		for y, l := range lines {
			var scope string
			switch {
			case y == headerRows:
				scope = "toolbar"
			case y == len(lines)-2:
				scope = "tray"
				if i := strings.Index(l, "Cart "); i >= 0 {
					if j := strings.Index(l[i:], "│"); j >= 0 {
						l = l[:i+5] + strings.Repeat(" ", len([]rune(l[i+5:i+j]))) + l[i+j:]
					}
				}
			case strings.Contains(l, "┌─ "):
				scope = "tabs"
			default:
				continue
			}
			line := []rune(l)
			for x := range line {
				tok, _ := tokenAt(line, x)
				if strings.Trim(tok, "─┌┐└┘│├┤┃▸◂ ") == "" || data[tok] {
					continue
				}
				if _, _, ok := lookupTermIn(nil, []string{scope}, line, x); !ok {
					k := scope + " " + tok
					if !slices.Contains(miss[k], base) {
						miss[k] = append(miss[k], base)
					}
				}
			}
		}
	}
	var ks []string
	for k := range miss {
		ks = append(ks, k)
	}
	sort.Strings(ks)
	for _, k := range ks {
		t.Errorf("%q has no glossary entry (%s)", k, strings.Join(miss[k], ", "))
	}
}

// TestUXHitTestingAllSizes: at every size from 80×22 to 197×48, every
// toolbar button is drawn where it says, a click on its first or last
// cell lights its page, and a click on each view's name in the Analysis
// strip shows that view.
func TestUXHitTestingAllSizes(t *testing.T) {
	strip := map[string]string{"Disassembly": "Dis"} // a view's Name, where the strip's word differs
	for _, h := range []int{22, 24, 30, 48} {
		for w := 80; w <= 200; w += 9 {
			a := newSampleApp(t, fixtureSample(), w, h, nil)
			a.Render()
			for _, b := range a.Toolbar() {
				row := []rune(plain(a)[headerRows])
				if b.X1 > len(row) || strings.TrimSpace(string(row[b.X0:b.X1])) != b.Label {
					t.Errorf("%d×%d: button %q at [%d,%d) is not drawn there", w, h, b.Label, b.X0, b.X1)
					continue
				}
				if !b.Page || !b.On {
					continue
				}
				for _, x := range []int{b.X0, b.X1 - 1} {
					clickDrain(a, x, headerRows, tea.MouseLeft)
					a.Render()
					lit := false
					for _, b2 := range a.Toolbar() {
						lit = lit || b2.Label == b.Label && b2.Active
					}
					if !lit {
						t.Errorf("%d×%d: a click at x=%d on %q did not light it", w, h, x, b.Label)
					}
				}
			}
			clickTool(t, a, "Analysis")
			for _, name := range []string{"Hex", "Strings", "Structures", "Functions", "Disassembly", "Xrefs", "Common", "Diff"} {
				want := name
				if s, ok := strip[name]; ok {
					want = s
				}
				x, y, ok := stripCell(plain(a), name)
				if !ok {
					continue // cut from the strip at this width: ›N says so
				}
				clickDrain(a, x, y, tea.MouseLeft)
				a.Render()
				if got := a.CenterView().Name(); got != want {
					t.Errorf("%d×%d: a click on the strip's %s at (%d,%d) shows %q", w, h, name, x, y, got)
				}
			}
		}
	}
}

// stripCell is a cell of the view's name (or its first three letters, as
// a narrow strip draws it) in a panel title row near the top.
func stripCell(lines []string, name string) (x, y int, ok bool) {
	for y, l := range lines[:min(6, len(lines))] {
		for _, lab := range []string{name, name[:min(3, len(name))]} {
			for _, pre := range []string{"│ ", "─ ", "│"} {
				i := strings.Index(l, pre+lab+" ")
				if i < 0 {
					i = strings.Index(l, pre+lab+"│")
				}
				if i >= 0 {
					return len([]rune(l[:i])) + len([]rune(pre)), y, true
				}
			}
		}
	}
	return 0, 0, false
}

// TestUXResizeTo80x24: a resize to 80×24 and back gives the same frame,
// every page and view draws at 80×24 within the width, and the toolbar
// keeps its page buttons.
func TestUXResizeTo80x24(t *testing.T) {
	a := newEvidenceApp(t, fixtureSample(), 160, 48, nil)
	before := ansi.Strip(a.Render())
	a.Update(tea.WindowSizeMsg{Width: 80, Height: 24})
	a.Render()
	a.Update(tea.WindowSizeMsg{Width: 160, Height: 48})
	if after := ansi.Strip(a.Render()); after != before {
		t.Errorf("160×48 → 80×24 → 160×48 changed the frame:\n%s", after)
	}
	a.Update(tea.WindowSizeMsg{Width: 80, Height: 24})
	check := func(what string) {
		t.Helper()
		for i, l := range strings.Split(ansi.Strip(a.Render()), "\n") {
			if w := ansi.StringWidth(l); w > 80 {
				t.Errorf("%s: line %d is %d wide", what, i, w)
			}
		}
	}
	for _, k := range []string{"1", "2", "3", "4", "5", "6", "7"} {
		pressDrain(a, k)
		check("view " + k)
	}
	for _, page := range []string{"Rules", "⚙", "Analysis"} {
		clickTool(t, a, page)
		check(page)
	}
	// Status with its Detail pane, which is never folded.
	pressDrain(a, "u")
	check("Status")
	if a.pageCmd() != "status.page" || a.layout.Folded(PanelInspector) || !a.layout.Hidden(PanelEvidence) {
		t.Errorf("Status at 80×24: page %s, Inspector folded %v, Evidence hidden %v", a.pageCmd(), a.layout.Folded(PanelInspector), a.layout.Hidden(PanelEvidence))
	}
	clickTool(t, a, "Analysis")
	// Rules with the keys in each of its parts.
	for _, k := range []string{"C", "W", "L"} {
		pressDrain(a, k)
		check("Rules by " + k)
	}
	row := plain(a)[headerRows]
	for _, b := range []string{"Status", "Analysis", "Rules", "Queue", "⚙"} {
		if !strings.Contains(row, b) {
			t.Errorf("80×24 toolbar lost %s: %q", b, row)
		}
	}
}

// TestRVUX005StringsReadableAt80x24: at 80×24 the side panels keep their
// widths (28 and 24) and the center gets 30 columns, so Strings shows its
// offsets and kinds and cuts every string to `"…`: the view's one column
// that matters is gone. The fixture's "GetProcAddress" must be readable.
func TestRVUX005StringsReadableAt80x24(t *testing.T) {
	a := newSampleApp(t, fixtureSample(), 80, 24, nil)
	pressDrain(a, "2")
	// The Evidence panel lists strings too: look only at Strings' own rows.
	for off, want := range map[string]string{"0x000416": `"GetProcAddress"`, "0x000408": `"krnl32.dll"`} {
		var row string
		for _, l := range plain(a) {
			if strings.Contains(l, off) {
				row = l
			}
		}
		if _, after, _ := strings.Cut(row, off); !strings.Contains(after, want) {
			t.Errorf("80×24 Strings row %s: %q", off, row)
		}
	}
}

// TestRVUX006PickerPathBestMatch: in a typed path the cursor goes to the
// best match of the name's part, as it does for a typed name, with a
// name that starts with it first. It used to stay on the first listed
// file, so ".../fx/x" Enter opened calls.exe, not x.exe.
func TestRVUX006PickerPathBestMatch(t *testing.T) {
	dir := t.TempDir()
	for _, n := range []string{"calls.exe", "carved.exe", "x.exe"} {
		if err := os.WriteFile(filepath.Join(dir, n), []byte("MZ"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	a := newSampleApp(t, fixtureSample(), 120, 40, nil)
	pressRun(a, "o")
	_, cmd := a.Update(tea.PasteMsg{Content: dir + "/x"})
	drain(a, cmd)
	_, _, rows, sel := a.OpenPicker()
	if sel < 0 || sel >= len(rows) || !strings.HasPrefix(rows[sel], "x.exe") {
		t.Errorf("%s/x: cursor on %d of %q", dir, sel, rows)
	}
}

// TestRVUX007ToolbarSaysWhatItDropped: a toolbar with no room for every
// button says how many it left out, as the strip's ›N does. At 80
// columns History, Agent, Explain and Ask were gone without a
// sign.
func TestRVUX007ToolbarSaysWhatItDropped(t *testing.T) {
	a := newSampleApp(t, fixtureSample(), 80, 24, nil)
	row := plain(a)[headerRows]
	if n := len(toolButtons) - len(a.Toolbar()); n > 0 && !strings.Contains(row, "›") {
		t.Errorf("%d buttons dropped, no sign: %q", n, row)
	}
}

// TestRVUX008PickerShowsNameControls: the open picker lists a file whose
// name holds a bidi override with the control shown, not dropped (the
// views and the header have tests of their own). Today
// `x.exe` U+202E `exe.txt` is listed as "x.exeexe.txt": the trick that
// makes it read "x.exe…txt.exe" in Finder is invisible here.
func TestRVUX008PickerShowsNameControls(t *testing.T) {
	dir := t.TempDir()
	name := "x.exe\u202eexe.txt"
	if err := os.WriteFile(filepath.Join(dir, name), []byte("MZ"), 0o600); err != nil {
		t.Skip("this file system refuses the name:", err)
	}
	a := newSampleApp(t, fixtureSample(), 120, 40, nil)
	pressRun(a, "o")
	_, cmd := a.Update(tea.PasteMsg{Content: dir + "/"})
	drain(a, cmd)
	frame := strings.Join(plain(a), "\n")
	if strings.Contains(frame, "x.exeexe.txt") || !strings.Contains(frame, "x.exe") {
		t.Errorf("the picker lists the name without its control:\n%s", frame)
	}
}

// TestRVUX009WizardAfterPublish: once P has published the rule, the
// wizard says so in its title and its text, as the Library does. Today
// the title still reads "· draft" and the rule text `status = "draft"`
// under the "PUBLISH ✓ published v1" line.
func TestRVUX009WizardAfterPublish(t *testing.T) {
	a := newEvidenceApp(t, fixtureSample(), 160, 48, nil)
	withCases(t, a)
	a.wizHome = &wizhome.Home{Rulesets: t.TempDir(), Author: "sm"}
	fp := &fakeProber{}
	a.probes.init(fp)
	a.wizTester = &fakeTester{fp: fp}
	a.publisher = &fakePublisher{fp: fp}
	wizardCart(t, a)
	pressDrain(a, "W")
	wizRetype(a, func(s string) string {
		return wizMetaLine(s, "description", `"for the R5 publish check"`)
	})
	pressDrain(a, "enter", "P")
	if !strings.HasPrefix(a.status, "published ") {
		t.Fatalf("status %q", a.status)
	}
	a.WizardView().Top()
	frame := strings.Join(plain(a), "\n")
	if strings.Contains(frame, "· draft ") || strings.Contains(frame, `status = "draft"`) ||
		!strings.Contains(frame, "· published v1") || !strings.Contains(frame, `status = "published"`) {
		t.Errorf("after publish:\n%s", frame)
	}
}

// TestRVUX019SmallWords: counts agree with their noun, a period reads as
// people say it, and the derived tab's menu names g u beside g p.
func TestRVUX019SmallWords(t *testing.T) {
	for got, want := range map[string]string{
		pluralIrr(1, "corpus", "corpora"): "1 corpus",
		pluralIrr(3, "corpus", "corpora"): "3 corpora",
		pluralIrr(1204, "file", "files"):  "1,204 files",
		plural(1, "rule"):                 "1 rule",
		humanEvery(5 * time.Minute):       "5 minutes",
		humanEvery(time.Hour):             "1 hour",
		humanEvery(90 * time.Second):      "90 seconds",
	} {
		if got != want {
			t.Errorf("%q, want %q", got, want)
		}
	}
	var up, parent bool
	for _, specs := range menuTable {
		for _, s := range specs {
			up = up || s.Command == "crumb.jump" && strings.Contains(s.Title, "stays in this tab")
			parent = parent || s.Command == "derive.source" && strings.Contains(s.Title, "leaves this tab")
		}
	}
	if !up || !parent {
		t.Errorf("the derived tab's menu: g u named %v, g p named %v", up, parent)
	}
}

// TestRVUX015TabsNamedByFile: with several samples open each tab is its
// file's name, cut from the left so the extension stays; a sample stored
// by its sha256 keeps its short hash; hovering a tab says its hash.
func TestRVUX015TabsNamedByFile(t *testing.T) {
	a := newEvidenceApp(t, fixtureSample(), 160, 48, nil)
	addFixtureTab(t, a, secondSample(), "/samples/a-rather-long-dropper-name.exe")
	third := gen.PE(gen.PE32, gen.Seed(3))
	sha := sha256.Sum256(third)
	addFixtureTab(t, a, third, "/store/ab/cd/"+hex.EncodeToString(sha[:]))
	a.Render()
	head := plain(a)[0]
	h := hex.EncodeToString(sha[:])
	for _, want := range []string{"1 fixture.dll ×", "2 …er-name.exe ×", "3 " + h[:4] + "…" + h[60:] + " ×"} {
		if !strings.Contains(head, want) {
			t.Errorf("no %q in %q", want, head)
		}
	}
	pressDrain(a, "g", "t") // tab 1, the active one, is named wider
	if head := plain(a)[0]; !strings.Contains(head, "1 fixture.dll ×│2 …er-name.exe ×│3 "+h[:4]+" ×") {
		t.Errorf("tab 1 active: %q", head)
	}
	sp := a.sampleSpans[1]
	if title, text, ok := a.explainAt(sp.x0+1, 0); !ok || title != "sample tab 2" || !strings.Contains(text, "sha256 ") {
		t.Errorf("hover: %q %q", title, text)
	}
}

// TestC16StatusHistory: a status message of 300 characters, cut on the
// status line, reads whole in the history; a click on the status line,
// ctrl+w ; and the palette open it; it keeps the last 20, newest first.
func TestC16StatusHistory(t *testing.T) {
	a := newSampleApp(t, fixtureSample(), 120, 40, nil)
	long := "first " + strings.Repeat("abcdefghi ", 30) + "END"
	if len([]rune(long)) < 300 {
		t.Fatalf("%d characters", len([]rune(long)))
	}
	a.status = long
	a.Update(tea.WindowSizeMsg{Width: 120, Height: 40})
	if row := plain(a)[a.h-1]; strings.Contains(row, "END") {
		t.Fatalf("the status line holds it all: %q", row)
	}
	for _, open := range []func(){
		func() { clickDrain(a, 3, a.h-1, tea.MouseLeft) },
		func() { pressDrain(a, "ctrl+w", ";") },
		func() { press(a, "ctrl+p"); typeText(a, "Status history"); pressDrain(a, "enter") },
	} {
		open()
		ok, lines := a.Explain()
		if !ok {
			t.Fatal("the history did not open")
		}
		if got := strings.Join(lines, " "); !strings.Contains(strings.Join(strings.Fields(got), " "), strings.Join(strings.Fields(long), " ")) {
			t.Errorf("the message is not whole: %q", got)
		}
		press(a, "esc")
	}
	for i := range 25 {
		a.status = "message " + strconv.Itoa(i)
		a.Update(tea.WindowSizeMsg{Width: 120, Height: 40})
	}
	if n := len(a.statusHist); n != statusKeep || a.statusHist[n-1].text != "message 24" {
		t.Errorf("%d kept, last %q", n, a.statusHist[n-1].text)
	}
}

// TestRVUX005SidePanelsFold: under the minimum workbench the side
// panels fold to one-column strips, so the center gets the width; a
// click on a strip opens it (the center's other neighbour stays folded),
// and focusing the center folds it again. A hover says what a strip is.
func TestRVUX005SidePanelsFold(t *testing.T) {
	a := newSampleApp(t, fixtureSample(), 80, 24, nil)
	a.Run("panel.focus", Args{Panel: PanelCenter})
	a.Render()
	if r, _ := a.layout.Rect(PanelCenter); r.W != 78 {
		t.Fatalf("the center is %d wide at 80 columns", r.W)
	}
	ev, _ := a.layout.Rect(PanelEvidence)
	if !a.layout.Folded(PanelEvidence) || !a.layout.Folded(PanelInspector) || ev.W != 1 {
		t.Fatalf("not folded: Evidence %+v", ev)
	}
	if title, _, ok := a.explainAt(ev.X, ev.Y+2); !ok || title != "Evidence (folded)" {
		t.Errorf("hover on the strip: %q", title)
	}
	clickDrain(a, ev.X, ev.Y+3, tea.MouseLeft)
	a.Render()
	if a.focus != PanelEvidence || a.layout.Folded(PanelEvidence) || !a.layout.Folded(PanelInspector) {
		t.Fatalf("a click on the strip: focus %s, folded %v/%v", a.focus, a.layout.Folded(PanelEvidence), a.layout.Folded(PanelInspector))
	}
	if r, _ := a.layout.Rect(PanelEvidence); r.W < 20 {
		t.Errorf("the opened Evidence panel is %d wide", r.W)
	}
	a.Run("panel.focus", Args{Panel: PanelCenter})
	a.Render()
	if !a.layout.Folded(PanelEvidence) {
		t.Error("focusing the center did not fold Evidence again")
	}
	// At the minimum workbench nothing folds.
	a.Update(tea.WindowSizeMsg{Width: 98, Height: 22})
	if a.layout.Folded(PanelEvidence) || a.layout.Folded(PanelInspector) {
		t.Error("98 columns fold")
	}
}

// TestRVUX011AppPagesFullWidth: Rules and Settings are the app's
// pages. Beside Rules the Evidence panel is the Cart pane and is not
// folded, and the Inspector folds. Settings has
// the whole screen: both side panels are hidden, not strips,
// and it wraps its sentences instead of
// cutting them. The status line's history is TestC16StatusHistory.
func TestRVUX011AppPagesFullWidth(t *testing.T) {
	a := newSampleApp(t, fixtureSample(), 140, 40, nil)
	clickTool(t, a, "Rules")
	if r, _ := a.layout.Rect(PanelCenter); r.W != 140-28-1 {
		t.Errorf("Rules is %d wide of 140, want %d", r.W, 140-28-1)
	}
	if a.layout.Folded(PanelEvidence) || !a.layout.Folded(PanelInspector) {
		t.Errorf("Rules: Evidence folded %v, Inspector folded %v", a.layout.Folded(PanelEvidence), a.layout.Folded(PanelInspector))
	}
	clickTool(t, a, "⚙")
	if r, _ := a.layout.Rect(PanelCenter); r.W != 140 {
		t.Errorf("Settings is %d wide of 140", r.W)
	}
	if vis := a.layout.Visible(); len(vis) != 1 || !a.layout.Hidden(PanelEvidence) || !a.layout.Hidden(PanelInspector) {
		t.Errorf("Settings: visible %v", vis)
	}
	// Nothing opens a hidden panel: not the focus's round, not a
	// direction, not a click where its strip was.
	for _, k := range []string{"tab", "ctrl+w h", "ctrl+w l"} {
		press(a, strings.Fields(k)...)
		if a.focus != PanelCenter || len(a.layout.Visible()) != 1 {
			t.Errorf("Settings after %s: focus %s, visible %v", k, a.focus, a.layout.Visible())
		}
	}
	a.Update(tea.MouseClickMsg{X: 0, Y: a.headRows() + 3, Button: tea.MouseLeft})
	a.Update(tea.MouseClickMsg{X: 139, Y: a.headRows() + 3, Button: tea.MouseLeft})
	if a.focus != PanelCenter || len(a.layout.Visible()) != 1 || a.pageCmd() != "settings.open" {
		t.Errorf("Settings after clicks at its edges: focus %s, visible %v, page %s", a.focus, a.layout.Visible(), a.pageCmd())
	}
	clickTool(t, a, "⚙")
	for _, l := range plain(a) {
		if strings.Contains(l, "…│") || strings.Contains(l, "…┃") {
			if strings.Contains(l, "   ") && !strings.Contains(l, "[") { // a sentence, not a row of cells
				t.Errorf("a cut sentence: %q", l)
			}
		}
	}
	clickTool(t, a, "Analysis")
	if a.layout.Folded(PanelEvidence) {
		t.Error("Analysis at 140 columns keeps Evidence folded")
	}
}

// TestRVUX018FirstFrame: with no sample the strip has all nine views,
// the Inspector does not say "selection details", and the center lists
// the first steps of a new home: a click on one does it, and a step that
// is done is dropped.
func TestRVUX018FirstFrame(t *testing.T) {
	a := newApp(t, 140, 40)
	a.Update(a.firstRunCmd()())
	a.Render()
	frame := strings.Join(plain(a), "\n")
	for _, want := range []string{"FIRST STEPS", "add a corpus", "open a file to triage", "write a first rule", "Hex │ Strings │ Structures │ Functions │ Dis │ Xrefs ┃ compare Common │ Diff"} {
		if !strings.Contains(frame, want) {
			t.Errorf("no %q in\n%s", want, frame)
		}
	}
	if strings.Contains(frame, "selection details") {
		t.Error("the Inspector still says selection details")
	}
	if n := len(a.panels[PanelCenter].Views); n != 8 {
		t.Errorf("%d views in the strip", n)
	}
	for y, l := range plain(a) {
		if i := strings.Index(l, "open a file to triage"); i >= 0 {
			clickDrain(a, len([]rune(l[:i])), y, tea.MouseLeft)
			break
		}
	}
	if a.picker == nil {
		t.Errorf("a click on the step did not open the picker (%q)", a.status)
	}
	press(a, "esc")
	a.chaffOn = true
	a.Update(firstRunMsg{corpora: 2, files: 10, good: 1, rules: 5})
	if s := a.welcomeView().Steps(); len(s) != 1 || s[0].Act != "file.open" {
		t.Errorf("with a corpus and rules: %+v", s)
	}
}

// TestFirstStepsPath: the welcome view names the corpus path one step at
// a time (add, ingest, analyze, a goodware corpus, build chaff), says the
// app works with none, and lists what start-up could not set up.
func TestFirstStepsPath(t *testing.T) {
	for _, c := range []struct {
		m     firstRunMsg
		chaff bool
		want  string // the corpus step's first words; "" for none
		act   string
	}{
		{firstRunMsg{}, false, "add a corpus", "settings.open"},
		{firstRunMsg{corpora: 1}, false, "ingest", "settings.open"},
		{firstRunMsg{corpora: 1, files: 9, unread: 4}, false, "analyze: 4 corpus files have", "settings.open"},
		{firstRunMsg{corpora: 1, files: 9, unread: 1}, false, "analyze: 1 corpus file has", "settings.open"},
		{firstRunMsg{corpora: 1, files: 9}, false, "add a goodware corpus", "settings.open"},
		{firstRunMsg{corpora: 2, files: 9, good: 1}, false, "build chaff", ""},
		{firstRunMsg{corpora: 2, files: 9, good: 1}, true, "", ""},
	} {
		c.m.rules = 1
		steps := firstSteps(c.m, c.chaff)
		if steps[0].Act != "file.open" {
			t.Errorf("%+v: the first step is %+v", c.m, steps[0])
		}
		switch {
		case c.want == "" && len(steps) != 1:
			t.Errorf("%+v: %+v", c.m, steps)
		case c.want != "" && (len(steps) != 2 || !strings.HasPrefix(steps[1].Text, c.want) || steps[1].Act != c.act):
			t.Errorf("%+v: want %q (%s) in %+v", c.m, c.want, c.act, steps)
		}
	}

	a := newApp(t, 160, 40)
	a.set.opts.Startup = []triage.Notice{{What: "settings", Why: "ui.toml was not read, so the defaults are in use: bad \x1b[31m line"}}
	a.Update(firstRunMsg{corpora: 2, files: 9, good: 1, rules: 1})
	a.Render()
	frame := strings.Join(plain(a), "\n")
	for _, want := range []string{"staticbench works with no corpus", "build chaff", "staticbench chaff build", "STARTUP", "! settings: ui.toml was not read"} {
		if !strings.Contains(frame, want) {
			t.Errorf("no %q in\n%s", want, frame)
		}
	}
	if strings.Contains(frame, "\x1b") {
		t.Error("a notice's control character is drawn raw")
	}
	// Enter on the step done in a shell says it whole on the status line.
	press(a, "j")
	press(a, "enter")
	if !strings.Contains(a.status, "staticbench chaff build") {
		t.Errorf("Enter on the chaff step: %q", a.status)
	}

	// A narrow, short panel: a step wraps, a click on its second row is
	// a click on the step, and the notices are still on screen.
	b := newApp(t, 100, 18)
	b.set.opts.Startup = a.set.opts.Startup
	b.Update(firstRunMsg{corpora: 2, files: 9, good: 1, rules: 1})
	press(b, "j") // the chaff step: the rows scroll so that it is whole
	b.Render()
	rows := plain(b)
	if f := strings.Join(rows, "\n"); !strings.Contains(f, "STARTUP") || !strings.Contains(f, "! settings") {
		t.Errorf("the notices are cut:\n%s", f)
	}
	clicked := false
	for y, l := range rows {
		if i := strings.Index(l, "build chaff"); i >= 0 && y+1 < len(rows) {
			clickDrain(b, len([]rune(l[:i]))+2, y+1, tea.MouseLeft)
			clicked = true
			break
		}
	}
	if !clicked || !strings.Contains(b.status, "staticbench chaff build") {
		t.Errorf("a click on the chaff step's second row (%v): %q\n%s", clicked, b.status, strings.Join(rows, "\n"))
	}

	// Every row the startup group can hold says what it is.
	for _, label := range []string{"startup", "settings", "theme", "recipes", "profiles", "home", "chaff", "engines", "corpus store", "yara-x modules", "plugins"} {
		if glossText("Status", label) == "" {
			t.Errorf("no Status glossary entry for %q", label)
		}
	}
	if glossText("Hex", "!") == "" {
		t.Error("no glossary entry for the welcome view's ! mark")
	}
}
