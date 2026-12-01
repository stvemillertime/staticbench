package tui

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"

	"staticbench/internal/bus"
	"staticbench/internal/engine/adapters"
	"staticbench/internal/evidence"
	"staticbench/internal/runlog"
	"staticbench/internal/session"
	"staticbench/internal/theme"
	"staticbench/internal/triage"
	"staticbench/internal/tui/views"
	statusview "staticbench/internal/tui/views/status"
)

// statusApp is the detectors fixture with a second and a third source of
// strings planted before the detectors land: FLOSS finds two of strx's
// strings again, one of the detector's stack strings, and one of its
// own; then the XOR scan and the hidden-character scan land, so every
// step of the ledger has ended.
func statusApp(t *testing.T, w, h int) *App {
	t.Helper()
	a, in := newDetectApp(t, w, h, func(a *App) {
		id := a.buf.ID
		child := func(typ string) []evidence.Evidence {
			return []evidence.Evidence{{Kind: evidence.KindString, Source: "floss", Value: typ, Meta: map[string]string{"type": typ}}}
		}
		var ev []evidence.Evidence
		var sc session.Scratch
		a.ev.EachString(&sc, func(_ session.SID, e *session.Entry) bool {
			if len(ev) < 2 && e.Meta["encoding"] == evidence.EncASCII {
				c := evidence.Evidence{Key: e.Key, Kind: evidence.KindString, Source: "floss", Value: e.Value,
					Spans: slices.Clone(e.Spans), Meta: map[string]string{"encoding": evidence.EncASCII}}
				c.Children = child("static")
				ev = append(ev, c)
			}
			return true
		})
		own := evidence.New(evidence.StringValueKey(evidence.EncASCII, "only-floss-found-this"), "floss", "only-floss-found-this")
		own.Meta = map[string]string{"encoding": evidence.EncASCII, "type": "decoded"}
		own.Children = child("decoded")
		ev = append(ev, own)
		// Two FLOSS installs, each a slot and a source of its own: floss
		// found three strings, flogg one of those and one of its own.
		a.Update(bus.EvidenceBatch{Buffer: id, Engine: adapters.FLOSSSlot("floss"), Impl: "floss", Evidence: ev})
		a.Update(bus.EvidenceBatch{Buffer: id, Engine: adapters.FLOSSSlot("floss"), Impl: "floss", Done: true})
		gg := evidence.New(evidence.StringValueKey(evidence.EncASCII, "only-flogg-found-this"), "flogg", "only-flogg-found-this")
		gg.Meta = map[string]string{"encoding": evidence.EncASCII, "type": "stack"}
		gg.Children = []evidence.Evidence{{Kind: evidence.KindString, Source: "flogg", Value: "stack", Meta: map[string]string{"type": "stack"}}}
		both := evidence.Evidence{Key: ev[0].Key, Kind: evidence.KindString, Source: "flogg", Value: ev[0].Value,
			Children: []evidence.Evidence{{Kind: evidence.KindString, Source: "flogg", Value: "static", Meta: map[string]string{"type": "static"}}}}
		a.Update(bus.EvidenceBatch{Buffer: id, Engine: adapters.FLOSSSlot("flogg"), Impl: "floss", Evidence: []evidence.Evidence{gg, both}})
		a.Update(bus.EvidenceBatch{Buffer: id, Engine: adapters.FLOSSSlot("flogg"), Impl: "floss", Done: true})
	})
	_ = in
	a.Update(carveMsg{ID: a.buf.ID, xa: triage.XorFacts{Done: true}})
	a.Render()
	return a
}

func statusPage(t *testing.T, a *App) *statusview.View {
	t.Helper()
	press(a, "u")
	v, ok := a.panels[PanelCenter].view().(*statusview.View)
	if !ok {
		t.Fatalf("u shows %T", a.panels[PanelCenter].view())
	}
	a.Render()
	return v
}

// TestStatusPage: the page is the sample's, reached by its key, its
// toolbar button and the palette; it has the whole width (the side
// panels fold beside it and come back); its groups fold; and K copies a
// row whole.
func TestStatusPage(t *testing.T) {
	a := statusApp(t, 130, 64) // tall enough for every group, with two FLOSS installs' rows
	v := statusPage(t, a)
	if a.pageCmd() != "status.page" || !a.panels[PanelCenter].onPage() || isAppPage(v) {
		t.Fatalf("page %s", a.pageCmd())
	}
	frame := strings.Join(plain(a), "\n")
	for _, want := range []string{"STATUS", "▾ FILE", "▾ YARA-X", "▾ STRINGS", "▾ CODE", "▾ CORPUS", "▾ CAPA", "✓ sniff", "✓ stack strings", "– capa",
		"strx", "floss", "flogg", "stackstr", "by 2+", "only", "flogg and floss both found"} {
		if !strings.Contains(frame, want) {
			t.Errorf("no %q on the page:\n%s", want, frame)
		}
	}
	// The Evidence panel is hidden, and the Inspector panel is the
	// Detail pane, open (TestStatusDetail).
	if !a.layout.Hidden(PanelEvidence) || len(layoutFolded(a)) != 0 || a.title(PanelInspector) != "Detail" {
		t.Errorf("beside Status: Evidence hidden %v, folded %v, Inspector %q", a.layout.Hidden(PanelEvidence), layoutFolded(a), a.title(PanelInspector))
	}
	// Folding: space on a group's heading leaves the heading alone.
	if !v.Select("group:" + runlog.GroupCode) {
		t.Fatal("no CODE group")
	}
	rows := v.Rows()
	press(a, "space")
	if !v.Folded(runlog.GroupCode) || v.Rows() >= rows || !strings.Contains(strings.Join(plain(a), "\n"), "▸ CODE") {
		t.Errorf("space did not fold CODE: %d rows of %d", v.Rows(), rows)
	}
	press(a, "enter")
	if v.Folded(runlog.GroupCode) || v.Rows() != rows {
		t.Errorf("Enter did not unfold CODE")
	}
	// The toolbar's button is lit, and carries the worst state's mark.
	steps, _ := a.Ledger()
	lit := false
	for _, b := range a.Toolbar() {
		if strings.HasPrefix(b.Label, "Status") {
			lit = b.Active && b.Label == "Status "+runlog.Worst(steps).Glyph()
		}
	}
	if !lit {
		t.Errorf("toolbar %+v, worst %s", a.Toolbar(), runlog.Worst(steps))
	}
	// K copies the row whole.
	v.Select(triage.StepStack)
	press(a, "K")
	if len(a.copied) != 1 || !strings.Contains(a.copied[0], "stack strings") || !strings.Contains(a.copied[0], "rows of their own") {
		t.Errorf("copied %q", a.copied)
	}
	// Leaving the page puts the panels back.
	press(a, "g", "a")
	if a.pageCmd() != "analysis.open" || len(layoutFolded(a)) != 0 {
		t.Errorf("after g a: page %s, folded %v", a.pageCmd(), layoutFolded(a))
	}
	// The button and the palette show it too.
	clickTool(t, a, "Status "+runlog.Worst(steps).Glyph())
	if a.pageCmd() != "status.page" {
		t.Error("the toolbar's Status did not show the page")
	}
	press(a, "g", "a")
	a.Run("status.page", Args{})
	if a.pageCmd() != "status.page" {
		t.Error("status.page did not show the page")
	}
	press(a, "g", "a", "ctrl+p")
	for _, r := range "statuspage" {
		press(a, string(r))
	}
	if len(a.palette.items) == 0 || a.palette.items[0].Command != "status.page" {
		t.Fatalf("the palette's first hit for \"statuspage\": %+v", a.palette.items)
	}
	press(a, "enter")
	if a.pageCmd() != "status.page" {
		t.Error("the palette did not show the page")
	}
}

func layoutFolded(a *App) []string {
	var out []string
	for _, id := range a.layout.Panels() {
		if a.layout.Folded(id) {
			out = append(out, string(id))
		}
	}
	return out
}

// TestStatusStringLinks is the plan's check: every count of the strings
// table (a kind by source cell, a kind's total, a source's total, an
// "only", 2+ sources, 1 source, a pair of sources) and the merged row jumps to Analysis →
// Strings, and the rows listed there are the number that was clicked. A
// cell with none is no link.
func TestStatusStringLinks(t *testing.T) {
	a := statusApp(t, 150, 60)
	a.strFilt.Hide = views.Uncommon // the jump puts the goodware filter back on all
	v := statusPage(t, a)
	_, stats := a.Ledger()
	if stats == nil || len(stats.Sources) < 3 || stats.Many == 0 {
		t.Fatalf("the fixture has too few sources: %+v", stats)
	}
	// What each action counted, from the stats the page was built from.
	want := map[string]int{strAct("", ""): stats.Unique, strAct("", session.SourceMany): stats.Many, strAct("", session.SourceOne): stats.Unique - stats.Many}
	for _, k := range stats.Kinds {
		want[strAct(k.Kind, "")] = k.Total
		for i, n := range k.By {
			want[strAct(k.Kind, stats.Sources[i].Name)] = n
		}
	}
	for _, s := range stats.Sources {
		want[strAct("", s.Name)] = s.Found
		if s.Only != s.Found {
			want[strAct("", session.SourceOnly+s.Name)] = s.Only
		}
	}
	// A pair's count: the strings both sources found.
	if len(stats.Pairs) == 0 {
		t.Fatal("the fixture has no pair of sources with a string in common")
	}
	for _, p := range stats.Pairs {
		want[strAct("", p.A+session.SourceBoth+p.B)] = p.N
	}
	var acts []string
	for _, act := range v.Acts() {
		if strings.HasPrefix(act, "str:") {
			acts = append(acts, act)
		}
	}
	for act, n := range want {
		if n > 0 && !slices.Contains(acts, act) {
			t.Errorf("%s counts %d and is no link", act, n)
		}
	}
	if len(acts) < 12 {
		t.Fatalf("only %d string links: %q", len(acts), acts)
	}
	for _, act := range acts {
		n, ok := want[act]
		if !ok || n == 0 {
			t.Errorf("%s is a link and counts %d (known %v)", act, n, ok)
			continue
		}
		press(a, "u")
		if !v.SelectAct(act) {
			t.Fatalf("no link %s", act)
		}
		press(a, "enter")
		if a.pageCmd() != "analysis.open" || a.panels[PanelCenter].view() != views.View(a.strView) {
			t.Fatalf("%s: Enter shows %T on %s", act, a.panels[PanelCenter].view(), a.pageCmd())
		}
		if got := a.strView.Rows(); got != n {
			kind, src := a.strView.Chips()
			t.Errorf("%s: the page counted %d, Strings lists %d (kinds %s, source %s)", act, n, got, kind, src)
		}
		if a.strFilt.Hide != views.ShowAll || !strings.Contains(a.status, fmt.Sprintf("%s listed", views.Commas(n))) {
			t.Errorf("%s: filter %v, status %q", act, a.strFilt.Hide, a.status)
		}
	}
	// By the mouse: a click on the first link's cell does the same.
	press(a, "u")
	a.Render()
	lines := plain(a)
	clicked := false
	for y, line := range lines {
		if i := strings.Index(line, "    found "); i >= 0 {
			num := views.Commas(stats.Unique)
			x := strings.Index(line, num)
			click(a, len([]rune(line[:x])), y)
			clicked = true
			break
		}
	}
	if !clicked || a.panels[PanelCenter].view() != views.View(a.strView) || a.strView.Rows() != stats.Unique {
		t.Errorf("a click on found/all: clicked %v, view %T, %d rows of %d", clicked, a.panels[PanelCenter].view(), a.strView.Rows(), stats.Unique)
	}
	// The bottom line of the plan: unique is what Strings lists under all.
	if a.strView.Rows() != a.ev.NumStrings() {
		t.Errorf("Strings lists %d of %d", a.strView.Rows(), a.ev.NumStrings())
	}
}

// TestStatusSourceChip walks the Strings view's source chip value by
// value on the same fixture: each choice lists what Entry.FromSource
// keeps, none lists nothing, and a source that found nothing is not one.
func TestStatusSourceChip(t *testing.T) {
	a := statusApp(t, 150, 40)
	press(a, "2")
	choices := a.strView.SourceChoices()
	if len(choices) < 6 || choices[0] != "" || !slices.Contains(choices, session.SourceMany) || !slices.Contains(choices, session.SourceOne) ||
		slices.Contains(choices, "xorscan") {
		t.Fatalf("choices %q", choices)
	}
	for i := 1; i <= len(choices); i++ {
		press(a, "]", "o")
		want := choices[i%len(choices)]
		if _, src := a.strView.Chips(); src != cmpOr(want, "all") {
			t.Fatalf("step %d: source %q, want %q", i, src, want)
		}
		n := 0
		var sc session.Scratch
		a.ev.EachString(&sc, func(_ session.SID, e *session.Entry) bool {
			if e.FromSource(want) {
				n++
			}
			return true
		})
		if got := a.strView.Rows(); got != n || n == 0 {
			t.Errorf("source %q lists %d, FromSource keeps %d", want, got, n)
		}
		if frame := strings.Join(plain(a), "\n"); !strings.Contains(frame, "source: "+cmpOr(want, "all")) {
			t.Errorf("the chip does not say %q", want)
		}
	}
}

// TestStatusTableColumn: the strings table is walked down as a table. A
// source's column is kept from its first number down to the found row,
// past the rows that have no number there ("–" is no link, so the
// cursor takes the nearest and comes back).
func TestStatusTableColumn(t *testing.T) {
	a := statusApp(t, 150, 60)
	v := statusPage(t, a)
	_, stats := a.Ledger()
	if stats == nil || len(stats.Sources) < 4 {
		t.Fatalf("the fixture has too few sources: %+v", stats)
	}
	holes := 0
	for i, src := range stats.Sources {
		started := false
		for _, k := range stats.Kinds {
			switch {
			case !started && k.By[i] == 0:
				continue
			case !started:
				started = true
				if !v.SelectAct(strAct(k.Kind, src.Name)) {
					t.Fatalf("no cell %s of %s", k.Kind, src.Name)
				}
				continue
			}
			press(a, "j")
			if k.By[i] == 0 {
				holes++ // no number here: wherever the cursor is, it is not this column
				continue
			}
			if got := v.CursorAct(); got != strAct(k.Kind, src.Name) {
				t.Errorf("%s: down to %s the cursor is on %s", src.Name, k.Kind, got)
			}
		}
		press(a, "j")
		if got := v.CursorAct(); got != strAct("", src.Name) {
			t.Errorf("%s: down to found the cursor is on %s", src.Name, got)
		}
	}
	if holes == 0 {
		t.Fatal("the fixture's table has no empty cell under a number: nothing was walked past")
	}
}

// TestStatusOtherLinks: a module's feature count shows the Evidence
// panel's FEATURES searched for that module's keys (unfolded, if it was
// folded), the rules row shows YARA-X, and Enter on a row with no link
// says its whole reason.
func TestStatusOtherLinks(t *testing.T) {
	a := statusApp(t, 150, 60)
	v := statusPage(t, a)
	steps, _ := a.Ledger()
	nat, _ := runlog.Find(steps, triage.StepNative)
	if !nat.Counted || nat.Count == 0 {
		t.Fatalf("native features %+v", nat)
	}
	if !a.evPanel.FoldAll() {
		t.Fatal("the Evidence panel's sections did not fold")
	}
	before := a.evPanel.Rows()
	v.Select(triage.StepNative)
	press(a, "enter")
	if a.pageCmd() != "analysis.open" || a.focus != PanelEvidence || a.evPanel.Filter() != "feature:sb." {
		t.Fatalf("native features: page %s, focus %s, search %q", a.pageCmd(), a.focus, a.evPanel.Filter())
	}
	// FEATURES was folded: the jump unfolds it, or it lists none of what
	// the row counted.
	if got := a.evPanel.Rows(); got <= before || a.evPanel.OpenSection() {
		t.Errorf("FEATURES stayed folded after the jump: %d rows, %d before", got, before)
	}
	n := 0
	for _, e := range a.ev.Kind(evidence.KindFeature) {
		if strings.HasPrefix(e.Key, "feature:sb.") {
			n++
		}
	}
	if n != nat.Count {
		t.Errorf("the row counted %d, the store has %d feature:sb.", nat.Count, n)
	}
	press(a, "u")
	v.Select(triage.StepRules)
	press(a, "enter")
	if a.focus != PanelEvidence || a.evPanel.Filter() != "" || !strings.HasPrefix(a.status, "YARA-X") {
		t.Errorf("rules: focus %s, search %q, status %q", a.focus, a.evPanel.Filter(), a.status)
	}
	press(a, "u")
	v.Select(triage.StepCapa)
	press(a, "enter")
	if a.pageCmd() != "status.page" || !strings.Contains(a.status, "not built") {
		t.Errorf("capa: page %s, status %q", a.pageCmd(), a.status)
	}
	// A part with nothing to list says why: ←/→ reach it.
	if !v.SelectAct("step:" + triage.StepModules + ".elf") {
		t.Fatal("no elf cell")
	}
	press(a, "enter")
	if !strings.Contains(a.status, "not an ELF") {
		t.Errorf("elf: %q", a.status)
	}
}

// TestStatusNoSample: with no file open the button is off and says why.
func TestStatusNoSample(t *testing.T) {
	a := newApp(t, 120, 30)
	if ok, why := a.Can("status.page", Args{}); ok || why == "" {
		t.Errorf("status.page with no sample: %v %q", ok, why)
	}
	press(a, "u")
	if a.pageCmd() == "status.page" {
		t.Error("u showed the Status page with no sample")
	}
}

// TestStatusRerun: ctrl+w u applies on the page only, and with no engine
// pool says there is nothing to run again.
func TestStatusRerun(t *testing.T) {
	a := statusApp(t, 130, 50)
	if ok, _ := a.Can("status.rerun", Args{}); ok {
		t.Error("status.rerun applies off the page")
	}
	v := statusPage(t, a)
	v.Select(triage.StepRules)
	if ok, why := a.Can("status.rerun", Args{}); !ok {
		t.Fatalf("status.rerun: %s", why)
	}
	press(a, "ctrl+w", "u")
	if !strings.Contains(a.status, "no engines to run again") {
		t.Errorf("status %q", a.status)
	}
}

// TestGoldenStatus is the page's frame.
func TestGoldenStatus(t *testing.T) {
	for _, sz := range [][2]int{{98, 30}, {160, 48}} {
		a := statusApp(t, sz[0], sz[1])
		statusPage(t, a)
		checkGolden(t, "status", sz[0], sz[1], strings.Join(plain(a), "\n"))
	}
}

// TestStatusLive drives the real open path with engines: the ledger
// fills as the jobs land (every step ends, none is left running), the
// toolbar's mark is the worst state, and ctrl+w u on a step runs the
// sample's engines again into a new store whose ledger is the same.
func TestStatusLive(t *testing.T) {
	eng := testEngines(t, `rule SB_Fixture { strings: $a = "GetProcAddress" condition: is_pe and $a }`)
	p := filepath.Join(t.TempDir(), "s.dll")
	if err := os.WriteFile(p, fixtureSample(), 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := OpenSample(context.Background(), p, Options{Theme: theme.MonoTheme(), Engines: eng})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	ch := make(chan tea.Msg, 4096)
	s.Bus.Attach(chanSender(ch))
	a := s.App
	a.Update(tea.WindowSizeMsg{Width: 150, Height: 60})
	// Before anything lands the ledger says running, not nothing.
	if steps, _ := a.Ledger(); runlog.Count(steps).Running == 0 {
		t.Errorf("nothing is running at the open: %+v", runlog.Count(steps))
	}
	settled := func() {
		t.Helper()
		pumpSettled(t, s, ch)
		pump(t, a, ch, func() bool {
			steps, _ := a.Ledger()
			return runlog.Count(steps).Running == 0 && a.Settled()
		})
	}
	settled()
	plainSteps := func() []string {
		steps, _ := a.Ledger()
		var out []string
		for _, st := range steps {
			st.Cached, st.Elapsed = false, 0
			b, _ := json.Marshal(st)
			out = append(out, string(b))
		}
		return out
	}
	before := plainSteps()
	steps, stats := a.Ledger()
	if tl := runlog.Count(steps); tl.Failed != 0 || tl.OK < 15 || stats == nil || stats.Unique != a.Evidence().NumStrings() {
		t.Fatalf("ledger %+v, stats %+v", tl, stats)
	}
	if took, ok := runlog.Find(steps, triage.StepRules); !ok || took.State != runlog.OK {
		t.Errorf("rules step %+v", took)
	}
	v := statusPage(t, a)
	frame := strings.Join(plain(a), "\n")
	if !strings.Contains(frame, "Status "+runlog.Worst(steps).Glyph()) || !strings.Contains(frame, "✓ rules (prod)") {
		t.Errorf("the page:\n%s", frame)
	}
	// Run the engines again: a new store, and the same ledger once it settles.
	old := a.Evidence()
	v.Select(triage.StepRules)
	press(a, "ctrl+w", "u")
	if a.Evidence() == old || !strings.Contains(a.status, "run again") {
		t.Fatalf("ctrl+w u: same store %v, status %q", a.Evidence() == old, a.status)
	}
	settled()
	if after := plainSteps(); !slices.Equal(before, after) {
		for i := range min(len(before), len(after)) {
			if before[i] != after[i] {
				t.Errorf("after the rerun step %d differs\n before: %s\n after:  %s", i, before[i], after[i])
			}
		}
		t.Errorf("steps: %d before, %d after", len(before), len(after))
	}
}

// TestStatusReviewFixes pins what the branch's review found.
func TestStatusReviewFixes(t *testing.T) {
	// A sample's text is drawn through the theme's escapes.
	a := statusApp(t, 150, 60)
	a.path = "/samples/evil\u202egnp.exe"
	a.led.rows = nil
	statusPage(t, a)
	frame := strings.Join(plain(a), "\n")
	if strings.ContainsRune(frame, '\u202e') || !strings.Contains(frame, `evil\u202egnp.exe`) {
		t.Errorf("the name's hidden character is not shown as an escape:\n%s", strings.Split(frame, "\n")[3])
	}
	// A count job that ended without its count is asked for again.
	l := &a.led
	k, _ := statsNow(a.sampleTab)
	l.statsAsked, l.statsOf = k, statsKey{}
	if a.ledgerSettled(a.sampleTab) {
		t.Fatal("settled with no count")
	}
	l.jobDone(countJob, 0, context.Canceled)
	a.wantLedger()
	if !a.ledgerSettled(a.sampleTab) {
		t.Error("a cancelled count was not made again")
	}
	// One source: a jump sets no source the chip cannot show.
	b := newSampleApp(t, fixtureSample(), 150, 40, nil)
	if !b.strView.ShowOnly("", "strx") {
		t.Fatal("ShowOnly")
	}
	if _, src := b.strView.Chips(); src != "all" || b.strView.Rows() != b.ev.NumStrings() {
		t.Errorf("one source: chip %q, %d rows of %d", src, b.strView.Rows(), b.ev.NumStrings())
	}
	// A page or a scroll lands on the row's own first link.
	v := statusPage(t, a)
	v.SelectAct(strAct("ascii", "floss"))
	v.Page(-4)
	if act := v.CursorAct(); strings.HasPrefix(act, "str:") {
		t.Errorf("after a page up the cursor's action is %q", act)
	}
}
