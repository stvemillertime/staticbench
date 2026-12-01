package tui

import (
	"slices"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"

	"staticbench/internal/publish"
)

// TestLibraryProfile: B in the Library times every published rule (with
// the probes held), the header says so while it runs ([B cancel]), the
// status line names the slowest rule, the library reloads, and its time
// column shows each rule's last time ("~" when it is stale; — with none);
// the heading sorts by it, the status bar explains it. [B profile], the
// header's menu and the palette run the same command; B again cancels.
func TestLibraryProfile(t *testing.T) {
	a := newEvidenceApp(t, fixtureSample(), 199, 48, nil) // the center is 158 wide beside the Cart pane
	withCases(t, a)
	fp := &fakeProber{}
	a.probes.init(fp)
	pressDrain(a, "B")
	if !strings.Contains(a.status, "the library is not open here") {
		t.Fatalf("B outside the library: %q", a.status)
	}
	pressDrain(a, "L")
	pressDrain(a, "B")
	if !strings.Contains(a.status, "no staticbench home") {
		t.Fatalf("B without a publisher: %q", a.status)
	}
	pub := &fakePublisher{fp: fp, entries: libEntries(a.buf.ID, a.buf.ID)}
	a.publisher = pub
	pressDrain(a, "L")
	if !hasLine(plain(a), "[R test all]  [B profile]  [+ new rule]") {
		t.Fatalf("no [B profile]:\n%s", strings.Join(plain(a), "\n"))
	}

	libs := pub.libraries
	pub.entries[0].Profile = &publish.Profile{Own: 2400 * time.Microsecond, Total: 68 * time.Millisecond, Baseline: 66 * time.Millisecond,
		Files: 100, Slowest: "0019b1420fac0000", SlowestTime: 150 * time.Microsecond}
	pub.entries[2].Profile = &publish.Profile{Own: 37 * time.Millisecond, Files: 100, Warnings: []string{"slow_pattern: slow pattern"}}
	pub.entries[2].ProfileStale = "the prelude changed since it was timed"
	pressDrain(a, "B")
	if len(pub.profiles) != 1 || pub.holds[0] != 1 || fp.holds != 0 || a.lib.prof != nil {
		t.Fatalf("profiles %d, holds %v / %d, running %v", len(pub.profiles), pub.holds, fp.holds, a.lib.prof)
	}
	if want := "profiled 2 rules over 1 malware + 1 goodware files in 1.20s (baseline 66ms) · slowest MAL_Mac_Echo, 37ms of its own · 1 did not compile alone"; a.status != want {
		t.Fatalf("status %q", a.status)
	}
	if pub.libraries <= libs {
		t.Fatal("the library was not read again")
	}
	lines := plain(a)
	for _, want := range []string{"   rule▾           state  ver    mal  good  refs  A/B   time  ttp",
		" ✓ MAL_Win_Alpha   pub     v2      9     0     1    1  2.4ms  T1055",
		" ✗ MAL_Lnx_Charlie pub     v1      4     3     1    —      —  T1055,T1027",
		" ~ MAL_Mac_Echo    pub     v1      —     —     0    —  ~37ms  not indexed"} {
		if !hasLine(lines, want) {
			t.Errorf("no %q in:\n%s", want, strings.Join(lines, "\n"))
		}
	}
	v := a.LibraryView()
	v.SelectRule("MAL_Win_Alpha")
	if w := v.Where(); !strings.Contains(w, "time 2.4ms of its own over 100 files (68ms with the prelude's 66ms), most on 0019b1420fac (150µs)") {
		t.Errorf("where %q", w)
	}
	v.SelectRule("MAL_Mac_Echo")
	if w := v.Where(); !strings.Contains(w, "; slow_pattern: slow pattern (the prelude changed since it was timed)") {
		t.Errorf("where %q", w)
	}

	// Hover and Explain say what the column and the button mean.
	for _, h := range []struct{ row, chip, want string }{{"   rule", "time", "What the rule adds to a scan of the profile slice"},
		{"RULES ·", "[B profile]", "Times each published rule alone"}} {
		x, y := chipAt(t, a, h.row, h.chip)
		if _, text, ok := a.explainAt(x, y); !ok || !strings.Contains(text, h.want) {
			t.Errorf("hover over %q: %q %v", h.chip, text, ok)
		}
	}
	for _, term := range []string{"B cancel", "profiling…", "time▾"} {
		if _, ok := explainTerm("Rules", term); !ok {
			t.Errorf("%q has no glossary entry", term)
		}
	}

	// The heading sorts by time, the slowest first; rules never timed last.
	pressDrain(a, "]", "l", "]", "l", "]", "l", "]", "l") // a whole turn of the groupings: by nothing still
	x, y := chipAt(t, a, "   rule", "time")
	clickDrain(a, x, y, tea.MouseLeft)
	if v.SortOrder() != "time" {
		t.Fatalf("sort %q", v.SortOrder())
	}
	lines = plain(a)
	row := func(rule string) int {
		return slices.IndexFunc(lines, func(l string) bool { return strings.Contains(l, rule+" ") })
	}
	if e, al, c := row("MAL_Mac_Echo"), row("MAL_Win_Alpha"), row("MAL_Lnx_Charlie"); e < 0 || e > al || al > c {
		t.Errorf("time order: echo %d alpha %d charlie %d\n%s", e, al, c, strings.Join(lines, "\n"))
	}
	if !hasLine(lines, "time▾") {
		t.Error("the time heading has no sort mark")
	}

	// The button, the header's menu and the palette.
	x, y = chipAt(t, a, "RULES ·", "[B profile]")
	clickDrain(a, x, y, tea.MouseLeft)
	if len(pub.profiles) != 2 {
		t.Fatalf("button: %d profiles", len(pub.profiles))
	}
	hy := slices.IndexFunc(plain(a), func(l string) bool { return strings.Contains(l, "RULES · ") })
	cr, _ := a.layout.Rect(PanelCenter)
	a.Update(tea.MouseClickMsg{X: cr.X + 3, Y: hy, Button: tea.MouseRight})
	a.Render()
	open, items := a.MenuOpen()
	i := slices.Index(items, "Time each published rule (profile)")
	if !open || i < 0 {
		t.Fatalf("header menu %v %v", open, items)
	}
	for range i {
		press(a, "down")
	}
	pressDrain(a, "enter")
	if len(pub.profiles) != 3 {
		t.Fatalf("menu: %d profiles (%q)", len(pub.profiles), a.status)
	}
	press(a, "ctrl+p")
	typeText(a, "profile every published rule")
	pressDrain(a, "enter")
	if len(pub.profiles) != 4 {
		t.Fatalf("palette: %d profiles (%q)", len(pub.profiles), a.status)
	}

	// B while it runs cancels it: the header says it is running until then.
	_, cmd := a.Update(keyMsg("B"))
	a.Render()
	if !hasLine(plain(a), "profiling… [B cancel]") {
		t.Fatalf("no running line:\n%s", strings.Join(plain(a), "\n"))
	}
	pressDrain(a, "B")
	if !strings.Contains(a.status, "cancelling the profile") {
		t.Fatalf("cancel: %q", a.status)
	}
	drain(a, cmd)
	if a.lib.prof != nil || a.status != "profile cancelled: 2 rules timed and kept, the rest keep their last time" || fp.holds != 0 {
		t.Fatalf("after cancel: %v %q holds %d", a.lib.prof, a.status, fp.holds)
	}
	if !hasLine(plain(a), "[B profile]") {
		t.Fatal("the button did not come back")
	}
}
