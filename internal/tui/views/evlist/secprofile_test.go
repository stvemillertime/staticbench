package evlist

import (
	"regexp"
	"strings"
	"testing"

	"staticbench/internal/bus"
	"staticbench/internal/evidence"
	"staticbench/internal/profile"
	"staticbench/internal/session"
	"staticbench/internal/tui/views"
)

// lensSet is a lens for each profiled section, each on the profile that
// filters nothing (the default).
func lensSet(t *testing.T) map[evidence.Kind]*profile.Lens {
	t.Helper()
	out := map[evidence.Kind]*profile.Lens{}
	for _, k := range ProfiledKinds() {
		l, err := profile.NewLens(builtin(t, profile.DefaultID), nil)
		if err != nil {
			t.Fatal(err)
		}
		out[k] = l
	}
	return out
}

func builtin(t *testing.T, id string) *profile.Profile {
	t.Helper()
	for _, p := range profile.Builtins() {
		if p.ID == id {
			return p
		}
	}
	t.Fatalf("no built-in profile %s", id)
	return nil
}

// Each of YARA-X and FEATURES is filtered by its own profile, named on
// its own heading; a click on the name is the section's.
func TestSectionProfiles(t *testing.T) {
	// Even entries are in goodware: "no-goodware" hides them.
	v, st := newView(t, 4, 6, func(i int) evidence.Prevalence {
		return evidence.Prevalence{MalFiles: 3, MalTotal: 100, GoodFiles: (i + 1) % 2, GoodTotal: 100}
	})
	ls := lensSet(t)
	v.opts.Lens = func(k evidence.Kind) *profile.Lens { return ls[k] }
	text := func(w int) string { return strings.Join(render(v, w, 30), "\n") }
	if got := text(40); !regexp.MustCompile(`YARA-X  \[all\] +4\n`).MatchString(got) ||
		!regexp.MustCompile(`FEATURES  \[all\] +6\n`).MatchString(got) {
		t.Fatalf("no profile on the headings:\n%s", got)
	}
	// FEATURES steps alone.
	if err := ls[evidence.KindFeature].Use(builtin(t, "no-goodware")); err != nil {
		t.Fatal(err)
	}
	got := text(40)
	if !regexp.MustCompile(`YARA-X  \[all\] +4\n`).MatchString(got) || !regexp.MustCompile(`FEATURES  \[no goodware\] +3\n`).MatchString(got) {
		t.Errorf("FEATURES' profile reached YARA-X, or did not filter FEATURES:\n%s", got)
	}
	// What a section's profile hides is that section's count.
	v.Bottom()
	if n, _ := v.Hidden(); n != 3 {
		t.Errorf("%d hidden, want FEATURES' 3", n)
	}
	v.Top()
	if n, _ := v.Hidden(); n != 0 {
		t.Errorf("YARA-X: %d hidden, and its profile hides nothing", n)
	}
	for _, e := range st.Kind(evidence.KindYaraRule) {
		if !v.Keeps(e) {
			t.Errorf("%s hidden by FEATURES' profile", e.Key)
		}
	}
	// The chip is a zone of its own, and says whose it is.
	var seen []string
	lines := render(v, 40, 30)
	for y, line := range lines {
		x := strings.Index(line, "  ")
		if !strings.HasPrefix(line, "YARA-X") && !strings.HasPrefix(line, "FEATURES") || x < 0 {
			continue
		}
		p := views.Point{X: x + 2, Y: y} // the first cell of the name
		name, ok := v.ProfileAt(p)
		if !ok || v.Hit(p) != views.ZoneEvProfile {
			t.Errorf("no profile chip at %v of %q (zone %v)", p, line, v.Hit(p))
		}
		seen = append(seen, name)
		if title, tip, ok := v.TipAt(p); !ok || !strings.Contains(tip, "its profile") || title == "" {
			t.Errorf("no tip on the chip of %q: %q %q", line, title, tip)
		}
		if v.Hit(views.Point{X: 1, Y: y}) != views.ZoneFold {
			t.Errorf("the heading's name is not a fold any more: %q", line)
		}
	}
	if strings.Join(seen, " ") != "evidence.yara evidence.features" {
		t.Errorf("chips are of %q", seen)
	}
	// LensName follows the cursor's section.
	v.Top()
	if v.LensName() != "evidence.yara" {
		t.Errorf("on YARA-X: %q", v.LensName())
	}
	v.Bottom()
	if v.LensName() != "evidence.features" {
		t.Errorf("on FEATURES: %q", v.LensName())
	}
	// A changed profile has its *: the other section has none, and no
	// section draws a checkbox or a [clear].
	ls[evidence.KindYaraRule].Toggle(profile.ChipZeroGood)
	v.Top()
	if got := text(40); !strings.Contains(got, "all*") || !v.Filtered() || strings.Contains(got, ClearLabel) || strings.Contains(got, "[x]") {
		t.Errorf("no * on a changed profile (filtered %v):\n%s", v.Filtered(), got)
	}
	v.Bottom()
	if v.Filtered() {
		t.Error("YARA-X's change made FEATURES filtered")
	}
	ls[evidence.KindYaraRule].Toggle(profile.ChipZeroGood)
	// The side panel's width: the name is cut, never the count.
	got = text(22)
	if !strings.Contains(got, "FEATURES no goodware 3\n") {
		t.Errorf("26-cell panel:\n%s", got)
	}
	if got := text(20); !strings.Contains(got, "FEATURES no goodw… 3\n") {
		t.Errorf("a narrower panel does not cut the name:\n%s", got)
	}
	for _, line := range render(v, 22, 30) {
		if len([]rune(line)) > 22 {
			t.Errorf("row wider than the panel: %q", line)
		}
	}
	// No room for four cells of it: the heading is as it was.
	if got := text(14); strings.Contains(got, "FEATURES  ") && strings.Contains(got, "no-") {
		t.Errorf("a stub of a chip:\n%s", got)
	}
}

// The strings have no profile, but their heading's chip is the same
// control as a profile's: the cursor in
// STRINGS names views.StringsLens, and so does a click on the chip.
func TestSectionProfilesStrings(t *testing.T) {
	st := filterStore(t)
	ls := lensSet(t)
	v := New(func() *session.Store { return st }, Options{Chaff: true, Lens: func(k evidence.Kind) *profile.Lens { return ls[k] }})
	lines := render(v, 60, 20)
	v.Bottom()
	if v.LensName() != views.StringsLens {
		t.Errorf("a string's lens is %q", v.LensName())
	}
	found := false
	for y, line := range lines {
		if !strings.HasPrefix(line, "STRINGS") {
			continue
		}
		found = true
		x := strings.Index(line, views.ShowAll.Label())
		if x < 0 {
			t.Fatalf("STRINGS heading: %q", line)
		}
		p := views.Point{X: x, Y: y}
		if name, ok := v.ProfileAt(p); !ok || name != views.StringsLens || v.Hit(p) != views.ZoneEvProfile {
			t.Errorf("the STRINGS chip is not a filter chip: %q %v", name, ok)
		}
		if title, tip, ok := v.TipAt(p); !ok || title != views.ShowAll.Label() || !strings.Contains(tip, "words every section") {
			t.Errorf("STRINGS chip tip: %q %q", title, tip)
		}
	}
	if !found {
		t.Fatal("no STRINGS heading")
	}
}

// Nothing above the first heading filters: the one row there is the
// search. A profiled section's one filter control is the profile chip
// on its heading: no checkboxes and no
// [clear] under it. Its hidden rows are its own.
func TestSectionOneSelector(t *testing.T) {
	// Even entries are in goodware: "good == 0" hides them.
	v, _ := newView(t, 4, 6, func(i int) evidence.Prevalence {
		return evidence.Prevalence{MalFiles: 3, MalTotal: 100, GoodFiles: (i + 1) % 2, GoodTotal: 100}
	})
	ls := lensSet(t)
	v.opts.Lens = func(k evidence.Kind) *profile.Lens { return ls[k] }
	noControls := func(lines []string) {
		t.Helper()
		all := strings.Join(lines, "\n")
		for _, old := range []string{"[ ]", "[x]", "0 good", "prod only", ClearLabel} {
			if strings.Contains(all, old) {
				t.Errorf("%q is still drawn:\n%s", old, all)
			}
		}
		for _, line := range lines {
			if len([]rune(line)) > 26 && len(lines[0]) <= 26 {
				t.Errorf("row wider than the panel: %q", line)
			}
		}
	}
	lines := render(v, 26, 30)
	if !strings.HasPrefix(lines[0], SearchHint) || !strings.HasPrefix(lines[1], "YARA-X") {
		t.Fatalf("the rows above the list are not the search alone:\n%s", strings.Join(lines, "\n"))
	}
	noControls(lines)
	// A section's heading is followed by its evidence, nothing between.
	for i, l := range lines {
		if strings.HasPrefix(l, "YARA-X") || strings.HasPrefix(l, "FEATURES") {
			if i+1 >= len(lines) || strings.TrimSpace(lines[i+1]) == "" {
				t.Errorf("nothing under %q", l)
			}
		}
	}
	// A changed lens filters its section and no other, and still draws
	// no control row.
	ls[evidence.KindFeature].Toggle(profile.ChipZeroGood)
	lines = render(v, 26, 30)
	all := strings.Join(lines, "\n")
	if !regexp.MustCompile(`YARA-X +\[all\] +4\n`).MatchString(all) || !regexp.MustCompile(`FEATURES +\[all\*\] +3\n`).MatchString(all) {
		t.Errorf("FEATURES' change reached another section, or did not filter it:\n%s", all)
	}
	noControls(lines)
	// Its hidden rows are shown for it alone.
	v.Bottom()
	if n, on := v.ToggleReveal(); n != 3 || !on {
		t.Errorf("reveal in FEATURES: %d %v", n, on)
	}
	v.Top()
	if n, on := v.Hidden(); n != 0 || on || v.Filtered() {
		t.Errorf("YARA-X after FEATURES' reveal: %d hidden, revealed %v, filtered %v", n, on, v.Filtered())
	}
	// ClearOwn is the cursor's section's, and leaves the search.
	v.SetFilter("v0", false)
	v.Bottom()
	v.ClearOwn()
	if _, on := v.Hidden(); on || v.Filter() != "v0" {
		t.Errorf("ClearOwn: revealed %v, search %q", on, v.Filter())
	}
	// The search has a [clear] of its own while it holds text.
	lines = render(v, 26, 30)
	if !strings.HasSuffix(lines[0], ClearLabel) || v.Hit(views.Point{X: 24, Y: 0}) != views.ZoneSearchClear || v.Hit(views.Point{X: 3, Y: 0}) != views.ZoneFilter {
		t.Errorf("search row %q: zones %v %v", lines[0], v.Hit(views.Point{X: 24, Y: 0}), v.Hit(views.Point{X: 3, Y: 0}))
	}
	v.ClearSearch()
	if v.Filter() != "" || !ls[evidence.KindFeature].On(profile.ChipZeroGood) {
		t.Error("ClearSearch left the search, or touched a section's lens")
	}
	ls[evidence.KindFeature].Toggle(profile.ChipZeroGood)
	// j from a heading is its first entry.
	_ = render(v, 26, 30)
	v.Top()
	v.Move(0, 1)
	if k, ok := v.CursorKey(); !ok || !strings.HasPrefix(k, "yara:") {
		t.Errorf("j from the heading: %q", k)
	}
	v.Move(0, -1)
	if _, ok := v.CursorKey(); ok || v.CursorObject() != views.ObjFold {
		t.Error("k did not go back to the heading")
	}
	noControls(render(v, 120, 30))
}

// The cursor at the top stays at the top while an open's sections land
// above the first one heard from: it does not follow that section's
// heading down the list (the keystroke budget test caught it).
func TestCursorStaysAtTopWhileSectionsLand(t *testing.T) {
	st := session.NewStore(buf, 1<<20)
	ls := lensSet(t)
	v := New(func() *session.Store { return st }, Options{Lens: func(k evidence.Kind) *profile.Lens { return ls[k] }})
	st.Apply(bus.EvidenceBatch{Buffer: buf, Engine: "features", Evidence: []evidence.Evidence{feature("pe.f", "v0"), feature("pe.f", "v1")}, Done: true})
	_ = render(v, 26, 30)
	if k, _ := v.CursorKind(); k != evidence.KindFeature {
		t.Fatalf("the cursor starts in %v", k)
	}
	st.Apply(bus.EvidenceBatch{Buffer: buf, Engine: "yara-x", Evidence: []evidence.Evidence{rule("R0"), rule("R1")}, Done: true})
	lines := render(v, 26, 30)
	if k, _ := v.CursorKind(); k != evidence.KindYaraRule || v.CursorObject() != views.ObjFold || !strings.HasPrefix(lines[1], "YARA-X") {
		t.Errorf("after YARA-X landed above, the cursor is in %v:\n%s", k, strings.Join(lines, "\n"))
	}
}
