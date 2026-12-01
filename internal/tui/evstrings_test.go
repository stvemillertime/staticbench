package tui

import (
	"slices"
	"strings"
	"testing"

	"staticbench/internal/bus"
	"staticbench/internal/chaff"
	"staticbench/internal/evidence"
	"staticbench/internal/profile"
	"staticbench/internal/session"
	"staticbench/internal/tui/views"
	"staticbench/internal/tui/views/evlist"
)

// The STRINGS section's one chip is the same control as every other
// section's: the same words, stepped by the
// same command, keys, click, palette and menu, and what each choice lists.
func TestEvidenceStringFilters(t *testing.T) {
	a := withProfiles(newEvidenceApp(t, fixtureSample(), 160, 48, nil), nil)
	for _, id := range []CommandID{"evidence.hide", "evidence.chaff", "evidence.nogood"} {
		if _, ok := a.reg.Get(id); ok {
			t.Errorf("%s is still registered: STRINGS is stepped by profile.use like every section", id)
		}
	}
	// The side panel cuts a long chip as it cuts a profile's ("no goodw…").
	chip := func(h views.Hide) string { l := h.Label(); return l[:min(len(l), 12)] }
	// hasChip reports whether the STRINGS heading's chip says h (cut or whole).
	hasChip := func(h views.Hide) bool {
		for _, l := range evRows(a) {
			if t := strings.TrimSpace(l); strings.HasPrefix(t, "STRINGS ") {
				return strings.HasPrefix(strings.TrimPrefix(strings.TrimSpace(strings.TrimPrefix(t, "STRINGS")), "["), chip(h))
			}
		}
		return false
	}
	// clickChip clicks the first cell of the chip on the STRINGS heading.
	clickChip := func() {
		t.Helper()
		er, _ := a.Layout().Rect(PanelEvidence)
		for i, l := range evRows(a) {
			if j := strings.Index(l, "STRINGS "); j >= 0 {
				k := j + len("STRINGS")
				for k < len(l) && l[k] == ' ' {
					k++
				}
				click(a, er.X+1+len([]rune(l[:k])), er.Y+1+i)
				a.Render()
				return
			}
		}
		t.Fatalf("no STRINGS heading:\n%s", evText(a))
	}
	// The default lists every string.
	if a.strFilt.Hide != views.ShowAll || !hasChip(views.ShowAll) || strings.Contains(evText(a), "hide:") {
		t.Fatalf("no filter chip on the STRINGS heading, or the old hide: words:\n%s", evText(a))
	}
	// A profile that keeps nothing a string has leaves the strings.
	a.Run("profile.use", Args{Name: "rare-mal", Lens: featuresLens})
	a.Render()
	if !strings.Contains(evText(a), `"krnl32.dll"`) {
		t.Errorf("rare-mal hid the strings:\n%s", evText(a))
	}
	a.Run("profile.use", Args{Name: profile.DefaultID, Lens: featuresLens})
	// The cursor in STRINGS: ] P steps it as it steps a profile.
	for range a.evPanel.Rows() {
		if k, ok := a.evPanel.CursorKind(); ok && k == evidence.KindString {
			break
		}
		press(a, "]", "h")
	}
	// No chaff build: the step goes past "no goodware", which would hide
	// every string, and naming it says why not.
	press(a, "]", "P")
	if a.strFilt.Hide != views.Uncommon || !hasChip(views.Uncommon) || !strings.Contains(a.Status(), "STRINGS: uncommon") || !strings.Contains(a.Status(), "no chaff filter is built") {
		t.Errorf("] P: %+v %q\n%s", a.strFilt, a.Status(), evText(a))
	}
	press(a, "[", "P")
	if a.strFilt.Hide != views.ShowAll {
		t.Errorf("[ P back: %+v", a.strFilt)
	}
	press(a, "[", "P")
	if a.strFilt.Hide != views.Uncommon {
		t.Errorf("[ P past no goodware with no chaff build: %+v", a.strFilt)
	}
	clickChip()
	if a.strFilt.Hide != views.ShowAll || !strings.Contains(a.Status(), "STRINGS: all") {
		t.Errorf("click on the chip: %+v %q", a.strFilt, a.Status())
	}
	sl := Args{Lens: views.StringsLens}
	sl.Name = views.NoGoodware.ID()
	a.Run("profile.use", sl)
	if a.strFilt.Hide != views.ShowAll || !strings.Contains(a.Status(), "chaff build") {
		t.Errorf("no goodware with no chaff build: %+v %q", a.strFilt, a.Status())
	}
	sl.Name = "bogus"
	a.Run("profile.use", sl)
	if a.strFilt.Hide != views.ShowAll {
		t.Errorf("an unknown name set %+v", a.strFilt)
	}
	a.chaffOn = true
	var keys []string
	var scores []chaff.Score
	var sc session.Scratch
	a.Evidence().Each(&sc, func(e *session.Entry) bool {
		if e.Kind != evidence.KindString {
			return true
		}
		s := chaff.Score{}
		switch e.Value {
		case "GetProcAddress":
			s = chaff.Score{Verdict: chaff.ExactHit, Files: 900} // chaff
		case "krnl32.dll":
			s = chaff.Score{Verdict: chaff.ExactHit, Files: 2, Few: true} // in goodware, not chaff
		}
		keys, scores = append(keys, strings.Clone(e.Key)), append(scores, s)
		return true
	})
	a.Evidence().ApplyChaff(bus.ChaffVerdicts{Buffer: a.Evidence().Buffer(), Keys: keys, Scores: scores})
	a.Render()
	// Every choice, by name, and what it lists: each hides more.
	for _, c := range []struct {
		h                    views.Hide
		common, few, nowhere bool
	}{{views.ShowAll, true, true, true}, {views.Uncommon, false, true, true}, {views.NoGoodware, false, false, true}} {
		sl.Name = c.h.ID()
		a.Run("profile.use", sl)
		a.Render()
		txt := evText(a)
		if a.strFilt.Hide != c.h || !hasChip(c.h) {
			t.Errorf("filter %s: %+v\n%s", c.h.ID(), a.strFilt, txt)
		}
		for s, want := range map[string]bool{`"GetProcAddress"`: c.common, `"krnl32.dll"`: c.few, `"cmd.exe /c %s"`: c.nowhere} {
			if strings.Contains(txt, s) != want {
				t.Errorf("filter %s: %s listed %v, want %v\n%s", c.h.ID(), s, !want, want, txt)
			}
		}
	}
	// The key and the click step all three, round: no goodware → all →
	// uncommon → no goodware.
	press(a, "]", "P")
	if a.strFilt.Hide != views.ShowAll {
		t.Errorf("] P from no goodware: %+v", a.strFilt)
	}
	clickChip()
	clickChip()
	if a.strFilt.Hide != views.NoGoodware {
		t.Errorf("two clicks from all: %+v", a.strFilt)
	}
	// The palette lists the three by the chip's words.
	var titles []string
	for _, e := range a.profileEntries() {
		titles = append(titles, e.Title)
	}
	for _, h := range views.Hides() {
		if !slices.Contains(titles, "Filter for STRINGS: "+h.Label()) && !slices.Contains(titles, "Filter for STRINGS: "+h.Label()+" (active)") {
			t.Errorf("palette lacks STRINGS %s: %v", h.Label(), titles)
		}
	}
	sl.Name = views.Uncommon.ID()
	a.Run("profile.use", sl)
	// The menu has the same filter items in STRINGS as in any section.
	a.Run("menu.open", Args{Panel: PanelEvidence, Cursor: true})
	_, items := a.MenuOpen()
	for _, want := range []string{"Next filter", "Previous filter", "This section: back to its profile", "Clear the search"} {
		found := false
		for _, it := range items {
			found = found || it == want
		}
		if !found {
			t.Errorf("menu lacks %q: %v", want, items)
		}
	}
	for _, it := range items {
		if strings.HasPrefix(it, "Strings: hide") {
			t.Errorf("menu still has %q", it)
		}
	}
	press(a, "esc")
}

// A section's [clear] puts that section back, by click, key and
// command, and no other; it is greyed with nothing to clear. The search
// is not a filter: no section's [clear] empties it, and its own [clear]
// empties nothing else.
func TestEvidenceClear(t *testing.T) {
	a := withProfiles(newEvidenceApp(t, fixtureSample(), 160, 48, nil), nil)
	press(a, "ctrl+w", "h")
	if ok, why := a.Can("evidence.clear", Args{}); ok || !strings.Contains(why, "nothing to clear") {
		t.Errorf("nothing on: can %v %q", ok, why)
	}
	feat, yara := a.lens(featuresLens), a.evLens(evidence.KindYaraRule)
	in := func(k evidence.Kind) {
		t.Helper()
		for range a.evPanel.Rows() {
			if got, ok := a.evPanel.CursorKind(); ok && got == k {
				return
			}
			press(a, "]", "h")
		}
		t.Fatalf("no %s section", evlist.SectionTitle(k))
	}
	// filter changes the profile of the section under the cursor
	// (:filter), as the section's checkboxes once did.
	filter := func(expr string) {
		t.Helper()
		a.Run("profile.filter", Args{Name: expr})
	}
	// FEATURES: a :filter and its hidden rows shown. YARA-X: a :filter.
	// STRINGS: its hide off the default. And a search over them all.
	dirty := func() {
		t.Helper()
		press(a, "g", "g")
		in(evidence.KindFeature)
		filter("good == 0")
		press(a, "H")
		in(evidence.KindString)
		press(a, "]", "P")
		in(evidence.KindYaraRule)
		filter("good == 0")
		_, revealed := a.evPanel.Hidden()
		in(evidence.KindFeature)
		_, frev := a.evPanel.Hidden()
		if !feat.Modified() || !frev || revealed || !yara.Modified() || a.strFilt.Hide == views.ShowAll || strings.Contains(evText(a), evlist.ClearLabel) {
			t.Fatalf("not set up: features %v revealed %v, yara %v revealed %v, %+v\n%s", feat.Modified(), frev, yara.Modified(), revealed, a.strFilt, evText(a))
		}
		if ok, why := a.Can("evidence.clear", Args{}); !ok {
			t.Fatalf("cannot clear: %s", why)
		}
	}
	// FEATURES is back; YARA-X and STRINGS are as they were.
	clean := func(how string) {
		t.Helper()
		a.Render()
		in(evidence.KindFeature)
		if _, revealed := a.evPanel.Hidden(); feat.Modified() || revealed || a.evPanel.Filtered() {
			t.Errorf("%s: FEATURES modified %v revealed %v", how, feat.Modified(), revealed)
		}
		if !yara.Modified() || a.strFilt.Hide == views.ShowAll {
			t.Errorf("%s: FEATURES' clear reached another section: yara %v strings %+v\n%s", how, yara.Modified(), a.strFilt, evText(a))
		}
		// Each of the others by its own.
		in(evidence.KindYaraRule)
		a.Run("evidence.clear", Args{})
		if yara.Modified() || a.strFilt.Hide == views.ShowAll || !strings.Contains(a.Status(), "YARA-X: back to all") {
			t.Errorf("%s: YARA-X's clear: %v %+v %q", how, yara.Modified(), a.strFilt, a.Status())
		}
		in(evidence.KindString)
		a.Run("evidence.clear", Args{})
		a.Render()
		if a.strFilt != (views.StringFilters{}) || !strings.Contains(a.Status(), "STRINGS") {
			t.Errorf("%s: STRINGS' clear: %+v %q\n%s", how, a.strFilt, a.Status(), evText(a))
		}
		if ok, _ := a.Can("evidence.clear", Args{}); ok {
			t.Errorf("%s: something is still to clear", how)
		}
	}
	dirty()
	press(a, "\\", "\\")
	clean("key")
	dirty()
	a.Run("evidence.clear", Args{})
	clean("command")

	// The search: whole-panel, and not a section's to clear.
	press(a, "g", "g")
	filter("good == 0")
	press(a, "/")
	typeText(a, "SB_")
	press(a, "enter")
	if a.evPanel.Filter() != "SB_" || strings.Count(evText(a), evlist.ClearLabel) != 1 {
		t.Fatalf("search and one :filter:\n%s", evText(a))
	}
	in(evidence.KindYaraRule)
	press(a, "\\", "\\")
	if yara.Modified() || a.evPanel.Filter() != "SB_" {
		t.Errorf("YARA-X's clear with a search: modified %v search %q", yara.Modified(), a.evPanel.Filter())
	}
	if ok, why := a.Can("evidence.clear", Args{}); ok || !strings.Contains(why, "nothing to clear") {
		t.Errorf("a search alone is something to clear: %v %q", ok, why)
	}
	// Its own [clear], the one on screen: by click, key and command.
	filter("good == 0")
	for _, how := range []string{"click", "key", "command"} {
		press(a, "/")
		typeText(a, "SB_")
		press(a, "enter")
		switch how {
		case "click":
			er, _ := a.Layout().Rect(PanelEvidence)
			j := strings.Index(evRows(a)[0], evlist.ClearLabel)
			if j < 0 {
				t.Fatalf("no [clear] on the search row: %q", evRows(a)[0])
			}
			click(a, er.X+1+len([]rune(evRows(a)[0][:j])), er.Y+1)
		case "key":
			press(a, "\\", "s")
		default:
			a.Run("evidence.search.clear", Args{})
		}
		a.Render()
		if a.evPanel.Filter() != "" || !yara.Modified() || !strings.Contains(a.Status(), "search cleared") {
			t.Errorf("%s: search %q, YARA-X's :filter kept %v, %q", how, a.evPanel.Filter(), yara.Modified(), a.Status())
		}
	}
	if ok, why := a.Can("evidence.search.clear", Args{}); ok || !strings.Contains(why, "empty") {
		t.Errorf("an empty search: can %v %q", ok, why)
	}
	// While the search is being typed, its clear ends the typing too.
	press(a, "/")
	typeText(a, "cmd")
	a.Run("evidence.search.clear", Args{})
	a.Render()
	if a.filter != nil || a.evPanel.Filter() != "" {
		t.Errorf("clear while typing: editing %v search %q", a.filter != nil, a.evPanel.Filter())
	}
}

// The Strings view and the Evidence panel's STRINGS section have one
// filter between them: the same chip, the same
// three choices, one value. Nothing is left out until the analyst asks;
// under each choice the section's count is the view's rows; and a step
// in either place moves both.
func TestStringsOneFilter(t *testing.T) {
	a := withProfiles(newEvidenceApp(t, fixtureSample(), 160, 48, nil), nil)
	press(a, "2")
	sv := a.strView
	all := len(a.Evidence().StringEntries())
	// secCount is the count on the STRINGS heading, and secChip its chip.
	sec := func() (chip string, n int) {
		t.Helper()
		for _, l := range evRows(a) {
			f := strings.Fields(l)
			if len(f) < 3 || f[0] != "STRINGS" {
				continue
			}
			for _, d := range f[len(f)-1] {
				n = n*10 + int(d-'0')
			}
			return strings.Trim(strings.Join(f[1:len(f)-1], " "), "[]"), n
		}
		t.Fatalf("no STRINGS heading:\n%s", evText(a))
		return "", 0
	}
	viewChip := func() string {
		for _, l := range plain(a) {
			if i := strings.Index(l, "filter: "); i >= 0 {
				rest := l[i+len("filter: "):]
				for _, h := range views.Hides() {
					if strings.HasPrefix(rest, h.Label()) {
						return h.Label()
					}
				}
			}
		}
		return ""
	}
	// The default: every string, in both.
	if chip, n := sec(); a.strFilt != (views.StringFilters{}) || views.ShowAll.Label() != "all" || chip != "all" || viewChip() != "all" || sv.Rows() != all || n != all {
		t.Fatalf("default: %+v, section %q %d, view %q %d, of %d\n%s", a.strFilt, chip, n, viewChip(), sv.Rows(), all, ansiPlain(a))
	}
	// The two chips this one replaced are gone, and so is rank.
	for _, gone := range []string{"chaff: shown", "chaff: hidden", "profile: ", " rank "} {
		if strings.Contains(ansiPlain(a), gone) {
			t.Errorf("%q is still drawn:\n%s", gone, ansiPlain(a))
		}
	}
	// Verdicts: one string common in goodware, one in a few clean files.
	a.chaffOn = true
	var keys []string
	var scores []chaff.Score
	var sc session.Scratch
	a.Evidence().Each(&sc, func(e *session.Entry) bool {
		if e.Kind != evidence.KindString {
			return true
		}
		s := chaff.Score{}
		switch e.Value {
		case "GetProcAddress":
			s = chaff.Score{Verdict: chaff.ExactHit, Files: 900}
		case "krnl32.dll":
			s = chaff.Score{Verdict: chaff.ExactHit, Files: 2, Few: true}
		}
		keys, scores = append(keys, strings.Clone(e.Key)), append(scores, s)
		return true
	})
	a.Evidence().ApplyChaff(bus.ChaffVerdicts{Buffer: a.Evidence().Buffer(), Keys: keys, Scores: scores})
	// Each choice, by name: the same chip and the same strings in both.
	for i, h := range views.Hides() {
		a.Run("profile.use", Args{Name: h.ID(), Lens: views.StringsLens})
		a.Render()
		chip, n := sec()
		if want := all - i; chip != h.Label() || viewChip() != h.Label() || n != want || sv.Rows() != want {
			t.Errorf("%s: section %q %d, view %q %d, want %d in both\n%s", h.ID(), chip, n, viewChip(), sv.Rows(), want, ansiPlain(a))
		}
	}
	// A step with the keys in the Strings view moves the section's chip…
	a.Run("profile.use", Args{Name: views.ShowAll.ID(), Lens: views.StringsLens})
	if a.Focus() != PanelCenter {
		t.Fatalf("focus %s", a.Focus())
	}
	press(a, "]", "P")
	a.Render()
	if chip, n := sec(); a.strFilt.Hide != views.Uncommon || chip != "uncommon" || viewChip() != "uncommon" || n != sv.Rows() {
		t.Errorf("] P in Strings: %+v, section %q %d, view %q %d", a.strFilt, chip, n, viewChip(), sv.Rows())
	}
	// …a click on the view's chip steps it again, and the cursor of the
	// Evidence panel stays where it was.
	cur := a.evPanel.Where()
	for y, l := range plain(a) {
		if x := strings.Index(l, "filter: uncommon"); x >= 0 {
			click(a, len([]rune(l[:x]))+len("filter: "), y)
			break
		}
	}
	a.Render()
	if chip, _ := sec(); a.strFilt.Hide != views.NoGoodware || chip != "no goodware" || viewChip() != "no goodware" || a.evPanel.Where() != cur {
		t.Errorf("click in Strings: %+v, section %q, view %q, evidence cursor %q (was %q)", a.strFilt, chip, viewChip(), a.evPanel.Where(), cur)
	}
	// …and \ \ in the section puts both back to all.
	press(a, "ctrl+w", "h")
	for range a.evPanel.Rows() {
		if k, ok := a.evPanel.CursorKind(); ok && k == evidence.KindString {
			break
		}
		press(a, "]", "h")
	}
	press(a, "\\", "\\")
	a.Render()
	if !strings.Contains(a.Status(), "STRINGS: back to all") {
		t.Errorf("\\ \\ says %q", a.Status())
	}
	if chip, n := sec(); a.strFilt != (views.StringFilters{}) || chip != "all" || viewChip() != "all" || n != all || sv.Rows() != all {
		t.Errorf("\\ \\: %+v, section %q %d, view %q %d", a.strFilt, chip, n, viewChip(), sv.Rows())
	}
	// The chip explains itself in the words of the section's.
	for y, l := range plain(a) {
		if x := strings.Index(l, "filter: all"); x >= 0 {
			if _, text, ok := a.explainAt(len([]rune(l[:x]))+len("filter: "), y); !ok || text != views.StringsFilterTip {
				t.Errorf("the chip's tip: %v %q", ok, text)
			}
			break
		}
	}
}
