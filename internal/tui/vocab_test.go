package tui

import (
	"slices"
	"strings"
	"testing"

	"staticbench/internal/session"
	"staticbench/internal/tui/views"
	"staticbench/internal/tui/views/evlist"
)

// Every Evidence section's chip speaks one vocabulary:
// labels say what is listed, with no
// "hide:" framing; "all" is always the broadest choice; the same word on
// two sections means the same thing; and no chip offers "flagged",
// which went with flags.
func TestFilterVocabulary(t *testing.T) {
	a := withProfiles(newEvidenceApp(t, fixtureSample(), 160, 48, nil), nil)
	offered := map[string][]string{}
	for _, k := range evlist.ProfiledKinds() {
		name := evlist.LensNameOf(k)
		for _, p := range a.profilesFor(name) {
			lab := p.LabelFor(k)
			offered[lab] = append(offered[lab], evlist.SectionTitle(k))
			if lab == "all" && p.Filter != "" {
				t.Errorf("%s: \"all\" filters (%s): it must be the broadest choice", evlist.SectionTitle(k), p.Filter)
			}
			if lab == "no goodware" && p.Filter != "good == 0" {
				t.Errorf("%s: \"no goodware\" is %q, not good == 0", evlist.SectionTitle(k), p.Filter)
			}
		}
	}
	for _, h := range views.Hides() {
		offered[h.Label()] = append(offered[h.Label()], "STRINGS")
	}
	for lab, secs := range offered {
		if strings.Contains(lab, ":") || strings.HasPrefix(lab, "hide") {
			t.Errorf("chip %q (%v) is framed as what it hides: chips say what is listed", lab, secs)
		}
		if lab == "flagged" {
			t.Errorf("chip \"flagged\" offered on %v: flags are gone", secs)
		}
	}
	for _, want := range []string{"all", "no goodware"} {
		if !slices.Contains(offered[want], "STRINGS") || len(offered[want]) < 2 {
			t.Errorf("%q is not a word STRINGS shares with the other sections: %v", want, offered[want])
		}
	}
	// On STRINGS too, "all" lists every string and "no goodware" only
	// what no goodware file has (a string with no verdict is not known
	// to be absent).
	e := &session.Entry{}
	if !(views.StringFilters{Hide: views.ShowAll}).Keep(e, nil) {
		t.Error("STRINGS all left a string out")
	}
	if (views.StringFilters{Hide: views.NoGoodware}).Keep(e, nil) {
		t.Error("STRINGS no goodware kept a string with no goodware verdict")
	}
	// The Strings view's chip is that chip: the
	// same words for the same value, and "all", the broadest, the default.
	if a.strFilt.Hide != views.ShowAll || views.Hides()[0] != views.ShowAll {
		t.Errorf("the default is %q, and the first choice %q: all is both", a.strFilt.Hide.Label(), views.Hides()[0].Label())
	}
	press(a, "2")
	for _, h := range views.Hides() {
		a.strFilt.Hide = h
		frame := ansiPlain(a)
		if !strings.Contains(frame, "[filter: "+h.Label()+"]") || !strings.Contains(evText(a), "STRINGS  ["+h.Label()+"]") {
			t.Errorf("%s: the Strings view's chip and the section's do not both say %q\n%s", h.ID(), h.Label(), frame)
		}
	}
}
