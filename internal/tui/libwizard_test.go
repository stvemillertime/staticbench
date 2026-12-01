package tui

import (
	"crypto/sha256"
	"errors"
	"reflect"
	"strings"
	"testing"

	"staticbench/internal/evidence"
	"staticbench/internal/ruletest"
	wizview "staticbench/internal/tui/views/wizard"
)

// TestLibraryWizardSpec: "open in wizard" (g e) in the Library's drawer
// opens the rule in a rule tab with the rule's saved test, its references
// and goals, not the default one; a rule with no saved test
// gets the default goal, and a test file that cannot be read is said.
func TestLibraryWizardSpec(t *testing.T) {
	a := newEvidenceApp(t, fixtureSample(), 160, 48, nil)
	a.wizOpts = wizview.Options{}
	withCases(t, a)
	fp := &fakeProber{}
	a.probes.init(fp)
	ref := evidence.BufferID(sha256.Sum256([]byte("a reference")))
	clean := evidence.BufferID(sha256.Sum256([]byte("a clean file")))
	spec := ruletest.Spec{
		Goals:   []string{"fp_files == 0", "tp_files >= 3"},
		Match:   []ruletest.Ref{{SHA256: ref.String(), Note: "first seen", ExpectStrings: []string{"$s1"}}},
		NoMatch: []ruletest.Ref{{SHA256: clean.String(), Note: "the installer"}},
	}
	pub := &fakePublisher{fp: fp, entries: libEntries(a.buf.ID, ref), specs: map[string]ruletest.Spec{"MAL_Win_Alpha": spec}}
	a.publisher = pub
	settle := func() {
		for range 4 {
			_, c := a.Update(nil)
			drain(a, c)
		}
		a.Render()
	}
	open := func(rule string) {
		t.Helper()
		pressDrain(a, "L")
		settle()
		if !a.LibraryView().SelectRule(rule) {
			t.Fatalf("no %s in the library", rule)
		}
		settle()
		tabs := a.Tabs()
		pressDrain(a, "g", "e")
		settle()
		if a.Tabs() != tabs || !a.wizTab().scratch || a.wizTab().wiz.draft == nil || a.wizTab().wiz.draft.Name != rule {
			t.Fatalf("g e on %s: %d tabs (a rule opens none), scratch %v (status %q)", rule, a.Tabs(), a.wizTab().scratch, a.Status())
		}
	}

	open("MAL_Win_Alpha")
	if !reflect.DeepEqual(a.wizTab().wiz.spec, spec) {
		t.Fatalf("the wizard's test is not the rule's saved one:\n got %+v\nwant %+v", a.wizTab().wiz.spec, spec)
	}
	if !strings.Contains(a.Status(), "from the Library, with its test (2 references, 2 goals)") {
		t.Errorf("status %q", a.Status())
	}
	lines := plain(a)
	for _, want := range []string{" goals     fp_files == 0; tp_files >= 3", "REFERENCES · 1 must match, 1 must not",
		"match    " + ref.String()[:12] + "… · first seen", "no_match " + clean.String()[:12] + "… · the installer"} {
		if !hasLine(lines, want) {
			t.Errorf("no %q in:\n%s", want, strings.Join(lines, "\n"))
		}
	}
	// The tab's test is its own copy: a reference removed here is not
	// removed from what the Library read.
	a.wizTab().wiz.spec.Match = nil
	if len(pub.specs["MAL_Win_Alpha"].Match) != 1 {
		t.Fatal("the wizard edits the publisher's spec")
	}

	// A rule with no saved test: the default goal, and it is said.
	open("MAL_Lnx_Charlie")
	if got := a.wizTab().wiz.spec; !reflect.DeepEqual(got, ruletest.Spec{Goals: []string{"fp_files == 0"}}) {
		t.Fatalf("a rule with no test got %+v", got)
	}
	if !strings.Contains(a.Status(), "which has no saved test") {
		t.Errorf("status %q", a.Status())
	}

	// A test file that does not parse (the draft's, say, while the
	// published rule's was read): the tab opens with what was read, and
	// the status says what was not.
	pub.specErr = errors.New("drafts/alpha/MAL_Win_Alpha.yar: ruletest: unknown keys: gaols")
	open("MAL_Win_Alpha")
	if !strings.Contains(a.Status(), "with its test (2 references, 2 goals); its saved test could not be read") || !strings.Contains(a.Status(), "gaols") {
		t.Errorf("status %q", a.Status())
	}
}
