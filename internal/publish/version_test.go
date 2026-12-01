package publish

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"staticbench/internal/ruletest"
)

// TestSaveVersion: text typed in the Library's drawer becomes the rule's
// draft, one version on, with the published rule's test beside it and
// prod untouched; the draft is tested as typed and promoted as the next
// version; an update keeps the number and is refused while a draft of the
// next version waits; text that does not compile or holds two rules is
// refused.
func TestSaveVersion(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	e.draft(t, "MAL_Bravo", "bravo", "sbgen/bravo/marker", "fp_files == 0")
	if _, err := e.home.Promote(ctx, Request{Rule: "MAL_Bravo"}, nil); err != nil {
		t.Fatal(err)
	}
	on := filepath.Join(e.prod, "bravo", "MAL_Bravo.yar")
	pubText, _ := os.ReadFile(on)
	lib, err := e.home.Library(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var text string
	for _, x := range lib.Entries {
		if x.Rule == "MAL_Bravo" {
			text = x.Text
		}
	}
	edited := strings.Replace(text, "sbgen/bravo/marker", "SBGEN-BRAVO-CFG", 1)
	if edited == text {
		t.Fatalf("the rule's text:\n%s", text)
	}

	// The rule's saved test is the published rule's while it has no
	// draft (the Library's "open in wizard" starts from it).
	spec, err := e.home.RuleSpec("MAL_Bravo")
	if err != nil || !slices.Equal(spec.Goals, []string{"fp_files == 0"}) || len(spec.Match) == 0 {
		t.Fatalf("RuleSpec: %v %+v", err, spec)
	}
	if none, err := e.home.RuleSpec("MAL_Nobody"); err != nil || !none.Empty() {
		t.Fatalf("RuleSpec of no rule: %v %+v", err, none)
	}

	// The text as typed is tested without being saved.
	rep, err := e.home.TestText(ctx, edited, 0, nil)
	if err != nil || len(rep.Rules) != 1 || rep.Rules[0].Verdict != ruletest.Pass || !rep.Corpus {
		t.Fatalf("TestText: %v %+v", err, rep)
	}
	if _, err := os.Stat(filepath.Join(e.paths.Rulesets, "drafts", "bravo", "MAL_Bravo.yar")); err == nil {
		t.Fatal("a test wrote a draft")
	}

	sv, err := e.home.SaveVersion(edited, false)
	if err != nil {
		t.Fatal(err)
	}
	if sv.Rule != "MAL_Bravo" || sv.Version != 2 || sv.Rel != "bravo/MAL_Bravo.yar" || sv.Replaced {
		t.Fatalf("saved %+v", sv)
	}
	draft := filepath.Join(e.paths.Rulesets, "drafts", "bravo", "MAL_Bravo.yar")
	b, _ := os.ReadFile(draft)
	for _, want := range []string{"SBGEN-BRAVO-CFG", `status = "draft"`, "version = 2", draftHeader} {
		if !strings.Contains(string(b), want) {
			t.Errorf("the draft lacks %q:\n%s", want, b)
		}
	}
	if _, err := os.Stat(ruletest.TestPath(draft, "MAL_Bravo")); err != nil {
		t.Errorf("the published rule's test did not go with the draft: %v", err)
	}
	if now, _ := os.ReadFile(on); string(now) != string(pubText) {
		t.Error("saving a draft changed the published rule")
	}
	// Saving again replaces the draft; an update is refused while it waits.
	if sv, err := e.home.SaveVersion(edited, false); err != nil || !sv.Replaced || sv.Version != 2 {
		t.Fatalf("second save %+v %v", sv, err)
	}
	if _, err := e.home.SaveVersion(text, true); err == nil || !strings.Contains(err.Error(), "draft of its next version") {
		t.Fatalf("an update over a waiting draft: %v", err)
	}
	// Refused texts.
	// A version that uses a module that is not approved is rejected.
	if _, err := e.home.SaveVersion("import \"console\"\n"+strings.Replace(edited, "condition:", "condition: console.log(\"x\") and", 1), false); err == nil || !strings.Contains(err.Error(), "rejected: ") || !strings.Contains(err.Error(), "module console is never allowed") {
		t.Errorf("console: %v", err)
	}
	if _, err := e.home.SaveVersion(strings.Replace(edited, "condition:", "condition: nonsense_ident and", 1), false); err == nil || !strings.Contains(err.Error(), "does not compile") {
		t.Errorf("a text that does not compile: %v", err)
	}
	if _, err := e.home.SaveVersion(edited+"\nrule other { condition: true }\n", false); err == nil || !strings.Contains(err.Error(), "2 rules") {
		t.Errorf("two rules: %v", err)
	}

	// The draft is published as version 2.
	res, err := e.home.Promote(ctx, Request{Rule: "MAL_Bravo"}, nil)
	if err != nil || res.Version != 2 || !res.Replaced {
		t.Fatalf("promote %+v %v", res, err)
	}
	// An update: the same number.
	sv, err = e.home.SaveVersion(text, true)
	if err != nil || sv.Version != 2 {
		t.Fatalf("update save %+v %v", sv, err)
	}
	res, err = e.home.Promote(ctx, Request{Rule: "MAL_Bravo", KeepVersion: true}, nil)
	if err != nil || res.Version != 2 || !res.Updated {
		t.Fatalf("update %+v %v", res, err)
	}
	if now, _ := os.ReadFile(on); !strings.Contains(string(now), "sbgen/bravo/marker") || !strings.Contains(string(now), "version = 2") || !strings.Contains(string(now), `status = "published"`) {
		t.Errorf("the updated rule:\n%s", now)
	}
}
