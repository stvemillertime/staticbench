package publish

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"staticbench/internal/abdiff"
	"staticbench/internal/rulesets"
	"staticbench/internal/ruletest"
)

func (e *env) entry(t *testing.T, rule string) *Entry {
	t.Helper()
	lib, err := e.home.Library(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for i := range lib.Entries {
		if lib.Entries[i].Rule == rule {
			return &lib.Entries[i]
		}
	}
	return nil
}

func exists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

// TestSaveDetails: an edit of a published rule's meta section, tags or
// comments is saved into prod where the rule is, with a commit. Its
// version, its test status and its postings stay, nothing is scanned, and
// no draft appears. An edit of what the rule matches is still its next
// version, a draft.
func TestSaveDetails(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	e.draft(t, "MAL_Bravo", "bravo", "sbgen/bravo/marker", "fp_files == 0")
	if _, err := e.home.Promote(ctx, Request{Rule: "MAL_Bravo"}, nil); err != nil {
		t.Fatal(err)
	}
	const key = "yara:prod/MAL_Bravo"
	posted := e.postings(t, key)
	if len(posted) == 0 {
		t.Fatal("the published rule has no postings")
	}
	before := e.entry(t, "MAL_Bravo")
	if before == nil || before.State != StatePass {
		t.Fatalf("before: %+v", before)
	}
	commits := strings.Count(gitLog(t, e.prod, "--oneline"), "\n")
	runs := e.count(t, `SELECT count(*) FROM generation`)
	on := filepath.Join(e.prod, "bravo", "MAL_Bravo.yar")
	draft := filepath.Join(e.paths.Rulesets, "drafts", "bravo", "MAL_Bravo.yar")

	edited := strings.Replace(before.Text, `author = "t"`, "author = \"somebody else\" // who wrote it\n        reference = \"https://example.test/report\"", 1)
	edited = strings.Replace(edited, ": tagx", ": tagx loader", 1)
	edited = strings.Replace(edited, "    strings:", "    // the marker the config carries\n    strings:", 1)
	if edited == before.Text || !SameLogic(edited, before.Text) {
		t.Fatalf("the edit is not a details edit:\n%s", edited)
	}
	sv, err := e.home.Save(ctx, SaveRequest{Was: "MAL_Bravo", Text: edited})
	if err != nil {
		t.Fatal(err)
	}
	if !sv.Details || !sv.Prod || sv.Version != 1 || sv.Commit == "" || sv.IndexErr != "" || sv.Rel != "bravo/MAL_Bravo.yar" {
		t.Fatalf("saved %+v", sv)
	}
	now, _ := os.ReadFile(on)
	for _, want := range []string{"somebody else", "https://example.test/report", "tagx loader", "// the marker the config carries", `status = "published"`, "version = 1", publishedHeader} {
		if !strings.Contains(string(now), want) {
			t.Errorf("the published rule lacks %q:\n%s", want, now)
		}
	}
	if exists(draft) {
		t.Error("a details edit made a draft")
	}
	if got := strings.Count(gitLog(t, e.prod, "--oneline"), "\n"); got != commits+1 {
		t.Errorf("%d commits after the save, want %d", got, commits+1)
	}
	if got := gitLog(t, e.prod, "-1", "--format=%s"); !strings.Contains(got, "details: MAL_Bravo v1") {
		t.Errorf("commit subject %q", got)
	}
	after := e.entry(t, "MAL_Bravo")
	if after.State != StatePass || after.Pending != nil || after.Where != Published {
		t.Errorf("after the details edit: state %s (%s), pending %v, where %v", after.State, after.StateWhy, after.Pending, after.Where)
	}
	if got := e.postings(t, key); len(got) != len(posted) {
		t.Errorf("postings %d, want %d", len(got), len(posted))
	}
	if n := e.count(t, `SELECT count(*) FROM rule r JOIN ruleset s ON s.id = r.ruleset_id WHERE s.name = 'prod' AND r.indexed_hash IS NOT r.source_hash`); n != 0 {
		t.Errorf("%d rules are not indexed after a details edit", n)
	}
	if got := e.count(t, `SELECT count(*) FROM generation`); got != runs {
		t.Errorf("a details edit made %d index generations", got-runs)
	}
	// The same text again changes nothing and commits nothing.
	if sv, err := e.home.Save(ctx, SaveRequest{Was: "MAL_Bravo", Text: after.Text}); err != nil || !sv.Unchanged {
		t.Fatalf("saving the same text: %+v %v", sv, err)
	}
	if got := strings.Count(gitLog(t, e.prod, "--oneline"), "\n"); got != commits+1 {
		t.Errorf("saving the same text committed")
	}

	// What it matches changed: the next version, a draft; prod untouched.
	logic := strings.Replace(after.Text, "sbgen/bravo/marker", "SBGEN-BRAVO-CFG", 1)
	sv, err = e.home.Save(ctx, SaveRequest{Was: "MAL_Bravo", Text: logic})
	if err != nil || sv.Details || sv.Version != 2 || !exists(draft) {
		t.Fatalf("a logic edit: %+v %v", sv, err)
	}
	if b, _ := os.ReadFile(on); string(b) != string(now) {
		t.Error("a logic edit changed the published rule")
	}
	// A details edit of that draft rewrites the draft, and only it.
	d1, _ := os.ReadFile(draft)
	sv, err = e.home.Save(ctx, SaveRequest{Was: "MAL_Bravo", Draft: true, Text: strings.Replace(string(d1), "a test rule for bravo", "the config marker", 1)})
	if err != nil || !sv.Details || sv.Prod || sv.Version != 2 {
		t.Fatalf("a details edit of the draft: %+v %v", sv, err)
	}
	if d2, _ := os.ReadFile(draft); !strings.Contains(string(d2), "the config marker") || !strings.Contains(string(d2), "version = 2") || !strings.Contains(string(d2), `status = "draft"`) {
		t.Errorf("the draft:\n%s", d2)
	}
	if b, _ := os.ReadFile(on); string(b) != string(now) {
		t.Error("a details edit of the draft changed the published rule")
	}
	// A details edit that does not compile is refused and writes nothing.
	if _, err := e.home.Save(ctx, SaveRequest{Was: "MAL_Bravo", Text: strings.Replace(after.Text, `author = "somebody else"`, `author = `, 1)}); err == nil {
		t.Error("a meta section that does not compile was saved")
	}
	if b, _ := os.ReadFile(on); string(b) != string(now) {
		t.Error("a refused save changed the published rule")
	}
}

// TestRename: a new name is the same rule. Its file, its test, its
// history, its test status and its index key take the name with no scan,
// and no second rule is left anywhere.
func TestRename(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	e.draft(t, "MAL_Bravo", "bravo", "sbgen/bravo/marker", "fp_files == 0")

	// A draft: one file before, one file after.
	oldDraft := filepath.Join(e.paths.Rulesets, "drafts", "bravo", "MAL_Bravo.yar")
	b, _ := os.ReadFile(oldDraft)
	sv, err := e.home.Save(ctx, SaveRequest{Was: "MAL_Bravo", Text: strings.Replace(string(b), "rule MAL_Bravo", "rule MAL_Bravo_Loader", 1)})
	if err != nil || sv.Was != "MAL_Bravo" || sv.Rule != "MAL_Bravo_Loader" || !sv.Details || sv.Rel != "bravo/MAL_Bravo_Loader.yar" {
		t.Fatalf("renamed draft: %+v %v", sv, err)
	}
	newDraft := filepath.Join(e.paths.Rulesets, "drafts", "bravo", "MAL_Bravo_Loader.yar")
	if exists(oldDraft) || !exists(newDraft) {
		t.Fatal("the draft's file did not take the name")
	}
	if exists(ruletest.TestPath(oldDraft, "MAL_Bravo")) || !exists(ruletest.TestPath(newDraft, "MAL_Bravo_Loader")) {
		t.Error("the draft's test did not take the name")
	}
	if exists(abdiff.HistoryPath(oldDraft, "MAL_Bravo")) || !exists(abdiff.HistoryPath(newDraft, "MAL_Bravo_Loader")) {
		t.Error("the draft's history did not take the name")
	}
	if e.entry(t, "MAL_Bravo") != nil || e.entry(t, "MAL_Bravo_Loader") == nil {
		t.Error("the library lists the old name")
	}
	// The renamed draft publishes: it kept its test.
	if res, err := e.home.Promote(ctx, Request{Rule: "MAL_Bravo_Loader"}, nil); err != nil || !res.Published {
		t.Fatalf("promote the renamed draft: %+v %v", res, err)
	}
	posted := e.postings(t, "yara:prod/MAL_Bravo_Loader")
	if len(posted) == 0 {
		t.Fatal("no postings")
	}
	runs := e.count(t, `SELECT count(*) FROM generation`)

	// A published rule, with a draft of its next version waiting.
	pub := e.entry(t, "MAL_Bravo_Loader")
	if _, err := e.home.Save(ctx, SaveRequest{Was: "MAL_Bravo_Loader", Text: strings.Replace(pub.Text, "sbgen/bravo/marker", "SBGEN-BRAVO-CFG", 1)}); err != nil {
		t.Fatal(err)
	}
	// Names that cannot be taken change nothing.
	for name, want := range map[string]string{"Pub_Alpha": "already has a rule", "9bad": ""} {
		if _, err := e.home.Rename(ctx, "MAL_Bravo_Loader", name); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("rename to %s: %v", name, err)
		}
	}
	if _, err := e.home.Rename(ctx, "MAL_Nobody", "MAL_X"); err == nil {
		t.Error("renamed a rule that is not there")
	}
	sv, err = e.home.Save(ctx, SaveRequest{Was: "MAL_Bravo_Loader", Text: strings.Replace(pub.Text, "rule MAL_Bravo_Loader", "rule MAL_Charlie", 1)})
	if err != nil || sv.Was != "MAL_Bravo_Loader" || !sv.Details || !sv.Prod || sv.IndexErr != "" {
		t.Fatalf("renamed published rule: %+v %v", sv, err)
	}
	oldOn, newOn := filepath.Join(e.prod, "bravo", "MAL_Bravo_Loader.yar"), filepath.Join(e.prod, "bravo", "MAL_Charlie.yar")
	if exists(oldOn) || !exists(newOn) || exists(ruletest.TestPath(oldOn, "MAL_Bravo_Loader")) || !exists(ruletest.TestPath(newOn, "MAL_Charlie")) {
		t.Error("the published rule's files did not take the name")
	}
	if exists(newDraft) || !exists(filepath.Join(e.paths.Rulesets, "drafts", "bravo", "MAL_Charlie.yar")) {
		t.Error("the waiting draft did not take the name")
	}
	if got := gitLog(t, e.prod, "-1", "--format=%s"); !strings.Contains(got, "rename: MAL_Bravo_Loader → MAL_Charlie") {
		t.Errorf("commit subject %q", got)
	}
	if st, err := rulesets.Git(ctx, e.prod, "status", "--porcelain"); err != nil || strings.TrimSpace(st) != "" {
		t.Errorf("prod is not clean after the rename: %q %v", st, err)
	}
	if got := e.postings(t, "yara:prod/MAL_Charlie"); len(got) != len(posted) {
		t.Errorf("the new key has %d postings, want %d", len(got), len(posted))
	}
	if n := e.count(t, `SELECT count(*) FROM evidence_key WHERE key = 'yara:prod/MAL_Bravo_Loader'`); n != 0 {
		t.Error("the old key is still a key")
	}
	if n := e.count(t, `SELECT count(*) FROM rule r JOIN ruleset s ON s.id = r.ruleset_id WHERE s.name = 'prod' AND r.indexed_hash IS NOT r.source_hash`); n != 0 {
		t.Errorf("%d rules are not indexed after the rename", n)
	}
	if got := e.count(t, `SELECT count(*) FROM generation`); got != runs {
		t.Errorf("the rename made %d index generations", got-runs)
	}
	en := e.entry(t, "MAL_Charlie")
	if en == nil || en.State != StatePass || en.Pending == nil || e.entry(t, "MAL_Bravo_Loader") != nil {
		t.Fatalf("the library after the rename: %+v", en)
	}
	// Its waiting draft still publishes as its next version.
	if res, err := e.home.Promote(ctx, Request{Rule: "MAL_Charlie"}, nil); err != nil || res.Version != 2 || !res.Replaced {
		t.Fatalf("promote after the rename: %+v %v", res, err)
	}

	// Switched off: the .off file takes the name.
	if _, err := e.home.Disable(ctx, "MAL_Charlie"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.home.Rename(ctx, "MAL_Charlie", "MAL_Delta"); err != nil {
		t.Fatal(err)
	}
	if !exists(filepath.Join(e.prod, "bravo", "MAL_Delta.yar"+OffSuffix)) || exists(newOn+OffSuffix) {
		t.Error("the switched-off file did not take the name")
	}
	if en := e.entry(t, "MAL_Delta"); en == nil || en.Where != Off {
		t.Errorf("the library after renaming a switched-off rule: %+v", en)
	}
	if res, err := e.home.Enable(ctx, "MAL_Delta", 0, nil); err != nil || res.IndexErr != "" {
		t.Fatalf("enable after the rename: %+v %v", res, err)
	}
	if got := e.postings(t, "yara:prod/MAL_Delta"); len(got) == 0 {
		t.Error("the renamed rule is not indexed after it is enabled")
	}
}

// TestRenameRefused: a published rule another published rule's condition
// names keeps its name.
func TestRenameRefused(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	e.write(t, "prod/uses.yar", "rule Uses_Alpha { condition: Pub_Alpha and filesize > 1 }\n")
	if _, err := e.home.Rename(ctx, "Pub_Alpha", "Pub_Beta"); err == nil || !strings.Contains(err.Error(), "Uses_Alpha") {
		t.Fatalf("rename of a rule a condition names: %v", err)
	}
	if e.entry(t, "Pub_Alpha") == nil {
		t.Error("the refused rename changed prod")
	}
}

// TestAdoptHashes: a test status an older build recorded holds a hash of
// the whole rule text. It is taken over, so the rule is not stale, and a
// details edit after that leaves it passing.
func TestAdoptHashes(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	e.draft(t, "MAL_Bravo", "bravo", "sbgen/bravo/marker", "fp_files == 0")
	if _, err := e.home.Promote(ctx, Request{Rule: "MAL_Bravo"}, nil); err != nil {
		t.Fatal(err)
	}
	set, err := e.home.prodRules()
	if err != nil {
		t.Fatal(err)
	}
	legacy := ""
	for _, r := range set {
		if r.Name == "MAL_Bravo" {
			legacy = fmtHash(r.LegacyHash)
		}
	}
	e.home.updateStatus(func(m map[string]Status) {
		st := m["MAL_Bravo"]
		st.SourceHash = legacy
		m["MAL_Bravo"] = st
	})
	en := e.entry(t, "MAL_Bravo")
	if en.State != StatePass {
		t.Fatalf("an older build's status: %s (%s)", en.State, en.StateWhy)
	}
	if st := e.home.LoadStatus()["MAL_Bravo"]; st.SourceHash == legacy {
		t.Error("the record still holds the old hash")
	}
	// Put the old hash back and edit the details straight away: the save
	// takes the record over before it writes.
	e.home.updateStatus(func(m map[string]Status) {
		st := m["MAL_Bravo"]
		st.SourceHash = legacy
		m["MAL_Bravo"] = st
	})
	if _, err := e.home.Save(ctx, SaveRequest{Was: "MAL_Bravo", Text: strings.Replace(en.Text, `author = "t"`, `author = "u"`, 1)}); err != nil {
		t.Fatal(err)
	}
	if en := e.entry(t, "MAL_Bravo"); en.State != StatePass {
		t.Errorf("after a details edit over an older build's status: %s (%s)", en.State, en.StateWhy)
	}
}
