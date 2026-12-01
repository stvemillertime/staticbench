package publish

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"staticbench/internal/rulesets"
)

// TestDisableEnable: a disabled rule stays in prod under .yar.off with its
// test and history, leaves the compiled set and the index, is listed by
// the Library as off, and comes back whole when enabled. A new version
// published over a switched-off rule takes its place and is on; an update
// keeps the version number. Drafts are listed, a draft named like a
// published rule as that rule's pending version.
func TestDisableEnable(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	e.draft(t, "MAL_Bravo", "bravo", "sbgen/bravo/marker", "fp_files == 0")
	if _, err := e.home.Promote(ctx, Request{Rule: "MAL_Bravo"}, nil); err != nil {
		t.Fatal(err)
	}
	const key = "yara:prod/MAL_Bravo"
	on := filepath.Join(e.prod, "bravo", "MAL_Bravo.yar")
	entry := func() Entry {
		t.Helper()
		lib, err := e.home.Library(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, x := range lib.Entries {
			if x.Rule == "MAL_Bravo" {
				return x
			}
		}
		t.Fatalf("the library lost MAL_Bravo: %+v", lib.Entries)
		return Entry{}
	}
	if x := entry(); x.Where != Published || !x.HasPrev || x.Prev.MalFiles != 9 {
		t.Fatalf("published entry %+v", x)
	}

	// Disable.
	dr, err := e.home.Disable(ctx, "MAL_Bravo")
	if err != nil {
		t.Fatal(err)
	}
	if dr.File != "bravo/MAL_Bravo.yar.off" || dr.Commit == "" || dr.IndexErr != "" || dr.Index.Removed != 9 {
		t.Fatalf("disable %+v %+v", dr, dr.Index)
	}
	if _, err := os.Stat(on); err == nil {
		t.Fatal("the rule file is still on")
	}
	for _, f := range []string{"MAL_Bravo.yar.off", "MAL_Bravo.test.toml", "MAL_Bravo.history.toml"} {
		if _, err := os.Stat(filepath.Join(e.prod, "bravo", f)); err != nil {
			t.Errorf("prod lost %s: %v", f, err)
		}
	}
	if _, err := rulesets.FindRule(e.paths.Rulesets, rulesets.ProdName, "MAL_Bravo"); err == nil {
		t.Error("a disabled rule is still in the rule set")
	}
	if p := e.postings(t, key); len(p) != 0 {
		t.Errorf("%d postings after disable", len(p))
	}
	if out := gitLog(t, e.prod, "--format=%s", "-1"); !strings.HasPrefix(out, "disable: MAL_Bravo v1") {
		t.Errorf("commit %q", out)
	}
	if out, _ := rulesets.Git(ctx, e.prod, "status", "--porcelain"); strings.TrimSpace(out) != "" {
		t.Errorf("prod is dirty after disable:\n%s", out)
	}
	x := entry()
	if x.Where != Off || x.HasPrev || !x.HasTest || len(x.Decisions) != 1 || !strings.Contains(x.Text, "rule MAL_Bravo") || x.File != "bravo/MAL_Bravo.yar.off" {
		t.Fatalf("off entry %+v", x)
	}
	if _, err := e.home.Disable(ctx, "MAL_Bravo"); err == nil || !strings.Contains(err.Error(), "already off") {
		t.Errorf("second disable: %v", err)
	}

	// Enable.
	er, err := e.home.Enable(ctx, "MAL_Bravo", 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	if er.File != "bravo/MAL_Bravo.yar" || er.Commit == "" || er.IndexErr != "" || er.Index.Matched != 9 {
		t.Fatalf("enable %+v %+v", er, er.Index)
	}
	if p := e.postings(t, key); len(p) != 9 {
		t.Errorf("%d postings after enable", len(p))
	}
	if x := entry(); x.Where != Published || x.Prev.MalFiles != 9 {
		t.Fatalf("enabled entry %+v", x)
	}
	if _, err := e.home.Enable(ctx, "MAL_Bravo", 0, nil); err == nil || !strings.Contains(err.Error(), "already on") {
		t.Errorf("second enable: %v", err)
	}

	// A draft of the same name is the rule's pending version, not a row.
	e.draft(t, "MAL_Bravo", "bravo", "SBGEN-BRAVO-CFG", "fp_files == 0")
	e.draft(t, "MAL_Draft_Only", "bravo", "SBGEN-BRAVO-CFG")
	lib, err := e.home.Library(ctx)
	if err != nil {
		t.Fatal(err)
	}
	n, draftOnly := 0, false
	for _, x := range lib.Entries {
		if x.Rule == "MAL_Bravo" {
			n++
			if x.Pending == nil || !strings.Contains(x.Pending.Text, "SBGEN-BRAVO-CFG") || x.Where != Published {
				t.Errorf("pending %+v", x.Pending)
			}
		}
		if x.Rule == "MAL_Draft_Only" {
			draftOnly = x.Where == Draft && x.Pending == nil && !x.HasPrev && x.Commit == ""
		}
	}
	if n != 1 || !draftOnly {
		t.Fatalf("%d MAL_Bravo rows, draft-only listed as a draft: %v", n, draftOnly)
	}

	// Published over the switched-off rule: version 2, on, the .off file gone.
	if _, err := e.home.Disable(ctx, "MAL_Bravo"); err != nil {
		t.Fatal(err)
	}
	res, err := e.home.Promote(ctx, Request{Rule: "MAL_Bravo"}, nil)
	if err != nil {
		t.Fatalf("%v %v", err, res.Blocked)
	}
	if !res.Replaced || res.Version != 2 || res.Prod != "bravo/MAL_Bravo.yar" {
		t.Fatalf("publish over off %+v", res)
	}
	if _, err := os.Stat(on + OffSuffix); err == nil {
		t.Error("the .off file is still there")
	}
	if out, _ := rulesets.Git(ctx, e.prod, "status", "--porcelain"); strings.TrimSpace(out) != "" {
		t.Errorf("prod is dirty after publishing over off:\n%s", out)
	}
	if x := entry(); x.Where != Published || x.Version != "2" || x.Pending != nil {
		t.Fatalf("after publish over off %+v", x)
	}

	// Update: the same version number, another text.
	e.draft(t, "MAL_Bravo", "bravo", "sbgen/bravo/marker", "fp_files == 0")
	res, err = e.home.Promote(ctx, Request{Rule: "MAL_Bravo", KeepVersion: true}, nil)
	if err != nil {
		t.Fatalf("%v %v", err, res.Blocked)
	}
	if !res.Updated || res.Version != 2 || !strings.HasPrefix(res.Message, "update: MAL_Bravo v2") {
		t.Fatalf("update %+v", res)
	}
	if b, _ := os.ReadFile(on); !strings.Contains(string(b), "sbgen/bravo/marker") || !strings.Contains(string(b), "version = 2") {
		t.Errorf("updated text:\n%s", b)
	}
}
