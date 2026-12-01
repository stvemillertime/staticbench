package wizhome

import (
	"os"
	"path/filepath"
	"testing"

	"staticbench/internal/rulesets"
)

// TestRVSEC009SaveStaysInDrafts: a link in
// drafts named like a rule's file must not take the save to wherever it
// points. (When there were other rule sets this was about a save's copy into a
// rule folder from someone else; drafts is the only place a save writes
// now, and the rule holds for it.)
func TestRVSEC009SaveStaysInDrafts(t *testing.T) {
	dir := t.TempDir()
	drafts := filepath.Join(dir, rulesets.DraftsName)
	outside := t.TempDir()
	if err := os.MkdirAll(drafts, 0o700); err != nil {
		t.Fatal(err)
	}
	d := draft(t)
	d.Meta.Set("description", "a test rule for the wizard")
	d.Sync()
	if err := os.Symlink(filepath.Join(outside, "x.yar"), filepath.Join(drafts, d.Name+".yar")); err != nil {
		t.Fatal(err)
	}
	if _, err := (Home{Rulesets: dir}).Save(d, "2026-11-19", rulesets.DefaultPrelude); err == nil {
		t.Error("a save through a link out of drafts was not refused")
	}
	if ents, _ := os.ReadDir(outside); len(ents) > 0 {
		t.Errorf("the save was written through the link, outside drafts: %s", ents[0].Name())
	}
}
