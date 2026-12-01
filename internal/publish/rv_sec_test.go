package publish

import (
	"os"
	"path/filepath"
	"testing"
)

// TestRVSEC009RuleWritesStayInRulesets, for publish: a link
// in prod or drafts named like a rule folder (prod can be a clone of somebody
// else's repository) never takes a publish's write, or a switch-off's
// rename, out of the rule sets folder.
func TestRVSEC009RuleWritesStayInRulesets(t *testing.T) {
	rs := t.TempDir()
	outside := t.TempDir()
	if err := os.MkdirAll(filepath.Join(rs, "prod", "loadery"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(rs, "prod", "loaderx")); err != nil {
		t.Fatal(err)
	}
	h := &Home{Rulesets: rs}
	if err := h.writeRule(filepath.Join(rs, "prod", "loaderx", "R.yar"), []byte("rule R { condition: true }")); err == nil {
		t.Error("a rule was written through a link")
	}
	if err := h.writeRule(filepath.Join(rs, "prod", "loadery", "R.yar"), []byte("rule R { condition: true }")); err != nil {
		t.Fatal(err)
	}
	if err := h.moveRule(filepath.Join(rs, "prod", "loadery", "R.yar"), filepath.Join(rs, "prod", "loaderx", "R.yar.off")); err == nil {
		t.Error("a rule was moved through a link")
	}
	if err := h.writeRule(filepath.Join(outside, "R.yar"), nil); err == nil {
		t.Error("a path outside the rule sets was written")
	}
	if ents, _ := os.ReadDir(outside); len(ents) > 0 {
		t.Errorf("written outside the rule sets: %s", ents[0].Name())
	}
	if err := h.moveRule(filepath.Join(rs, "prod", "loadery", "R.yar"), filepath.Join(rs, "prod", "loadery", "R.yar.off")); err != nil {
		t.Fatal(err)
	}
}
