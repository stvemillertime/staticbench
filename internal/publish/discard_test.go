package publish

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"staticbench/internal/rulesets"
)

// TestDiscardRestore: a discarded draft's three files (rule, test, A/B
// history) go, and the folder they were in stays; RestoreDraft writes them
// back byte for byte with their modes and modification times, and the
// rule set finds the rule again. A restore over a draft saved again
// since writes nothing.
func TestDiscardRestore(t *testing.T) {
	e := setup(t)
	e.draft(t, "MAL_Bravo", "bravo", "sbgen/bravo/marker", "fp_files == 0")
	dir := filepath.Join(e.paths.Rulesets, rulesets.DraftsName, "bravo")
	names := []string{"MAL_Bravo.yar", "MAL_Bravo.test.toml", "MAL_Bravo.history.toml"}
	type file struct {
		data []byte
		mode os.FileMode
		mt   time.Time
	}
	before := map[string]file{}
	old := time.Date(2026, 11, 1, 10, 30, 0, 0, time.UTC)
	for i, n := range names {
		p := filepath.Join(dir, n)
		mode := os.FileMode(0o640 + i) // three different modes
		if err := os.Chmod(p, mode); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(p, old, old.Add(time.Duration(i)*time.Hour)); err != nil {
			t.Fatal(err)
		}
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		st, _ := os.Stat(p)
		before[n] = file{b, st.Mode().Perm(), st.ModTime()}
	}
	d, err := e.home.DiscardDraft("MAL_Bravo")
	if err != nil {
		t.Fatal(err)
	}
	if d.Rel != "bravo/MAL_Bravo.yar" || len(d.Files) != 3 {
		t.Fatalf("discarded %+v", d)
	}
	if ents, err := os.ReadDir(dir); err != nil || len(ents) != 0 {
		t.Fatalf("the draft's folder after the discard: %v, %d files", err, len(ents))
	}
	if _, err := rulesets.FindRule(e.paths.Rulesets, rulesets.DraftsName, "MAL_Bravo"); err == nil {
		t.Fatal("the draft is still in drafts")
	}
	if err := e.home.RestoreDraft(d); err != nil {
		t.Fatal(err)
	}
	for _, n := range names {
		p := filepath.Join(dir, n)
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		st, _ := os.Stat(p)
		w := before[n]
		if !bytes.Equal(b, w.data) || st.Mode().Perm() != w.mode || !st.ModTime().Equal(w.mt) {
			t.Errorf("%s: %d bytes %v %v, want %d bytes %v %v", n, len(b), st.Mode().Perm(), st.ModTime(), len(w.data), w.mode, w.mt)
		}
	}
	if _, err := rulesets.FindRule(e.paths.Rulesets, rulesets.DraftsName, "MAL_Bravo"); err != nil {
		t.Errorf("the restored draft is not found: %v", err)
	}
	entries, _ := os.ReadDir(dir)
	for _, x := range entries {
		if strings.HasPrefix(x.Name(), ".tmp-") {
			t.Errorf("a temporary file is left: %s", x.Name())
		}
	}

	// A draft of the same name saved since: nothing is written over it.
	d2, err := e.home.DiscardDraft("MAL_Bravo")
	if err != nil {
		t.Fatal(err)
	}
	e.draft(t, "MAL_Bravo", "bravo", "sbgen/bravo/other", "fp_files == 0")
	newer, _ := os.ReadFile(filepath.Join(dir, "MAL_Bravo.yar"))
	if err := e.home.RestoreDraft(d2); err == nil || !strings.Contains(err.Error(), "exists again") {
		t.Fatalf("restore over a new draft: %v", err)
	}
	if now, _ := os.ReadFile(filepath.Join(dir, "MAL_Bravo.yar")); !bytes.Equal(now, newer) {
		t.Error("the restore wrote over the new draft")
	}
}
