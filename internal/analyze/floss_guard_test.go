package analyze

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"staticbench/internal/engine"
	"staticbench/internal/engine/adapters"
)

// TestFLOSSNeverIndexed (ADR 0006): the batch paths'
// engines never include FLOSS or any strings adapter. Engines refuses the
// strings slot by every name, its default specs are YARA-X and features
// only, and no package of analyze, ingest, upkeep or the scan worker
// constructs the FLOSS adapter.
func TestFLOSSNeverIndexed(t *testing.T) {
	rs := engine.NewRuleSets(t.TempDir(), t.TempDir(), 0, 0)
	defer rs.Close()
	for _, name := range []string{"floss", "strings", "strx", " floss "} {
		if _, err := Engines([]string{name}, rs, nil); err == nil || !strings.Contains(err.Error(), "strings are never indexed") {
			t.Errorf("Engines(%q): %v", name, err)
		}
	}
	specs, err := Engines(nil, rs, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range specs {
		if in := s.Engine.Info(); in.Slot == adapters.SlotStrings || in.Name == "floss" {
			t.Errorf("a default spec runs %s/%s", in.Slot, in.Name)
		}
	}
	_, file, _, _ := runtime.Caller(0)
	root := filepath.Join(filepath.Dir(file), "..", "..")
	for _, dir := range []string{"internal/analyze", "internal/corpus", "internal/upkeep", "internal/worker"} {
		ents, err := os.ReadDir(filepath.Join(root, dir))
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range ents {
			if !strings.HasSuffix(e.Name(), ".go") || strings.HasSuffix(e.Name(), "_test.go") {
				continue
			}
			b, err := os.ReadFile(filepath.Join(root, dir, e.Name())) //nolint:gosec // the repo's own sources
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(b), "NewFLOSS(") || strings.Contains(string(b), "ProbeFLOSS(") {
				t.Errorf("%s/%s constructs FLOSS: the batch paths never run it", dir, e.Name())
			}
		}
	}
}
