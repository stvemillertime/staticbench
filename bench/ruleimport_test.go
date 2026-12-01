package bench

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"staticbench/internal/config"
	"staticbench/internal/publish"
	"staticbench/internal/rulesets"
)

// One rule set: prod holds every rule the analyst has,
// an imported set of 1,500 among them, one rule per file. The budgets are
// what the Rules page waits for with that many files: reading the library
// (a job, each time the page is come to) and compiling prod from source
// (once per change of a rule; a load from the compiled cache is not
// this). The import itself is measured and logged, not budgeted: it
// writes 1,500 files in place, each synced, once.
const (
	importRules         = 1500
	libraryLoadBudget   = 400 * time.Millisecond
	prodCompile1500Cold = 2 * time.Second
)

func TestBudgetImportedLibrary(t *testing.T) {
	budgetTest(t)
	empty := filepath.Join(t.TempDir(), "gitconfig")
	if err := os.WriteFile(empty, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GIT_CONFIG_GLOBAL", empty)
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	t.Setenv(config.EnvHome, t.TempDir())
	paths, err := config.Load()
	if err != nil {
		t.Fatal(err)
	}
	if err := paths.Ensure(); err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	b.WriteString("import \"pe\"\nimport \"math\"\n\nprivate rule Imp_Helper { condition: pe.number_of_sections > 0 }\n\n")
	for i := range importRules {
		fmt.Fprintf(&b, "rule Imp_%04d : imported\n{\n    meta:\n        description = \"generated rule %d\"\n        author = \"bench\"\n"+
			"    strings:\n        $a = \"imp-marker-%04d\" ascii wide\n        $b = { 4D 5A %02X %02X ?? ?? 50 45 }\n"+
			"    condition:\n        (is_pe or Imp_Helper) and any of them and filesize < 20MB\n}\n\n", i, i, i, i&0xff, (i>>8)&0xff)
	}
	file := filepath.Join(t.TempDir(), "sbrules.yar")
	if err := os.WriteFile(file, []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	h := &publish.Home{Rulesets: paths.Rulesets, Compiled: paths.Compiled, Cache: paths.Cache}
	ctx := context.Background()
	start := time.Now()
	rep, err := h.Import(ctx, publish.ImportRequest{Path: file})
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Imported) != importRules+1 || len(rep.Drafts)+len(rep.Skipped) != 0 {
		t.Fatalf("import: %s", rep.Summary())
	}
	t.Logf("import of %d rules into prod, one file each, committed: %v", importRules, time.Since(start).Round(time.Millisecond))

	assertBudget(t, fmt.Sprintf("Library read with %d imported rules", importRules), p95(t, 10, func() error {
		lib, err := h.Library(ctx)
		if err == nil && len(lib.Entries) != importRules {
			err = fmt.Errorf("%d entries", len(lib.Entries))
		}
		return err
	}), libraryLoadBudget)

	set, err := rulesets.SetFor(paths.Rulesets, rulesets.ProdName)
	if err != nil {
		t.Fatal(err)
	}
	prelude := filepath.Join(paths.Rulesets, rulesets.ProdName, filepath.FromSlash(rulesets.PreludeRel))
	assertBudget(t, fmt.Sprintf("prod compiled from source with %d imported rules", importRules), p95(t, 5, func() error {
		src, err := rulesets.Load(set, prelude)
		if err != nil {
			return err
		}
		c, err := rulesets.Compile(src, t.TempDir()) // an empty cache: a real compile
		if err != nil {
			return err
		}
		c.Yara.Destroy()
		return nil
	}), prodCompile1500Cold)
}
