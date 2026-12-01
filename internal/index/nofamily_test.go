package index

import (
	"bytes"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// TestNoFamilyInTheCode is the rule that family does not exist.
// The word is in the code, the tests, the fixtures and the goldens only
// where a file is listed here: the migrations (forward-only, and 0010
// that drops it), the readers that still load an old user file naming it
// and their tests, a test that an analyst's own meta line is kept, and
// the uses that mean something else.
func TestNoFamilyInTheCode(t *testing.T) {
	root := filepath.Join("..", "..")
	allowed := []string{
		// the schema's history and the migration that drops it
		"internal/index/migrations/", "internal/index/migrate_test.go", "internal/index/nofamily_test.go",
		// old user files still load
		"internal/profile/gone.go", "internal/profile/gone_test.go",
		"internal/ruletest/report/gone.go", "internal/ruletest/report/gone_test.go",
		"internal/theme/gone.go", "internal/theme/gone_test.go",
		"internal/plugin/gone.go", "internal/plugin/grid_test.go",
		"internal/wizard/gone.go", "internal/wizard/wizard_test.go",
		"internal/derive/saved.go", "internal/derive/gone_test.go",
		"internal/cases/gone_test.go",
		"internal/wizard/wizhome/home_test.go", // a draft saved in an old subfolder
		"internal/wizard/finder_test.go",       // a new rule's text has none
		// an analyst's own meta line in a rule's text is kept as typed
		"internal/wizard/hand_test.go", "internal/tui/wizhand_test.go",
		// other meanings: a font, a group of key bindings, a group of
		// string mutations, Windows property names
		"tools/keylat/svg.go", "internal/tui/keysheet.go", "internal/mutate/mutate.go", "internal/parsers/lnk/names_gen.go",
	}
	var bad []string
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel := filepath.ToSlash(strings.TrimPrefix(p, root+string(filepath.Separator)))
		if d.IsDir() {
			if n := d.Name(); n == ".git" || n == ".build" || n == ".superpowers" || n == "docs" || n == "third_party" || n == "node_modules" {
				return filepath.SkipDir
			}
			return nil
		}
		switch filepath.Ext(p) {
		case ".go", ".sql", ".golden", ".toml", ".yar", ".txt", ".json", ".csv":
		default:
			if d.Name() != "Makefile" {
				return nil
			}
		}
		if slices.ContainsFunc(allowed, func(a string) bool { return rel == a || strings.HasSuffix(a, "/") && strings.HasPrefix(rel, a) }) {
			return nil
		}
		fi, err := d.Info()
		if err != nil {
			return err
		}
		if fi.Size() > 4<<20 || !fi.Mode().IsRegular() {
			return nil
		}
		b, err := os.ReadFile(p) //nolint:gosec // the repository's own files
		if err != nil {
			return err
		}
		if i := bytes.Index(bytes.ToLower(b), []byte("famil")); i >= 0 {
			bad = append(bad, fmt.Sprintf("%s:%d", rel, 1+bytes.Count(b[:i], []byte("\n"))))
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(bad) > 0 {
		t.Errorf("family is named outside the files that may name it:\n  %s", strings.Join(bad, "\n  "))
	}
}
