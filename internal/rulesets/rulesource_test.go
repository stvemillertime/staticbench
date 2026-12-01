package rulesets

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestFindRule(t *testing.T) {
	dir := t.TempDir()
	set := filepath.Join(dir, "prod", "loaderx")
	if err := os.MkdirAll(set, 0o755); err != nil {
		t.Fatal(err)
	}
	src := "import \"pe\"\n// lead\nrule A { condition: true }\n\nprivate rule B : t1 {\n  strings:\n    $a = \"}\" // }\n  condition:\n    $a\n} // tail\n"
	if err := os.WriteFile(filepath.Join(set, "a.yar"), []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	r, err := FindRule(dir, "prod", "B")
	if err != nil {
		t.Fatal(err)
	}
	want := "private rule B : t1 {\n  strings:\n    $a = \"}\" // }\n  condition:\n    $a\n}"
	if r.Text != want || r.File != "loaderx/a.yar" || r.Line != 5 {
		t.Errorf("got %+v", r)
	}
	if _, err := FindRule(dir, "prod", "C"); !errors.Is(err, ErrNoRule) {
		t.Errorf("missing rule: %v", err)
	}
	if _, err := FindRule(dir, "nope", "A"); !errors.Is(err, ErrNoRule) {
		t.Errorf("missing set: %v", err)
	}
}
