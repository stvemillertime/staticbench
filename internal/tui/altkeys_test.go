package tui

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

// An alt+ key is never an action's only key: on a Mac, Option types a
// letter of its own (Option-W is ∑) unless the terminal was told it is
// Meta, and Terminal.app sends ESC f for Option-Right
// (docs/TERMINALS.md). Every binding that has one has another beside it.
func TestAltKeysAreNeverAlone(t *testing.T) {
	a := newSampleApp(t, fixtureSample(), 98, 22, nil)
	for _, c := range a.reg.All() {
		for _, b := range c.Bindings {
			var alt, other int
			for _, k := range b.Keys {
				if strings.Contains(k, "alt+") {
					alt++
				} else if k != "ctrl+i" { // Tab, without the kitty keyboard protocol
					other++
				}
			}
			if alt > 0 && other == 0 {
				t.Errorf("%s: %v has only alt (or ctrl+i) keys", c.ID, b.Keys)
			}
		}
	}
	// Keys that are read where they are typed, not from the registry.
	src, err := os.ReadFile("textedit.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range regexp.MustCompile(`case ("[^:]*"alt\+[^:]*):`).FindAllStringSubmatch(string(src), -1) {
		if !regexp.MustCompile(`"(ctrl|shift)\+`).MatchString(strings.ReplaceAll(m[1], `"alt+`, "")) {
			t.Errorf("textedit.go: case %s has only alt keys", m[1])
		}
	}
}
