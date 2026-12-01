package views

import (
	"strings"
	"testing"

	"staticbench/internal/evidence"
	"staticbench/internal/theme"
)

// A badge of all zeros is the unique colour, whole; any count keeps the
// colour-a-column badge; a mono theme changes no text.
func TestBadgeUnique(t *testing.T) {
	tk := theme.Resolve(theme.Mocha())
	open, _ := tk.SGR(theme.Unique)
	if open == "" {
		t.Fatal("the Unique role has no colour in mocha")
	}
	zero := BadgeColumns(tk, &evidence.Prevalence{MalTotal: 10, GoodTotal: 10})
	if zero != tk.Render(theme.Unique, "0m 0g") {
		t.Errorf("all zeros: %q", zero)
	}
	for _, p := range []*evidence.Prevalence{{MalFiles: 1}, {GoodFiles: 2}, {MalFiles: 3, GoodFiles: 4}} {
		if Unique(p) || strings.Contains(BadgeColumns(tk, p), open) {
			t.Errorf("%+v is drawn as unique", p)
		}
	}
	if Unique(nil) {
		t.Error("an unresolved badge is unique")
	}
	if got := BadgeColumns(theme.Resolve(theme.MonoTheme()), &evidence.Prevalence{}); !strings.Contains(got, "0m 0g") {
		t.Errorf("mono: %q", got)
	}
}
