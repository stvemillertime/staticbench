package views

import (
	"strings"
	"testing"

	"github.com/charmbracelet/x/ansi"

	"staticbench/internal/theme"
)

// TestSearchLine: the row is w wide at every width, has the hint until
// something is typed, the typing cursor while it is, the count, and
// [clear] at its right end while it holds text.
func TestSearchLine(t *testing.T) {
	tk := theme.Resolve(theme.MonoTheme())
	draw := func(w int, hint, text string, editing bool, count string) (string, int, int) {
		var b strings.Builder
		x0, x1 := SearchLine(&b, tk, w, hint, text, editing, count)
		return ansi.Strip(b.String()), x0, x1
	}
	for _, w := range []int{8, 12, 20, 40, 98} {
		for _, c := range []struct {
			hint, text string
			editing    bool
			count      string
		}{{"", "", false, "0 of 9"}, {"/ search: text, or bytes as {4d 5a}", "", false, ""}, {"", "", true, "9 of 9"},
			{"", "http", true, "3 of 3,408"}, {"", "a very long search text that does not fit", false, "1 of 2"}, {"", "x\u202ey", false, "1 found"}} {
			row, x0, x1 := draw(w, c.hint, c.text, c.editing, c.count)
			if got := ansi.StringWidth(row); got != w {
				t.Errorf("w=%d %+v: %d wide: %q", w, c, got, row)
			}
			if has := strings.HasSuffix(row, ClearLabel); has != (x1 > x0) || has && (x1 != w || x1-x0 != len(ClearLabel)) {
				t.Errorf("w=%d %+v: [clear] at %d..%d in %q", w, c, x0, x1, row)
			}
			if c.text == "" && x1 > x0 {
				t.Errorf("w=%d: [clear] with nothing to clear", w)
			}
		}
	}
	if row, _, _ := draw(40, "", "", false, "1 of 2"); !strings.HasPrefix(row, SearchHint) {
		t.Errorf("idle: %q", row)
	}
	if row, _, _ := draw(12, "", "", false, ""); !strings.HasPrefix(row, SearchHintShort) {
		t.Errorf("idle, narrow: %q", row)
	}
	if row, _, _ := draw(50, "/ search: bytes", "", false, ""); !strings.HasPrefix(row, "/ search: bytes") {
		t.Errorf("a view's own hint: %q", row)
	}
	if row, _, _ := draw(50, "", "http", true, "3 of 3,408"); !strings.HasPrefix(row, "/ http▏") || !strings.Contains(row, " 3 of 3,408 "+ClearLabel) {
		t.Errorf("typing: %q", row)
	}
	// A hidden character in the text (a paste) is drawn as its escape.
	if row, _, _ := draw(50, "", "x\u202ey", false, ""); strings.ContainsRune(row, '\u202e') || !strings.Contains(row, `\u202e`) {
		t.Errorf("a bidi control in the search: %q", row)
	}
}

func TestMatchWords(t *testing.T) {
	for _, c := range []struct {
		q     string
		parts []string
		want  bool
	}{
		{"", []string{"anything"}, true},
		{"krnl dll", []string{"KRNL32.DLL"}, true},
		{"krnl dll", []string{"krnl32", "x.dll"}, true}, // a word in each part
		{"krnl exe", []string{"krnl32.dll"}, false},
		{"ß", []string{"Straße"}, true},
		{"É", []string{"café"}, true}, // beyond ASCII: lowered
		{"abc", []string{"ab"}, false},
		{"0x1400", []string{"sub", "0x140001000"}, true},
	} {
		if got := MatchWords(SearchWords(c.q), c.parts...); got != c.want {
			t.Errorf("%q in %q: %v", c.q, c.parts, got)
		}
	}
	if !HasWords("krnl32.dll", SearchWords("DLL krnl")) || HasWords("krnl32.dll", SearchWords("exe")) {
		t.Error("HasWords")
	}
}

func TestSearchCount(t *testing.T) {
	for want, c := range map[string]SearchCount{
		"12 of 3,408":   {Shown: 12, Total: 3408},
		"41 found":      {Shown: 41, Found: true},
		"10,000+ found": {Shown: 10000, Found: true, More: true},
		SearchBusy:      {Shown: 3, Found: true, Busy: true},
	} {
		if got := c.String(); got != want {
			t.Errorf("%+v: %q, want %q", c, got, want)
		}
	}
}
