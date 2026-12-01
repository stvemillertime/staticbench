package tui

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"staticbench/internal/config"
	"staticbench/internal/tui/views"
)

// The Strings view's [wrap lines] switch, at the end of the search row
// ([wrap] on a narrow one): a click, alt+w and
// the palette's command each switch it; lit, a long string is on more
// rows than one; and it is ui.toml's strings_wrap.
func TestStringsWrapChip(t *testing.T) {
	c := &clock{t: time.Unix(1_000_000, 0)}
	a := newSampleApp(t, fixtureSample(), 98, 34, c)
	press(a, "2")
	sv := strsView(a, PanelCenter)
	rows := func() int { return sv.Drawn() }
	url := func() int { // the screen lines with a piece of the fixture's URL
		n := 0
		for _, l := range plain(a) {
			if strings.Contains(l, "203.0.") || strings.Contains(l, "/gate") {
				n++
			}
		}
		return n
	}
	off, offURL := rows(), url()
	if a.set.ui.StringsWrap {
		t.Fatal("wrap is on by default")
	}
	if n := strings.Count(strings.Join(plain(a), "\n"), "wrap"); n != 1 {
		t.Fatalf("wrap is drawn %d times, want once (the search row):\n%s", n, strings.Join(plain(a), "\n"))
	}
	if !clickText(t, a, "[wrap]") || !a.set.ui.StringsWrap {
		t.Fatalf("a click on [wrap] did not switch it on:\n%s", strings.Join(plain(a), "\n"))
	}
	if !strings.Contains(a.Status(), "wrap") {
		t.Errorf("status %q", a.Status())
	}
	if on := url(); on <= offURL {
		t.Errorf("wrapped: the URL is on %d lines, %d before:\n%s", on, offURL, strings.Join(plain(a), "\n"))
	}
	if strings.Contains(strings.Join(plain(a), "\n"), `"http://203.0.…`) {
		t.Errorf("wrapped: the URL is still cut:\n%s", strings.Join(plain(a), "\n"))
	}
	press(a, "alt+w")
	if a.set.ui.StringsWrap || rows() != off || url() != offURL {
		t.Errorf("alt+w did not switch it off: %v, %d rows (%d), URL on %d lines", a.set.ui.StringsWrap, rows(), off, url())
	}
	// The key every terminal sends (alt+w needs Option as Meta on a Mac).
	press(a, "\\", "w")
	if !a.set.ui.StringsWrap {
		t.Error(`\ w did not switch it on`)
	}
	press(a, "\\", "w")
	if a.set.ui.StringsWrap {
		t.Error(`\ w did not switch it off`)
	}
	if ok, why := a.Can("strs.wrap", Args{}); !ok {
		t.Fatalf("the palette cannot wrap: %s", why)
	}
	a.Run("strs.wrap", Args{})
	if !a.set.ui.StringsWrap {
		t.Error("the palette's command did not switch it on")
	}
	// Off the Strings view the command is not offered.
	press(a, "1")
	if ok, _ := a.Can("strs.wrap", Args{}); ok {
		t.Error("strs.wrap is offered in the Hex view")
	}

	p := filepath.Join(t.TempDir(), "ui.toml")
	if err := config.WriteUI(p, a.set.ui); err != nil {
		t.Fatal(err)
	}
	if u, err := config.ReadUI(p); err != nil || !u.StringsWrap {
		t.Errorf("ui.toml: strings_wrap %v, %v", u.StringsWrap, err)
	}
}

// The switch is the last thing on the Strings view's search row:
// [wrap lines] on a wide row, [clear all] before it and [clear] before
// that while the search holds text, and each still does its own thing. Hex's
// search row has none.
func TestWrapOnSearchRow(t *testing.T) {
	c := &clock{t: time.Unix(1_000_000, 0)}
	a := newSampleApp(t, fixtureSample(), 160, 40, c)
	press(a, "2")
	sv := strsView(a, PanelCenter)
	searchRow := func() string {
		t.Helper()
		for _, l := range plain(a) {
			if strings.Contains(l, "wrap") {
				return l
			}
		}
		t.Fatalf("no wrap on the screen:\n%s", strings.Join(plain(a), "\n"))
		return ""
	}
	if l := searchRow(); !strings.Contains(l, "/ search") || !strings.Contains(l, "[wrap lines]│") {
		t.Fatalf("the switch is not at the end of the search row: %q", l)
	}
	press(a, "/")
	typeText(a, "dll")
	press(a, "enter")
	settle(a)
	if l := searchRow(); !strings.Contains(l, "[clear] [clear all] [wrap lines]│") || !strings.Contains(l, "/ dll") {
		t.Fatalf("the searched row: %q", l)
	}
	if !clickText(t, a, "[wrap lines]") || !a.set.ui.StringsWrap || sv.Filter() != "dll" {
		t.Fatalf("a click on [wrap lines]: wrap %v, search %q", a.set.ui.StringsWrap, sv.Filter())
	}
	if !clickText(t, a, "[clear]") || sv.Filter() != "" || !a.set.ui.StringsWrap {
		t.Fatalf("a click on [clear]: search %q, wrap %v", sv.Filter(), a.set.ui.StringsWrap)
	}
	if !clickText(t, a, "[wrap lines]") || a.set.ui.StringsWrap {
		t.Fatal("a second click did not switch it off")
	}
	press(a, "1")
	if strings.Contains(strings.Join(plain(a), "\n"), "[wrap") {
		t.Errorf("Hex has a wrap switch:\n%s", strings.Join(plain(a), "\n"))
	}
}

// Hovering the switch, and a space's dot in a Strings row, says what each
// is.
func TestWrapAndSpaceDotExplained(t *testing.T) {
	c := &clock{t: time.Unix(1_000_000, 0)}
	a := newSampleApp(t, fixtureSample(), 160, 40, c)
	press(a, "2")
	at := func(s string, dx int) string {
		t.Helper()
		for y, l := range plain(a) {
			if i := strings.Index(l, s); i >= 0 {
				_, text, ok := a.explainAt(len([]rune(l[:i]))+dx, y)
				if !ok {
					t.Fatalf("nothing explains %q", s)
				}
				return text
			}
		}
		t.Fatalf("no %q on the screen:\n%s", s, strings.Join(plain(a), "\n"))
		return ""
	}
	if got := at("[wrap lines]", 3); !strings.Contains(got, "goes on over the next rows") {
		t.Errorf("[wrap lines] is explained as %q", got)
	}
	if got := at(`"cmd.exe·/c`, 8); !strings.Contains(got, "is a space of the string") {
		t.Errorf("a space's dot is explained as %q", got)
	}
	// And in the Inspector's value, for the string under the cursor.
	sv := strsView(a, PanelCenter)
	sv.SetFilter("cmd.exe", false)
	settle(a)
	if got := at("value cmd.exe·/c", 13); !strings.Contains(got, "is a space of the value") {
		t.Errorf("the Inspector's dot is explained as %q", got)
	}
}

// The Strings view's [clear all], before [wrap lines] on the search row:
// a click, \ a, the menu and the palette's command each empty the search
// and put every chip back, the goodware filter (the Evidence panel's
// STRINGS section's too) with them. Wrap stays as it is. With nothing
// set it is dim and says so, and off the Strings view it is not offered.
func TestStringsClearAll(t *testing.T) {
	c := &clock{t: time.Unix(1_000_000, 0)}
	a := newSampleApp(t, fixtureSample(), 160, 40, c)
	press(a, "2")
	sv := strsView(a, PanelCenter)
	settle(a)
	all := sv.Rows()
	row := func() string {
		t.Helper()
		for _, l := range plain(a) {
			if strings.Contains(l, "[wrap lines]") {
				return l
			}
		}
		t.Fatalf("no search row:\n%s", strings.Join(plain(a), "\n"))
		return ""
	}
	if l := row(); !strings.Contains(l, "[clear all] [wrap lines]│") {
		t.Fatalf("[clear all] is not before [wrap lines]: %q", l)
	}
	if ok, why := a.Can("strs.clear", Args{}); ok || !strings.Contains(why, "nothing to clear") {
		t.Errorf("nothing set: Can %v, %q", ok, why)
	}
	clickText(t, a, "[clear all]")
	if !strings.Contains(a.Status(), "nothing to clear") {
		t.Errorf("a click with nothing set: %q", a.Status())
	}
	set := func() {
		t.Helper()
		a.Run("strs.wrap", Args{})
		press(a, "/")
		typeText(a, "e")
		press(a, "enter")
		a.Run("strs.kind", Args{Step: 1})
		a.Run("strs.minlen", Args{Step: 1})
		a.strFilt.Hide = views.Uncommon
		settle(a)
		if l := row(); sv.Rows() >= all || !sv.Filtered() || !strings.Contains(l, "[clear] [clear all] [wrap lines]│") {
			t.Fatalf("set: %d of %d rows, row %q", sv.Rows(), all, l)
		}
	}
	cleared := func(how string) {
		t.Helper()
		settle(a)
		kind, source := sv.Chips()
		if sv.Rows() != all || sv.Filtered() || sv.Filter() != "" || kind != "all" || source != "all" || a.strFilt != (views.StringFilters{}) {
			t.Errorf("%s: %d of %d rows, search %q, kinds %s, source %s, filter %v", how, sv.Rows(), all, sv.Filter(), kind, source, a.strFilt)
		}
		if !a.set.ui.StringsWrap {
			t.Errorf("%s switched wrap off", how)
		}
		if !strings.Contains(a.Status(), "search and filters cleared") || !strings.Contains(a.Status(), "STRINGS") {
			t.Errorf("%s: status %q", how, a.Status())
		}
		if l := row(); strings.Contains(l, "[clear] ") {
			t.Errorf("%s: the row still has the search's [clear]: %q", how, l)
		}
		a.Run("strs.wrap", Args{})
	}
	set()
	if !clickText(t, a, "[clear all]") {
		t.Fatal("no [clear all] to click")
	}
	cleared("a click")
	set()
	press(a, "\\", "a")
	cleared(`\ a`)
	set()
	a.Run("strs.clear", Args{})
	cleared("the command")
	// The search being typed is ended with it.
	press(a, "/")
	typeText(a, "dll")
	a.Run("strs.clear", Args{Panel: PanelCenter})
	if a.filter != nil || sv.Filter() != "" {
		t.Errorf("typing: still typing %v, search %q", a.filter != nil, sv.Filter())
	}
	// The menu has it in Strings, and not in Hex.
	has := func() bool {
		sp := a.findMenuSpec(searchMenu, `\ a`, PanelCenter)
		return sp != nil && sp.Command == "strs.clear"
	}
	if !has() {
		t.Error("the Strings menu has no strs.clear")
	}
	for y, l := range plain(a) {
		if i := strings.Index(l, "[clear all]"); i >= 0 {
			if _, got, ok := a.explainAt(len([]rune(l[:i]))+3, y); !ok || !strings.Contains(got, "every chip") {
				t.Errorf("[clear all] is explained as %q", got)
			}
		}
	}
	press(a, "1")
	if ok, _ := a.Can("strs.clear", Args{}); ok || has() {
		t.Error("strs.clear is offered in the Hex view")
	}
	if strings.Contains(strings.Join(plain(a), "\n"), "[clear all]") {
		t.Error("Hex has a [clear all]")
	}
}

// A narrow search row keeps [wrap] and has no [clear all].
func TestClearAllNarrow(t *testing.T) {
	c := &clock{t: time.Unix(1_000_000, 0)}
	a := newSampleApp(t, fixtureSample(), 98, 34, c)
	press(a, "2")
	s := strings.Join(plain(a), "\n")
	if !strings.Contains(s, "[wrap]") || strings.Contains(s, "clear all") {
		t.Errorf("the narrow row:\n%s", s)
	}
	a.Run("strs.kind", Args{Step: 1})
	press(a, "\\", "a")
	if strsView(a, PanelCenter).Filtered() {
		t.Error(`\ a did nothing on a narrow row`)
	}
}
