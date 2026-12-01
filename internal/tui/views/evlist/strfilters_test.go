package evlist

import (
	"strings"
	"testing"

	"github.com/charmbracelet/x/ansi"

	"staticbench/internal/bus"
	"staticbench/internal/chaff"
	"staticbench/internal/evidence"
	"staticbench/internal/profile"
	"staticbench/internal/session"
	"staticbench/internal/theme"
	"staticbench/internal/tui/views"
)

func strEv(off int64, enc, s string) evidence.Evidence {
	e := evidence.New(evidence.StringValueKey(enc, s), "strx", s)
	e.Meta = map[string]string{"type": "static", "encoding": enc}
	e.Spans = []evidence.Span{{BufferID: buf, Offset: off, Length: int64(len(s)), Label: enc}}
	return e
}

// flossTag is FLOSS's word for a string strx found: one static
// occurrence with tags.
func flossTag(off int64, enc, s, tags string) evidence.Evidence {
	e := evidence.New(evidence.StringValueKey(enc, s), "floss", s)
	e.Children = []evidence.Evidence{{Kind: evidence.KindString, Source: "floss", Value: "static", Meta: map[string]string{"tags": tags},
		Spans: []evidence.Span{{BufferID: buf, Offset: off, Length: int64(len(s))}}}}
	return e
}

// filterStore is strings of every kind the section colours, with the
// chaff filter's and FLOSS's words: "common" is chaff by the filter,
// "floss noise" by FLOSS's #common alone, "few good" is in a few clean
// files (not chaff), and "kernel32.dll" is a stack string goodware has.
func filterStore(t *testing.T) *session.Store {
	t.Helper()
	st := session.NewStore(buf, 1<<12)
	stack := evidence.New(evidence.StringValueKey(evidence.EncASCII, "kernel32.dll"), "stackstr", "kernel32.dll")
	stack.Meta = map[string]string{"type": "stack", "encoding": evidence.EncASCII}
	gostr := strEv(0x70, evidence.EncUTF8, "main.main")
	gostr.Meta["language"] = "go"
	all := []evidence.Evidence{
		strEv(0x10, evidence.EncASCII, "plain ascii"), strEv(0x20, evidence.EncUTF16LE, "wide text"),
		strEv(0x30, evidence.EncASCII, "common"), strEv(0x40, evidence.EncASCII, "floss noise"),
		strEv(0x50, evidence.EncASCII, "few good"), strEv(0x60, evidence.EncASCII, "RegOpenKeyExA"), gostr, stack,
	}
	st.Apply(bus.EvidenceBatch{Buffer: buf, Engine: "strings", Evidence: all})
	st.Apply(bus.EvidenceBatch{Buffer: buf, Engine: "strings", Done: true, Evidence: []evidence.Evidence{
		flossTag(0x40, evidence.EncASCII, "floss noise", "#common"), flossTag(0x60, evidence.EncASCII, "RegOpenKeyExA", "#winapi #msvc"),
	}})
	hit := chaff.Score{Verdict: chaff.ExactHit, Files: 900}
	few := chaff.Score{Verdict: chaff.ExactHit, Files: 2, Few: true}
	var keys []string
	var scores []chaff.Score
	for i := range all {
		s := chaff.Score{}
		switch all[i].Value {
		case "common", "kernel32.dll":
			s = hit
		case "few good":
			s = few
		}
		keys, scores = append(keys, all[i].Key), append(scores, s)
	}
	st.ApplyChaff(bus.ChaffVerdicts{Buffer: buf, Keys: keys, Scores: scores})
	return st
}

func listed(v *View) string {
	return ansi.Strip(v.Render(views.Context{W: 120, H: 30, Tokens: mono}))
}

// The STRINGS section has one filter of its own, read from the chaff
// verdicts, and the profile's lens does not filter it.
func TestEvidenceStringFilters(t *testing.T) {
	st := filterStore(t)
	sf := views.StringFilters{}
	// A lens that keeps nothing with corpus counts a string never has.
	p := *profile.Builtins()[0]
	p.Filter = "good == 0 and mal > 0"
	lens, err := profile.NewLens(&p, nil)
	if err != nil {
		t.Fatal(err)
	}
	v := New(func() *session.Store { return st }, Options{Chaff: true, Lens: func(evidence.Kind) *profile.Lens { return lens },
		Strings: func() views.StringFilters { return sf }})
	has := func(s string) bool { return strings.Contains(listed(v), `"`+s+`"`) }
	// Default: every string listed, whatever the profile says, chaff too
	// (nothing is left out until the analyst asks).
	for _, s := range []string{"plain ascii", "wide text", "few good", "kernel32.dll", "common", "floss noise"} {
		if !has(s) {
			t.Errorf("default: %q is not listed\n%s", s, listed(v))
		}
	}
	if !strings.Contains(listed(v), "STRINGS  [all] ") {
		t.Errorf("default: heading\n%s", listed(v))
	}
	// Uncommon: chaff excluded (the filter's and FLOSS's), the rest
	// listed; a built string is never chaff.
	sf.Hide = views.Uncommon
	for s, want := range map[string]bool{"plain ascii": true, "wide text": true, "few good": true, "kernel32.dll": true,
		"common": false, "floss noise": false} {
		if has(s) != want {
			t.Errorf("uncommon: %q listed %v, want %v\n%s", s, has(s), want, listed(v))
		}
	}
	if n, _ := v.Hidden(); n != 0 {
		t.Errorf("%d hidden: the section's filters are not the profile's to reveal", n)
	}
	if !strings.Contains(listed(v), "STRINGS  [uncommon] ") || strings.Contains(listed(v), "[ ]") {
		t.Errorf("no filter chip on the heading, or a checkbox:\n%s", listed(v))
	}
	// Nothing hidden: chaff listed, dim.
	sf.Hide = views.ShowAll
	if !has("common") || !has("floss noise") || !strings.Contains(listed(v), "STRINGS  [all] ") {
		t.Errorf("chaff included:\n%s", listed(v))
	}
	tk := theme.Resolve(theme.Mocha())
	dimPre, _, _ := strings.Cut(tk.Render(theme.Dim, "x"), "x")
	if dimPre == "" {
		t.Fatal("the theme does not mark Dim")
	}
	for _, l := range strings.Split(v.Render(views.Context{W: 120, H: 30, Tokens: tk}), "\n") {
		p := ansi.Strip(l)
		chaffRow := strings.Contains(p, `"common"`) || strings.Contains(p, `"floss noise"`)
		if strings.Contains(p, `"`) && strings.HasPrefix(l, dimPre) != chaffRow {
			t.Errorf("dim %v, chaff %v: %q", !chaffRow, chaffRow, l)
		}
	}
	// All goodware: only what no goodware file has; a few clean files
	// count, and so does what is common (it is the stricter of the two).
	sf = views.StringFilters{Hide: views.NoGoodware}
	for s, want := range map[string]bool{"plain ascii": true, "few good": false, "kernel32.dll": true, "common": false, "floss noise": false} {
		if has(s) != want {
			t.Errorf("all goodware: %q listed %v, want %v\n%s", s, has(s), want, listed(v))
		}
	}
	if !strings.Contains(listed(v), "STRINGS  [no goodware] ") {
		t.Errorf("all goodware: heading\n%s", listed(v))
	}
	// The typed filter still narrows strings.
	sf = views.StringFilters{}
	v.SetFilter("wide", false)
	if !has("wide text") || has("plain ascii") {
		t.Errorf("typed filter:\n%s", listed(v))
	}
}

// A narrow panel has the chip short; a click on it is its zone, and
// [clear] is the filter row's right end.
func TestEvidenceStringChipZones(t *testing.T) {
	st := filterStore(t)
	v := New(func() *session.Store { return st }, Options{Chaff: true})
	for _, w := range []int{26, 120} {
		frame := strings.Split(ansi.Strip(v.Render(views.Context{W: w, H: 30, Tokens: mono})), "\n")
		chip := views.ShowAll.Label()
		found := false
		for y, l := range frame {
			if !strings.HasPrefix(l, "STRINGS") {
				continue
			}
			found = true
			cx := strings.Index(l, chip)
			if cx < 0 {
				t.Fatalf("w %d: heading %q", w, l)
			}
			for _, x := range []int{cx, cx + len(chip) - 1} {
				if z := v.Hit(views.Point{X: x, Y: y}); z != views.ZoneEvProfile {
					t.Errorf("w %d: filter chip zone %v at %d", w, z, x)
				}
				if name, ok := v.ProfileAt(views.Point{X: x, Y: y}); !ok || name != views.StringsLens {
					t.Errorf("w %d: ProfileAt %q %v, want the STRINGS chip", w, name, ok)
				}
			}
			if z := v.Hit(views.Point{X: 2, Y: y}); z != views.ZoneFold {
				t.Errorf("w %d: the title still folds, got %v", w, z)
			}
		}
		if !found {
			t.Fatalf("w %d: no STRINGS heading:\n%s", w, strings.Join(frame, "\n"))
		}
		// The first row is the search, whole: no [clear] with nothing typed.
		if !strings.HasPrefix(frame[0], SearchHint) || strings.Contains(frame[0], ClearLabel) || ansi.StringWidth(frame[0]) != w {
			t.Errorf("w %d: search row %q", w, frame[0])
		}
		for _, x := range []int{3, w - 2} {
			if z := v.Hit(views.Point{X: x, Y: 0}); z != views.ZoneFilter {
				t.Errorf("w %d: search zone %v at %d", w, z, x)
			}
		}
	}
	if v.Filtered() {
		t.Error("nothing is on, and Filtered says so")
	}
	// The search is not a filter: a section's [clear] has nothing to
	// clear for it, and leaves it.
	v.SetFilter("x", false)
	if v.Filtered() {
		t.Error("the search made a section Filtered")
	}
	v.ClearOwn()
	if v.Filter() != "x" {
		t.Error("ClearOwn emptied the search")
	}
	v.ClearSearch()
	if v.Filter() != "" {
		t.Error("ClearSearch left the search")
	}
}

// The Evidence twin of the Strings view's TestKindAndTagColours: a
// string's row is in its kind's role, with the kind cell and FLOSS's
// tags, each in its class's role, on a wide panel; a narrow one has the
// string alone, still in its colour; the cursor's row keeps one role.
func TestEvidenceKindAndTagColours(t *testing.T) {
	tk := theme.Resolve(theme.Mocha())
	st := filterStore(t)
	v := New(func() *session.Store { return st }, Options{Chaff: true})
	has := func(line string, role theme.Role, text string) bool {
		return strings.Contains(line, tk.RenderEsc(role, text))
	}
	for _, w := range []int{26, 140} {
		raw := strings.Split(v.Render(views.Context{W: w, H: 30, Tokens: tk}), "\n")
		row := func(s string) string {
			t.Helper()
			for _, l := range raw {
				if strings.Contains(ansi.Strip(l), `"`+s+`"`) {
					return l
				}
			}
			t.Fatalf("w %d: no row %q", w, s)
			return ""
		}
		if r := row("wide text"); !has(r, theme.KindWide, `"wide text"`) {
			t.Errorf("w %d: wide row %q", w, r)
		}
		if r := row("main.main"); !has(r, theme.KindLang, `"main.main"`) {
			t.Errorf("w %d: go row %q", w, r)
		}
		if r := row("kernel32.dll"); !has(r, theme.KindStack, `"kernel32.dll"`) {
			t.Errorf("w %d: stack row %q", w, r)
		}
		if r := row("plain ascii"); !has(r, theme.Text, `"plain ascii"`) {
			t.Errorf("w %d: ascii row %q", w, r)
		}
		wide := w >= strTagCols
		if r := row("wide text"); has(r, theme.KindWide, "wide") != wide {
			t.Errorf("w %d: kind cell drawn %v: %q", w, !wide, r)
		}
		if r := row("RegOpenKeyExA"); has(r, theme.TagAPI, "#winapi") != wide || has(r, theme.TagLib, "#msvc") != wide {
			t.Errorf("w %d: tags %q", w, r)
		}
		for i, l := range raw {
			if n := ansi.StringWidth(l); n > w {
				t.Errorf("w %d: row %d is %d cells: %q", w, i, n, ansi.Strip(l))
			}
		}
	}
}

// A jump to a string the chaff chip leaves out lists it, dim, and it
// stays listed when more evidence lands.
func TestJumpToExcludedStringStays(t *testing.T) {
	st := filterStore(t)
	v := New(func() *session.Store { return st }, Options{Chaff: true,
		Strings: func() views.StringFilters { return views.StringFilters{Hide: views.Uncommon} }})
	key := evidence.StringValueKey(evidence.EncASCII, "common").String()
	if strings.Contains(listed(v), `"common"`) {
		t.Fatal("uncommon lists chaff")
	}
	if !v.SelectKey(key) {
		t.Fatal("the jump did not find the string")
	}
	for i := range 3 {
		st.Apply(bus.EvidenceBatch{Buffer: buf, Engine: "strings", Evidence: []evidence.Evidence{strEv(0x100+int64(i)*16, evidence.EncASCII, "later "+string(rune('a'+i)))}})
		if k, _ := v.CursorKey(); k != key || !strings.Contains(listed(v), `"common"`) {
			t.Fatalf("after batch %d: cursor %q\n%s", i, k, listed(v))
		}
	}
	if _, revealed := v.Hidden(); revealed {
		t.Error("a jump to a string turned reveal on")
	}
	v.ClearOwn()
	if strings.Contains(listed(v), `"common"`) {
		t.Error("[clear] left the jumped-to string listed")
	}
}

// A step goes all, uncommon, no goodware and round (back the
// other way for -1), and past no goodware when no chaff build says what
// goodware has.
func TestHideNext(t *testing.T) {
	for _, c := range []struct {
		from, built, bare views.Hide
	}{{views.ShowAll, views.Uncommon, views.Uncommon}, {views.Uncommon, views.NoGoodware, views.ShowAll}, {views.NoGoodware, views.ShowAll, views.ShowAll}} {
		if got := c.from.Next(true); got != c.built {
			t.Errorf("%s with a build: %s, want %s", c.from.ID(), got.ID(), c.built.ID())
		}
		if got := c.from.Next(false); got != c.bare {
			t.Errorf("%s with no build: %s, want %s", c.from.ID(), got.ID(), c.bare.ID())
		}
	}
	for _, c := range []struct {
		from, built, bare views.Hide
	}{{views.ShowAll, views.NoGoodware, views.Uncommon}, {views.Uncommon, views.ShowAll, views.ShowAll}, {views.NoGoodware, views.Uncommon, views.Uncommon}} {
		if got := c.from.Step(-1, true); got != c.built {
			t.Errorf("%s back with a build: %s, want %s", c.from.ID(), got.ID(), c.built.ID())
		}
		if got := c.from.Step(-1, false); got != c.bare {
			t.Errorf("%s back with no build: %s, want %s", c.from.ID(), got.ID(), c.bare.ID())
		}
	}
	for _, h := range views.Hides() {
		if got, ok := views.HideByID(h.ID()); !ok || got != h {
			t.Errorf("views.HideByID(%q) = %v %v", h.ID(), got, ok)
		}
	}
}
