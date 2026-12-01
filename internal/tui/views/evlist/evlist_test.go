package evlist

import (
	"fmt"
	"strings"
	"testing"

	"github.com/charmbracelet/x/ansi"

	"staticbench/internal/bus"
	"staticbench/internal/evidence"
	"staticbench/internal/session"
	"staticbench/internal/theme"
	"staticbench/internal/tui/views"
)

var mono = theme.Resolve(theme.MonoTheme())

var buf = evidence.BufferID{1}

func render(v *View, w, h int) []string {
	return strings.Split(ansi.Strip(v.Render(views.Context{W: w, H: h, Tokens: mono})), "\n")
}

func rule(name string) evidence.Evidence {
	k, err := evidence.YaraKey("prod", name)
	if err != nil {
		panic(err)
	}
	e := evidence.New(k, "yara-x", name)
	e.Spans = []evidence.Span{{BufferID: buf, Offset: 0, Length: 1}}
	return e
}

func feature(path, value string) evidence.Evidence {
	k, err := evidence.FeatureKey(path, value)
	if err != nil {
		panic(err)
	}
	return evidence.New(k, "features", value)
}

// newView is the panel over a store with rules and features, each given
// the prevalence prev returns for its index.
func newView(t *testing.T, rules, features int, prev func(i int) evidence.Prevalence) (*View, *session.Store) {
	t.Helper()
	st := session.NewStore(buf, 1<<20)
	var keys []string
	res := map[string]evidence.Prevalence{}
	var rs, fs []evidence.Evidence
	for i := range rules {
		rs = append(rs, rule(fmt.Sprintf("R%02d", i)))
	}
	for i := range features {
		fs = append(fs, feature("pe.f", fmt.Sprintf("v%02d", i)))
	}
	st.Apply(bus.EvidenceBatch{Buffer: buf, Engine: "yara-x", Evidence: rs, Done: true})
	st.Apply(bus.EvidenceBatch{Buffer: buf, Engine: "features", Evidence: fs, Done: true})
	for i, e := range append(rs, fs...) {
		keys = append(keys, e.Key)
		res[e.Key] = prev(i)
	}
	st.ApplyPrevalence(bus.PrevalenceBatch{Keys: keys, Results: res})
	v := New(func() *session.Store { return st }, Options{Prevalence: true})
	return v, st
}

// TestEvidenceColumns: badges of different shapes ("0m 0g", "9m 0g",
// "2.2km 2g", "~12m 0g") put their malware and goodware counts on the
// same columns, and every label is cut at one column.
func TestEvidenceColumns(t *testing.T) {
	ps := []evidence.Prevalence{
		{},
		{MalFiles: 9},
		{MalFiles: 2200, GoodFiles: 2},
		{MalFiles: 12, Stale: true},
	}
	v, _ := newView(t, len(ps), 0, func(i int) evidence.Prevalence { return ps[i] })
	lines := render(v, 40, 12)
	var rows []string
	for _, l := range lines {
		if strings.HasPrefix(l, " R0") {
			rows = append(rows, l)
		}
	}
	if len(rows) != len(ps) {
		t.Fatalf("rows %q", lines)
	}
	want := []struct{ m, g string }{{"0m", "0g"}, {"9m", "0g"}, {"2.2km", "2g"}, {"~12m", "0g"}}
	// The columns are as wide as their widest count ("2.2km", "0g") and
	// one space apart.
	c := v.cols
	if c.wm != 5 || c.wg != 2 || c.counts() != 8 {
		t.Fatalf("count columns %d and %d (%d in all), want 5 and 2 (8)", c.wm, c.wg, c.counts())
	}
	// Every row's counts end on the same two columns: the goodware at
	// the right edge, the malware before it.
	gEnd, mEnd := 40, 40-c.wg-1
	for i, r := range rows {
		rr := []rune(r)
		if len(rr) != 40 {
			t.Fatalf("row %d is %d cells: %q", i, len(rr), r)
		}
		at := func(end int, tok string) bool {
			n := len([]rune(tok))
			return end-n >= 0 && string(rr[end-n:end]) == tok && (end-n == 0 || rr[end-n-1] == ' ')
		}
		if !at(gEnd, want[i].g) || !at(mEnd, want[i].m) {
			t.Errorf("row %d %q: want %q %q ending at columns %d %d", i, r, want[i].m, want[i].g, mEnd, gEnd)
		}
	}
	// "2.2km" is one token, no "2.2k m".
	if strings.Contains(strings.Join(rows, "\n"), "k m") {
		t.Errorf("abbreviated count split in two: %q", rows)
	}
}

// TestEvidenceSticky: scrolled into a long section, its header stays on
// the list's first row and a click on it folds the section; the last
// row names the sections below and a click on one goes there; the
// cursor never sits under either.
func TestEvidenceSticky(t *testing.T) {
	v, _ := newView(t, 30, 30, func(int) evidence.Prevalence { return evidence.Prevalence{MalFiles: 1} })
	const h = 14 // 2 chip rows + 12 list rows
	render(v, 40, h)
	v.Move(0, 20)
	lines := render(v, 40, h)
	first, last := lines[chipRows], lines[len(lines)-1]
	if !strings.HasPrefix(first, "YARA-X") {
		t.Errorf("first list row %q, want the YARA-X header", first)
	}
	if !strings.HasPrefix(last, "↓ ") || !strings.Contains(last, "FEATURES") {
		t.Errorf("last row %q, want the rail naming FEATURES", last)
	}
	// The cursor is drawn, and on neither the sticky row nor the rail.
	if v.nav.Cur <= v.nav.Top || v.nav.Cur >= v.nav.Top+v.nav.Vis-1 {
		t.Errorf("cursor %d under the sticky header or rail (top %d, vis %d)", v.nav.Cur, v.nav.Top, v.nav.Vis)
	}
	// Up to the first visible entry: the list scrolls rather than hiding it.
	for range 15 {
		v.Move(0, -1)
		render(v, 40, h)
		if v.sticky >= 0 && v.nav.Cur == v.nav.Top {
			t.Fatalf("cursor %d under the sticky header", v.nav.Cur)
		}
	}
	// A click on the rail's FEATURES goes to that section, at the top.
	v.Move(0, 10)
	lines = render(v, 40, h)
	x := strings.Index(lines[len(lines)-1], "FEATURES")
	if x < 0 {
		t.Fatalf("rail %q", lines[len(lines)-1])
	}
	p := views.Point{X: ansi.StringWidth(lines[len(lines)-1][:x]), Y: h - 1}
	if z := v.Hit(p); z != views.ZoneData {
		t.Errorf("rail hit %v", z)
	}
	if !v.MoveTo(p) || v.rows[v.nav.Cur].kind != rowHeader || !strings.HasPrefix(v.rows[v.nav.Cur].text, "FEATURES") {
		t.Errorf("rail click: cursor on %+v", v.rows[v.nav.Cur])
	}
	lines = render(v, 40, h)
	if !strings.HasPrefix(lines[chipRows], "FEATURES") {
		t.Errorf("after the rail click, first row %q", lines[chipRows])
	}
	// Into FEATURES and down: its header sticks; a click on it folds it.
	v.Move(0, 16)
	lines = render(v, 40, h)
	if !strings.HasPrefix(lines[chipRows], "FEATURES") || v.sticky < 0 {
		t.Fatalf("sticky row %q", lines[chipRows])
	}
	p = views.Point{X: 2, Y: chipRows}
	if z := v.Hit(p); z != views.ZoneFold {
		t.Errorf("sticky hit %v", z)
	}
	sec := v.rows[v.sticky].sec
	if !v.Fold(&p) || !v.folded[sec] {
		t.Errorf("a click on the sticky header did not fold FEATURES")
	}
}

// TestEvidenceSectionStep: ] h and [ h go from header to header,
// wrapping; g - folds them all and then unfolds them.
func TestEvidenceSectionStep(t *testing.T) {
	v, _ := newView(t, 3, 3, func(int) evidence.Prevalence { return evidence.Prevalence{} })
	render(v, 40, 20)
	var got []string
	for range 4 {
		title, ok := v.SectionStep(1)
		if !ok {
			t.Fatal("no section")
		}
		got = append(got, strings.Fields(title)[0])
	}
	// Only sections with rows have a header: no capa, no strings here.
	if strings.Join(got, ",") != "FEATURES,YARA-X,FEATURES,YARA-X" {
		t.Errorf("] h steps %v", got)
	}
	if title, _ := v.SectionStep(-1); !strings.HasPrefix(title, "FEATURES") {
		t.Errorf("[ h back to %q, want FEATURES", title)
	}
	if !v.FoldAll() {
		t.Error("g - did not fold")
	}
	for _, r := range v.rows {
		if r.kind == rowEntry {
			t.Fatalf("an entry is shown with every section folded: %+v", r)
		}
	}
	if v.FoldAll() {
		t.Error("the second g - did not unfold")
	}
}
