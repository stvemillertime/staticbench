package tui

import (
	"context"
	"regexp"
	"strings"
	"sync"
	"testing"

	tea "charm.land/bubbletea/v2"

	"staticbench/internal/evidence"
)

// fakeGoodOS answers the split and the folder totals, counting calls.
type fakeGoodOS struct {
	mu          sync.Mutex
	keys, total int
	// tot is what GoodOSTotals answers; nil is three folders.
	tot []evidence.OSCount
}

func (f *fakeGoodOS) GoodByOS(context.Context, string) ([]evidence.OSCount, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.keys++
	return []evidence.OSCount{{OS: "w11-vm", Files: 3}, {OS: "linux", Files: 1}}, nil
}

func (f *fakeGoodOS) GoodOSTotals(context.Context) ([]evidence.OSCount, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.total++
	if f.tot != nil {
		return f.tot, nil
	}
	return []evidence.OSCount{{OS: "w11-vm", Files: 100}, {OS: "linux", Files: 50}, {OS: "edge", Files: 20}}, nil
}

// answerGoodOS runs the split queries the App has out, as Bubble Tea
// would, and feeds their answers back.
func answerGoodOS(a *App, f *fakeGoodOS) {
	for key, s := range a.gos.keys {
		if !s.done {
			split, err := f.GoodByOS(context.Background(), key)
			a.Update(goodOSMsg{Key: key, Gen: s.gen, Split: split, Err: err})
		}
	}
	if a.gos.totAsked && !a.gos.totDone {
		tot, err := f.GoodOSTotals(context.Background())
		a.Update(goodOSTotalsMsg{Gen: a.gos.totGen, Tot: tot, Err: err})
	}
	a.Render()
}

func goodOSApp(t *testing.T) (*App, *fakeGoodOS) {
	t.Helper()
	a := newEvidenceApp(t, fixtureSample(), 160, 48, nil)
	f := &fakeGoodOS{}
	if a.eng == nil {
		a.eng = &engineRuntime{ctx: context.Background()}
	}
	a.eng.goodOS = f
	return a, f
}

// TestGoodOSInspector: selecting evidence with goodware files asks for
// its split once per generation and the Inspector lists each folder out
// of its own files, then the folders with none; evidence with no
// goodware asks nothing; a common key says the split is not kept.
func TestGoodOSInspector(t *testing.T) {
	a, f := goodOSApp(t)
	var key, zero string
	for _, e := range a.Evidence().All() {
		if e.Kind != evidence.KindFeature || e.Prevalence == nil {
			continue
		}
		if e.Prevalence.GoodFiles > 0 && key == "" {
			key = e.Key
		}
		if e.Prevalence.GoodFiles == 0 && zero == "" {
			zero = e.Key
		}
	}
	if key == "" || zero == "" {
		t.Fatal("the fixture has no feature with goodware files, or none without")
	}
	a.selectKey(zero)
	a.Update(tea.WindowSizeMsg{Width: 160, Height: 48})
	if len(a.gos.keys) != 0 || a.gos.totAsked {
		t.Fatalf("evidence with no goodware asked: %+v", a.gos)
	}
	a.selectKey(key)
	a.Update(tea.WindowSizeMsg{Width: 160, Height: 48})
	a.Render()
	if s, ok := a.gos.keys[key]; !ok || s.done || !a.gos.totAsked {
		t.Fatalf("not asked: %+v", a.gos)
	}
	// Nothing is drawn until the folders are known: a corpus with one
	// folder never sees the section.
	if frame := strings.Join(plain(a), "\n"); strings.Contains(frame, "GOODWARE BY FOLDER") {
		t.Errorf("a section before the folders are known:\n%s", frame)
	}
	answerGoodOS(a, f)
	lines := plain(a)
	for _, want := range []string{"GOODWARE BY FOLDER ─", "w11-vm 3/100", "linux  1/50", "none in edge"} {
		if !hasLine(lines, want) {
			t.Errorf("no %q in\n%s", want, strings.Join(lines, "\n"))
		}
	}
	// Asked once per generation, whatever else happens.
	press(a, "j")
	a.selectKey(key)
	a.Update(tea.WindowSizeMsg{Width: 160, Height: 48})
	if f.keys != 1 || f.total != 1 {
		t.Errorf("asked %d splits, %d totals", f.keys, f.total)
	}
	// A new generation asks again, and says so while it counts: the
	// folders of the generation before stand in.
	a.gen++
	a.Update(tea.WindowSizeMsg{Width: 160, Height: 48})
	a.Render()
	if frame := strings.Join(plain(a), "\n"); !strings.Contains(frame, "GOODWARE BY FOLDER") || !strings.Contains(frame, "counting…") {
		t.Errorf("no counting row:\n%s", frame)
	}
	answerGoodOS(a, f)
	if f.keys != 2 || f.total != 2 {
		t.Errorf("new generation: %d splits, %d totals", f.keys, f.total)
	}
	// A common key: no query, the section says why.
	e := a.selEntry()
	p := *e.Prevalence
	p.Common = true
	e.Prevalence = &p
	g := a.goodOSInspect(e)
	if g.State != "common" {
		t.Errorf("common key: %+v", g)
	}
}

// TestGoodOSHover: the mouse resting on a goodware count of an Evidence
// row adds that key's split to the glossary's words: nothing until the
// folders are known, "counting…" until the key's split is in, then each
// folder out of its own files; a zero count adds nothing.
func TestGoodOSHover(t *testing.T) {
	a, f := goodOSApp(t)
	re := regexp.MustCompile(`\s([1-9]\d*g)│`)
	var y, x int
	var tok string
	for i, l := range plain(a) {
		if m := re.FindStringSubmatchIndex(l); m != nil && strings.HasPrefix(l, "│") {
			y, x, tok = i, len([]rune(l[:m[2]])), l[m[2]:m[3]]
			break
		}
	}
	if tok == "" {
		t.Fatalf("no goodware count on screen:\n%s", strings.Join(plain(a), "\n"))
	}
	a.Update(tea.MouseMotionMsg{X: x, Y: y})
	a.Render()
	title, text := a.Tip()
	if !strings.HasPrefix(title, tok) || !strings.Contains(text, "Goodware (known-clean)") || strings.Contains(text, "By folder") {
		t.Fatalf("hover on %q: %q / %q", tok, title, text)
	}
	// The folders' totals come in first: the split is still being counted.
	tot, _ := f.GoodOSTotals(context.Background())
	a.Update(goodOSTotalsMsg{Gen: a.gos.totGen, Tot: tot})
	if _, text = a.Tip(); !strings.Contains(text, "By folder: counting…") {
		t.Errorf("the folders known, the split not: %q", text)
	}
	answerGoodOS(a, f) // the answer redraws the box where it is
	if _, text = a.Tip(); !strings.Contains(text, "By folder: w11-vm 3/100 · linux 1/50.  Goodware") {
		t.Errorf("after the answer: %q", text)
	}
	// The same hover again asks nothing more.
	a.Update(tea.MouseMotionMsg{X: x, Y: y})
	if f.keys != 1 {
		t.Errorf("asked %d times", f.keys)
	}
	// A zero count: the glossary only.
	if _, text := hoverOn(t, a, "all", -1); strings.Contains(text, "By folder") {
		t.Errorf("profile chip: %q", text)
	}
	// A common count ("16k+g"): the split is not kept, nothing asked.
	if s := a.goodOSTip("feature:x=y", "16k+g"); !strings.Contains(s, "not kept") || a.gos.keys["feature:x=y"].gen != 0 || f.keys != 1 {
		t.Errorf("common: %q", s)
	}
}

// TestGoodOSOneFolder: a goodware corpus with one folder, or none (every
// file at its root), has no split: the Inspector draws no section, the
// hover adds no line, and a common key's "not kept" is not said either,
// before the answers and after them.
func TestGoodOSOneFolder(t *testing.T) {
	for name, tot := range map[string][]evidence.OSCount{
		"flat":       {{OS: "", Files: 170}},
		"one folder": {{OS: "goodware", Files: 170}},
		"none":       {},
	} {
		t.Run(name, func(t *testing.T) {
			a, f := goodOSApp(t)
			f.tot = tot
			var key string
			for _, e := range a.Evidence().All() {
				if e.Kind == evidence.KindFeature && e.Prevalence != nil && e.Prevalence.GoodFiles > 0 {
					key = e.Key
					break
				}
			}
			if key == "" {
				t.Fatal("the fixture has no feature with goodware files")
			}
			a.selectKey(key)
			a.Update(tea.WindowSizeMsg{Width: 160, Height: 48})
			for _, when := range []string{"before", "after"} {
				a.Render()
				if frame := strings.Join(plain(a), "\n"); strings.Contains(frame, "GOODWARE BY FOLDER") || strings.Contains(frame, "(top)") {
					t.Errorf("%s the answers, a section:\n%s", when, frame)
				}
				for _, tok := range []string{"12g", "16k+g"} {
					if s := a.goodOSTip(key, tok); s != "" {
						t.Errorf("%s the answers, hover on %s: %q", when, tok, s)
					}
				}
				answerGoodOS(a, f)
			}
			// A common key: no "not kept" row for a split there is none of.
			e := a.selEntry()
			p := *e.Prevalence
			p.Common = true
			e.Prevalence = &p
			if g := a.goodOSInspect(e); g.State != "" {
				t.Errorf("common key: %+v", g)
			}
		})
	}
}
