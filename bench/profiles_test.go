package bench

import (
	"fmt"
	"testing"
	"time"

	"staticbench/internal/chaff"
	"staticbench/internal/evidence"
	"staticbench/internal/profile"
	"staticbench/internal/session"
	"staticbench/internal/tui"
)

// A profile compiles once per change, so
// filtering 10,000 evidence items takes under 5 ms. The budget covers the
// whole Lens.Apply an Evidence panel rebuild runs: every item through the
// profile's kind, rule set and string options, the chips and the compiled
// filter, then both halves sorted by the profile's keys.
const profileFilterBudget = 5 * time.Millisecond

// profileItems are n synthetic entries: 40% YARA-X rules (two pattern
// children with spans, meta and tags, in prod or drafts), 40% features,
// 20% strings with chaff verdicts, all with resolved prevalence where the
// kind is indexed. Nothing is read from disk.
func profileItems(n int) ([]*session.Entry, map[string]bool) {
	buf := evidence.BufferID{7}
	out := make([]*session.Entry, 0, n)
	carted := map[string]bool{}
	for i := range n {
		var e *session.Entry
		p := &evidence.Prevalence{MalFiles: (i * 7) % 120, GoodFiles: (i % 11) / 7,
			MalTotal: 50_000, GoodTotal: 50_000, Gen: 1}
		switch {
		case i%5 < 2:
			set := "prod"
			if i%9 == 0 {
				set = "drafts"
			}
			k, _ := evidence.YaraKey(set, fmt.Sprintf("Rule_%05d", i))
			e = &session.Entry{Evidence: evidence.New(k, set, fmt.Sprintf("Rule_%05d", i)), Resolved: true}
			e.Meta = map[string]string{"author": "sb", "tlp": []string{"amber", "red", "green"}[i%3], "tags": []string{"loader", "hunt_x", "rat c2"}[i%3]}
			for c := range 2 {
				e.Children = append(e.Children, evidence.Evidence{Kind: evidence.KindYaraRule, Value: fmt.Sprintf("$s%d", c),
					Spans: []evidence.Span{{BufferID: buf, Offset: int64(i*64 + c*8), Length: 8}}})
			}
			e.Prevalence = p
		case i%5 < 4:
			k, _ := evidence.FeatureKey("pe.imports", fmt.Sprintf("kernel32.dll!Fn%05d", i))
			e = &session.Entry{Evidence: evidence.New(k, "pe", fmt.Sprintf("kernel32.dll!Fn%05d", i)), Resolved: true}
			e.Spans = []evidence.Span{{BufferID: buf, Offset: int64(i * 16), Length: 8}}
			e.Prevalence = p
		default:
			s := fmt.Sprintf("string number %05d", i)
			e = &session.Entry{Evidence: evidence.New(evidence.StringKey(s), "strx", s)}
			e.Meta = map[string]string{"type": "static", "encoding": evidence.EncASCII}
			e.Spans = []evidence.Span{{BufferID: buf, Offset: int64(i * 32), Length: int64(len(s))}}
			e.Chaff = &chaff.Score{Verdict: chaff.Verdict(i % 3), Files: uint32(i % 500), Coverage: float64(i%100) / 100, HasCoverage: true}
		}
		if i%13 == 0 {
			carted[e.Key] = true
		}
		out = append(out, e)
	}
	return out, carted
}

func profileLens(tb testing.TB) *profile.Lens {
	tb.Helper()
	rm, ok := profile.NewSet().Get("rare-mal")
	if !ok {
		tb.Fatal("no rare-mal")
	}
	l, err := profile.NewLens(rm, nil)
	if err != nil {
		tb.Fatal(err)
	}
	l.Toggle(profile.ChipRare)
	if err := l.SetFilter(`(good == 0 and mal <= 50 and not tags ~ "hunt*") or (kind == string and not chaff and gw_cov < 0.5) or meta.tlp =~ "^(amber|red)$" or carted`); err != nil {
		tb.Fatal(err)
	}
	return l
}

func TestBudgetProfileFilter10k(t *testing.T) {
	budgetTest(t)
	items, carted := profileItems(10_000)
	l := profileLens(t)
	env := &profile.Env{Buffer: evidence.BufferID{7}, Carted: func(k string) bool { return carted[k] }}
	kept, hidden := l.Apply(items, env)
	if len(kept) == 0 || len(hidden) == 0 {
		t.Fatalf("degenerate split: %d kept, %d hidden", len(kept), len(hidden))
	}
	got := p95(t, 200, func() error { l.Apply(items, env); return nil })
	assertBudget(t, "ProfileFilter10k (filter + sort)", got, profileFilterBudget)
	filterOnly := p95(t, 200, func() error {
		n := 0
		for _, e := range items {
			if l.Keep(e, env) {
				n++
			}
		}
		_ = n
		return nil
	})
	assertBudget(t, "ProfileFilter10k (filter only)", filterOnly, profileFilterBudget)
	// Compiling is once per change, and cheap.
	compile := p95(t, 200, func() error { return l.SetFilter(l.FilterText()) })
	t.Logf("compile p95 %v", compile)
}

func BenchmarkProfileFilter10k(b *testing.B) {
	items, carted := profileItems(10_000)
	l := profileLens(b)
	env := &profile.Env{Buffer: evidence.BufferID{7}, Carted: func(k string) bool { return carted[k] }}
	b.ReportAllocs()
	for b.Loop() {
		l.Apply(items, env)
	}
}

// The profile keystrokes on the evidence-dense pool at 160×48: the
// second key of a profile switch (] P: the section refilters and
// re-sorts 2,500+ keys), and H (reveal, then hide, the hidden rows).
// The section checkboxes and their \ 0 are gone:
// ] P is the one filter keystroke.
var (
	keyRBracket = key(']', "]", 0)
	keyShiftP   = key('P', "P", 0)
	keyShiftH   = key('H', "H", 0)
)

func TestBudgetProfileKeystrokes(t *testing.T) {
	budgetTest(t)
	s := evidenceApp(t)
	sw := p95(t, 500, func() error { s.App.Update(keyRBracket); keystroke(s, keyShiftP); return nil })
	assertBudget(t, "KeystrokeProfileSwitch", sw, keystrokeBudget)
	s.App.Run("profile.filter", tui.Args{Name: "good == 0"}) // something hidden to reveal
	rv := p95(t, 500, func() error { keystroke(s, keyShiftH); return nil })
	assertBudget(t, "KeystrokeReveal", rv, keystrokeBudget)
}

func BenchmarkProfileKeystrokes(b *testing.B) {
	s := evidenceApp(b)
	b.Run("KeystrokeProfileSwitch", func(b *testing.B) {
		for b.Loop() {
			s.App.Update(keyRBracket)
			keystroke(s, keyShiftP)
		}
	})
	b.Run("KeystrokeReveal", func(b *testing.B) {
		for b.Loop() {
			keystroke(s, keyShiftH)
		}
	})
}
