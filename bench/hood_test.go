package bench

import (
	"context"
	"testing"
	"time"

	"staticbench/internal/code/funcmap"
	"staticbench/internal/code/hood"
)

// hoodBudget is "Neighborhood ranking, after xrefs".
const hoodBudget = 50 * time.Millisecond

// hoodInputs are verdicts and hits shaped like a settled open of the
// bench PE: every string scored (one in three chaff, as a map lookup the
// shell's store does), and 2,048 YARA-X/capa hits spread over code and
// strings.
func hoodInputs(s *hood.Set) hood.Inputs {
	verdicts := map[string]hood.Verdict{}
	for i, o := range s.Objs {
		if o.Kind == hood.KString {
			verdicts[o.Key] = hood.Verdict(1 + i%3/2) // Unseen, Unseen, Chaff
		}
	}
	var hits []hood.Hit
	for i := range 2048 {
		h := s.Hoods[(i*7)%len(s.Hoods)]
		hits = append(hits, hood.Hit{Key: "yara:prod/r", Name: "r", Capa: i%2 == 0, VA: h.Func.Start + 3})
	}
	for i, o := range s.Objs {
		if i%8 == 0 && o.Kind == hood.KString {
			hits = append(hits, hood.Hit{Key: "yara:prod/s", Name: "s", VA: o.VA + 1})
		}
	}
	return hood.Inputs{Verdict: func(o *hood.Obj) hood.Verdict { return verdicts[o.Key] }, Hits: hits}
}

// TestBudgetHoodRank2MBPE builds and ranks the neighborhoods of the 2 MB
// xref bench PE (16,384 functions, 4,096 strings, a string table and a
// vtable): the work between the xref scan landing and the ranked list.
func TestBudgetHoodRank2MBPE(t *testing.T) {
	budgetTest(t)
	data, f, x, _ := scannedXrefPE(t)
	m, err := funcmap.Build(context.Background(), data, f)
	if err != nil {
		t.Fatal(err)
	}
	s := hood.Build(data, f, m, x)
	in := hoodInputs(s)
	r := s.Rank(in)
	if s.Len() != 16384 || len(r) < 16000 || len(s.Objs) < 4096 {
		t.Fatalf("%d hoods, %d ranked, %d objects", s.Len(), len(r), len(s.Objs))
	}
	t.Logf("2 MB PE: %s; top %s %.1f (%s)", s.Summary(), s.Hoods[r[0].Hood].Label(), r[0].Score, r[0].Why())
	assertBudget(t, "Neighborhood ranking, after xrefs (build + rank)", p95(t, 20, func() error {
		s := hood.Build(data, f, m, x)
		_ = s.Rank(hoodInputs(s))
		return nil
	}), hoodBudget)
	// Re-ranking alone runs on the UI goroutine when verdicts or hits
	// change: it has to fit a keystroke.
	assertBudget(t, "Neighborhood re-rank (UI goroutine)", p95(t, 20, func() error {
		_ = s.Rank(in)
		return nil
	}), 16*time.Millisecond)
}

func BenchmarkHoodBuild2MBPE(b *testing.B) {
	data, f, x, _ := scannedXrefPE(b)
	m, _ := funcmap.Build(context.Background(), data, f)
	b.ReportAllocs()
	for b.Loop() {
		_ = hood.Build(data, f, m, x)
	}
}

func BenchmarkHoodRank2MBPE(b *testing.B) {
	data, f, x, _ := scannedXrefPE(b)
	m, _ := funcmap.Build(context.Background(), data, f)
	s := hood.Build(data, f, m, x)
	in := hoodInputs(s)
	b.ReportAllocs()
	for b.Loop() {
		_ = s.Rank(in)
	}
}
