package bench

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"math/rand/v2"
	"path/filepath"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"

	"staticbench/internal/buffer"
	"staticbench/internal/engine"
	"staticbench/internal/engine/adapters"
	"staticbench/internal/evidence"
	"staticbench/internal/index"
	"staticbench/internal/tui"
	"staticbench/internal/tui/views/pivot"
)

// The "Pivot list of 500 samples" budget (100 ms): the index query
// (postings ⋈ sample, polarity, corpora and a source path per
// row) plus building the Pivot view's rows (a TLSH distance to the open
// sample per row) and sorting them by distance. The fixture is the
// prevalence fixture's shape (10,000 samples, 20,000 keys, 10 per
// sample) with real TLSH digests, and one key posted to 500 samples.

const pivotRows = 500

// pivotIndex builds the fixture and returns the 500-sample key and a TLSH
// digest to measure distances from.
func pivotIndex(tb testing.TB) (*index.DB, string, string) {
	tb.Helper()
	ctx := context.Background()
	db, err := index.Open(ctx, filepath.Join(tb.TempDir(), "index.db"))
	if err != nil {
		tb.Fatal(err)
	}
	tb.Cleanup(func() { _ = db.Close() })
	rng := rand.New(rand.NewPCG(3, 4))
	digest := func(i int) string {
		b := make([]byte, 1024)
		r := rand.New(rand.NewPCG(uint64(i/50), 9)) // clusters of 50 near-equal samples
		for j := range b {
			b[j] = byte(r.IntN(256))
		}
		for range 20 {
			b[rng.IntN(len(b))] ^= 0xff
		}
		d, err := buffer.ComputeDigests(ctx, b, false)
		if err != nil {
			tb.Fatal(err)
		}
		return d.TLSH
	}
	pk, err := evidence.FeatureKey("pe.rich_hash", fmt.Sprintf("%064x", 500))
	if err != nil {
		tb.Fatal(err)
	}
	err = db.Write(ctx, func(tx *index.Tx) error {
		mal, err := tx.AddCorpus(ctx, index.Corpus{Name: "malware", Polarity: index.Mal, Root: "/m", Created: time.Unix(0, 0)})
		if err != nil {
			return err
		}
		good, err := tx.AddCorpus(ctx, index.Corpus{Name: "goodware", Polarity: index.Good, Root: "/g", Created: time.Unix(0, 0)})
		if err != nil {
			return err
		}
		eng, err := tx.EnsureEngine(ctx, "bench", "1")
		if err != nil {
			return err
		}
		kids := make([]int64, prevKeys)
		for i := range kids {
			k, err := evidence.FeatureKey("pe.imphash", fmt.Sprintf("%032x", i))
			if err != nil {
				return err
			}
			if kids[i], err = tx.EnsureKey(ctx, k, "bench", eng); err != nil {
				return err
			}
		}
		pid, err := tx.EnsureKey(ctx, pk, "bench", eng)
		if err != nil {
			return err
		}
		for i := range prevSamples {
			var b [8]byte
			binary.LittleEndian.PutUint64(b[:], uint64(i))
			sid, _, err := tx.InsertSample(ctx, index.Sample{SHA256: sha256.Sum256(b[:]), Size: int64(1000 + i), Format: "pe",
				TLSH: digest(i), FirstSeen: 1_600_000_000 + int64(i)*3600, IngestedGen: 1})
			if err != nil {
				return err
			}
			cid := mal
			if i%5 == 0 {
				cid = good
			}
			if err := tx.AddMember(ctx, cid, sid, fmt.Sprintf("dir/%d.bin", i), ""); err != nil {
				return err
			}
			for range prevPerSample {
				if err := tx.Post(ctx, kids[rng.IntN(prevKeys)], sid); err != nil {
					return err
				}
			}
			if i%(prevSamples/pivotRows) == 0 {
				if err := tx.Post(ctx, pid, sid); err != nil {
					return err
				}
			}
		}
		return tx.RecomputeAll(ctx, 1)
	})
	if err != nil {
		tb.Fatal(err)
	}
	return db, pk.String(), digest(1234)
}

// pivotList is the budgeted path: the query and the view's rows sorted by
// TLSH distance.
func pivotList(ctx context.Context, db *index.DB, key, self string) (int, error) {
	res, err := db.Pivot(ctx, key, index.PivotOptions{})
	if err != nil {
		return 0, err
	}
	v := pivot.New(func() pivot.Result { return pivot.Result{Key: key, Res: res} },
		func() pivot.Self { return pivot.Self{TLSH: self} })
	v.CycleSort() // ingest → TLSH distance
	return v.Rows(), nil
}

func TestBudgetPivot500(t *testing.T) {
	budgetTest(t)
	db, key, self := pivotIndex(t)
	ctx := context.Background()
	n, err := pivotList(ctx, db, key, self)
	if err != nil {
		t.Fatal(err)
	}
	if n != pivotRows {
		t.Fatalf("%d rows, want %d", n, pivotRows)
	}
	got := p95(t, 50, func() error { _, err := pivotList(ctx, db, key, self); return err })
	assertBudget(t, "Pivot500", got, 100*time.Millisecond)
}

func BenchmarkPivot500(b *testing.B) {
	db, key, self := pivotIndex(b)
	ctx := context.Background()
	for b.Loop() {
		if _, err := pivotList(ctx, db, key, self); err != nil {
			b.Fatal(err)
		}
	}
}

// pivotApp is the dense 2 MB PE (evidenceApp's engines) over the pivot
// fixture, with the Pivot view open on the 500-sample key.
func pivotApp(tb testing.TB) *tui.Session {
	tb.Helper()
	db, key, _ := pivotIndex(tb)
	_, keys := prevalenceIndex(tb)
	r := engine.NewRouter()
	for _, e := range []engine.Engine{denseEngine{keys: keys}, parserEngine{}} {
		if err := r.Register(e); err != nil {
			tb.Fatal(err)
		}
	}
	if err := r.Disable(adapters.SlotCapa); err != nil {
		tb.Fatal(err)
	}
	if err := r.Register(adapters.NewStrx()); err != nil {
		tb.Fatal(err)
	}
	s := openedAppsAt(tb, []string{pePath(tb)}, tui.Options{Engines: &tui.Engines{Router: r, Lookup: db}})
	s.App.Run("pivot.open", tui.Args{Key: key})
	// The query was queued as a command; run it as the runtime would.
	_, cmd := s.App.Update(tea.WindowSizeMsg{Width: 160, Height: 48})
	runCmds(s.App, cmd)
	// The pivot list is the Inspector pane's second part, and p gave it
	// the keys.
	if v := s.App.PivotList(); v == nil || v.Rows() != pivotRows || s.App.Focus() != tui.PanelInspector {
		tb.Fatalf("the pivot list is not open with %d rows and the keys", pivotRows)
	}
	_ = s.App.View()
	return s
}

func runCmds(a *tui.App, cmd tea.Cmd) {
	queue := []tea.Cmd{cmd}
	for len(queue) > 0 {
		c := queue[0]
		queue = queue[1:]
		if c == nil {
			continue
		}
		switch m := c().(type) {
		case nil:
		case tea.BatchMsg:
			queue = append(queue, m...)
		default:
			_, next := a.Update(m)
			queue = append(queue, next)
		}
	}
}

var (
	keyUp = key('k', "k", 0)
	keyS  = key('s', "s", 0)
)

// pivotStep moves the Pivot view's cursor, down through the list and
// back up, and draws the frame.
func pivotStep(s *tui.Session, i int) {
	k := keyDown
	if (i/(pivotRows-1))%2 == 1 {
		k = keyUp
	}
	s.App.Update(k)
	_ = s.App.View()
}

func pivotSort(s *tui.Session) {
	s.App.Update(keyS)
	_ = s.App.View()
}

func TestBudgetPivotKeystrokes(t *testing.T) {
	budgetTest(t)
	s := pivotApp(t)
	i := 0
	got := p95(t, 500, func() error { pivotStep(s, i); i++; return nil })
	assertBudget(t, "KeystrokePivotRow (j/k)", got, keystrokeBudget)
	got = p95(t, 200, func() error { pivotSort(s); return nil })
	assertBudget(t, "KeystrokePivotSort (s)", got, keystrokeBudget)
}

func BenchmarkPivotKeystrokes(b *testing.B) {
	s := pivotApp(b)
	b.Run("KeystrokePivotRow", func(b *testing.B) {
		b.ReportAllocs()
		i := 0
		for b.Loop() {
			pivotStep(s, i)
			i++
		}
	})
	b.Run("KeystrokePivotSort", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			pivotSort(s)
		}
	})
}
