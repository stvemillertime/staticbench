package abdiff

import (
	"context"
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"

	"staticbench/internal/corpus"
	"staticbench/internal/evidence"
	"staticbench/internal/index"
	"staticbench/internal/rulesets"
	"staticbench/internal/ruletest"
	"staticbench/internal/scan"
	"staticbench/testdata/gen"
)

var now = time.Date(2026, 11, 13, 12, 0, 0, 0, time.UTC)

type sample struct {
	name      string
	data      []byte
	mal, good bool
	os        string
}

func body(seed uint64, needles ...string) []byte {
	b := gen.Random(2048, seed)
	for i, n := range needles {
		copy(b[100+i*200:], n)
	}
	return b
}

// fixture, against A = T_Alpha (ONE and TWO):
//
//	mal0        ONE TWO        A B . (C needs BETA_X)
//	mal1        ONE TWO        A B .
//	mal2        ONE            . B .
//	mal3        ONE TWO BETA_X A B C
//	mal4        —
//	mal5        —
//	good0 win11 ONE TWO        A B .
//	good1 win10 TWO            . B .
//	good2 win10 —
func fixture() []sample {
	return []sample{
		{name: "mal0", data: body(1, "ALPHA_ONE", "ALPHA_TWO"), mal: true},
		{name: "mal1", data: body(2, "ALPHA_ONE", "ALPHA_TWO"), mal: true},
		{name: "mal2", data: body(3, "ALPHA_ONE"), mal: true},
		{name: "mal3", data: body(4, "ALPHA_ONE", "ALPHA_TWO", "BETA_X"), mal: true},
		{name: "mal4", data: body(5), mal: true},
		{name: "mal5", data: body(6), mal: true},
		{name: "good0", data: body(10, "ALPHA_ONE", "ALPHA_TWO"), good: true, os: "win11"},
		{name: "good1", data: body(11, "", "ALPHA_TWO"), good: true, os: "win10"},
		{name: "good2", data: body(12), good: true, os: "win10"},
	}
}

const ruleA = `rule T_Alpha
{
    strings:
        $a = "ALPHA_ONE"
        $b = "ALPHA_TWO"
    condition:
        filesize < 1MB and all of them
}
`

var (
	ruleB = strings.Replace(ruleA, "all of them", "any of them", 1)
	ruleC = strings.Replace(ruleA, `$b = "ALPHA_TWO"`, "$b = \"ALPHA_TWO\"\n        $c = \"BETA_X\"", 1)
)

type home struct {
	t     *testing.T
	db    *index.DB
	store *corpus.Store
	ids   map[string]int64
	shas  map[string]evidence.BufferID
	data  map[string][]byte
}

func newHome(t *testing.T, samples []sample) *home {
	t.Helper()
	dir := t.TempDir()
	ctx := context.Background()
	db, err := index.Open(ctx, filepath.Join(dir, "index.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	st, err := corpus.OpenStore(filepath.Join(dir, "store"))
	if err != nil {
		t.Fatal(err)
	}
	h := &home{t: t, db: db, store: st, ids: map[string]int64{}, shas: map[string]evidence.BufferID{}, data: map[string][]byte{}}
	if err := db.Write(ctx, func(tx *index.Tx) error {
		mal, err := tx.AddCorpus(ctx, index.Corpus{Name: "malware", Polarity: index.Mal, Root: "/m"})
		if err != nil {
			return err
		}
		good, err := tx.AddCorpus(ctx, index.Corpus{Name: "goodware", Polarity: index.Good, Root: "/g"})
		if err != nil {
			return err
		}
		g, _, err := tx.BeginGeneration(ctx, "ingest", now)
		if err != nil {
			return err
		}
		for i, s := range samples {
			sha := evidence.BufferID(sha256.Sum256(s.data))
			if _, err := st.Put("", s.data, sha); err != nil {
				return err
			}
			id, _, err := tx.InsertSample(ctx, index.Sample{SHA256: sha, Size: int64(len(s.data)), Format: "unknown", IngestedGen: g})
			if err != nil {
				return err
			}
			h.ids[s.name], h.shas[s.name], h.data[s.name] = id, sha, s.data
			if s.mal {
				if err := tx.AddMember(ctx, mal, id, fmt.Sprintf("m%d", i), ""); err != nil {
					return err
				}
			}
			if s.good {
				if err := tx.AddMember(ctx, good, id, fmt.Sprintf("g%d", i), s.os); err != nil {
					return err
				}
			}
		}
		return tx.FinishGeneration(ctx, g, now)
	}); err != nil {
		t.Fatal(err)
	}
	return h
}

// post indexes a published rule's matches.
func (h *home) post(rule string, names ...string) {
	h.t.Helper()
	ctx := context.Background()
	if err := h.db.Write(ctx, func(tx *index.Tx) error {
		eng, err := tx.EnsureEngine(ctx, "yara-x", "1.23.0")
		if err != nil {
			return err
		}
		k, err := evidence.YaraKey("prod", rule)
		if err != nil {
			return err
		}
		kid, err := tx.EnsureKey(ctx, k, "prod", eng)
		if err != nil {
			return err
		}
		for _, n := range names {
			if err := tx.Post(ctx, kid, h.ids[n]); err != nil {
				return err
			}
		}
		// A published rule has a rule row: a key without one is a
		// deleted rule's and is not compared (index.RuleOverlaps).
		set, err := tx.UpsertRuleset(ctx, index.Ruleset{Name: "prod", Role: index.RoleProd, Path: "/prod"})
		if err != nil {
			return err
		}
		return tx.UpsertRule(ctx, set, index.RuleRow{Name: rule, SourceHash: []byte{1}, KeyID: kid, Status: index.StatusPublished})
	}); err != nil {
		h.t.Fatal(err)
	}
}

type recorder struct {
	mu   sync.Mutex
	msgs []tea.Msg
}

func (r *recorder) publish(m tea.Msg) {
	r.mu.Lock()
	r.msgs = append(r.msgs, m)
	r.mu.Unlock()
}

func (h *home) shaSet(fs FileSet) []string {
	var out []string
	for _, t := range fs.Files {
		for n, s := range h.shas {
			if s == t.SHA256 {
				out = append(out, n)
			}
		}
	}
	slices.Sort(out)
	return out
}

func TestBuild(t *testing.T) {
	vs, src, err := Build([]Variant{{Text: "import \"pe\"\n" + ruleA}, {Text: ruleB}})
	if err != nil {
		t.Fatal(err)
	}
	if vs[0].Label != "A" || vs[1].Label != "B" || vs[0].Name != "T_Alpha" || vs[1].Tested != "T_Alpha__vB" {
		t.Fatalf("%+v", vs)
	}
	if !strings.Contains(src, "rule T_Alpha__vA") || !strings.Contains(src, "rule T_Alpha__vB") || strings.Contains(src, "import") {
		t.Fatal(src)
	}
	c, err := rulesets.CompileText(rulesets.DraftsName, rulesets.DefaultPrelude, src)
	if err != nil {
		t.Fatal(err)
	}
	c.Yara.Destroy()
	for _, bad := range [][]Variant{
		nil,
		{{Text: ruleA + "rule Two { condition: true }"}},
		{{Text: "private " + ruleA}},
		{{Text: ruleA, Label: "A"}, {Text: ruleB, Label: "A"}},
		{{Text: "rule {"}},
	} {
		if _, _, err := Build(bad); err == nil {
			t.Fatalf("built %+v", bad)
		}
	}
	if Label(0) != "A" || Label(25) != "Z" || Label(26) != "A27" {
		t.Fatal(Label(26))
	}
}

// TestDiffOnePass runs A, B and C in one pass and checks the gained and
// lost files per corpus, the deltas, goals per variant and the cost probe.
func TestDiffOnePass(t *testing.T) {
	h := newHome(t, fixture())
	h.post("T_Alpha", "mal0", "mal1", "mal3") // the rule itself, published: never an overlap
	h.post("Other", "mal0", "mal1", "mal3")
	rec := &recorder{}
	req := Request{Prelude: rulesets.DefaultPrelude,
		Variants: []Variant{{Text: ruleA, From: "draft"}, {Text: ruleB, From: "fork of A"}, {Text: ruleC, From: "fork of A"}},
		Spec:     ruletest.Spec{Goals: []string{"fp_files == 0"}},
		Sample:   &ruletest.Sample{SHA256: h.shas["mal0"], Data: h.data["mal0"], Format: "unknown"},
		Workers:  2, CostBytes: 1 << 20}
	rep, err := Run(context.Background(), ruletest.Env{DB: h.db, Store: h.store}, req, rec.publish)
	if err != nil {
		t.Fatal(err)
	}
	tr := rep.Test
	// One read: every file once, whatever the number of variants.
	if s := tr.Phases[scan.PhaseMal].Scanned + tr.Phases[scan.PhaseGood].Scanned; s != 9 {
		t.Fatalf("scanned %d files, want 9 (one pass)", s)
	}
	if len(rep.Diffs) != 2 || rep.Diffs[0].Label != "B" || rep.Diffs[1].Label != "C" {
		t.Fatalf("diffs %+v", rep.Diffs)
	}
	a, b, c := rep.Rule(0), rep.Rule(1), rep.Rule(2)
	if a.Metrics.TPFiles != 3 || b.Metrics.TPFiles != 4 || c.Metrics.TPFiles != 1 {
		t.Fatalf("TP %d %d %d", a.Metrics.TPFiles, b.Metrics.TPFiles, c.Metrics.TPFiles)
	}
	db, dc := rep.Diffs[0], rep.Diffs[1]
	if got := h.shaSet(db.Gained[Mal]); !slices.Equal(got, []string{"mal2"}) {
		t.Fatalf("B gained mal %v", got)
	}
	if got := h.shaSet(db.Gained[Good]); !slices.Equal(got, []string{"good1"}) {
		t.Fatalf("B gained good %v", got)
	}
	if db.Lost[Mal].Count+db.Lost[Good].Count != 0 || db.GoodPartial {
		t.Fatalf("B lost %+v partial %v", db.Lost, db.GoodPartial)
	}
	if got := h.shaSet(dc.Lost[Mal]); !slices.Equal(got, []string{"mal0", "mal1"}) {
		t.Fatalf("C lost mal %v", got)
	}
	if got := h.shaSet(dc.Lost[Good]); !slices.Equal(got, []string{"good0"}) {
		t.Fatalf("C lost good %v", got)
	}
	if db.TP != (IntDelta{A: 3, B: 4, D: 1}) || db.FP != (IntDelta{A: 1, B: 2, D: 1}) {
		t.Fatalf("B deltas %+v %+v", db.TP, db.FP)
	}
	if dc.TP != (IntDelta{A: 3, B: 1, D: -2}) || dc.FP != (IntDelta{A: 1, B: 0, D: -1}) {
		t.Fatalf("C deltas %+v %+v", dc.TP, dc.FP)
	}
	if dc.Sample != "C no longer matches this sample" || db.Sample != "" {
		t.Fatalf("sample %q %q", db.Sample, dc.Sample)
	}
	if a.Verdict != ruletest.Fail || c.Metrics.FPFiles != 0 || !slices.Contains(dc.GoalsChanged, "fp_files == 0: fail → pass") {
		t.Fatalf("goals: A %s, C %+v, changed %v", a.Verdict, c.Goals, dc.GoalsChanged)
	}
	// The published rule of the same name is the rule itself.
	for _, o := range a.Overlaps {
		if o.Rule == "yara:prod/T_Alpha" {
			t.Fatal("the rule's own published matches counted as an overlap")
		}
	}
	if len(a.Overlaps) != 1 || a.Overlaps[0].Rule != "yara:prod/Other" {
		t.Fatalf("overlaps %+v", a.Overlaps)
	}
	// Cost probe: each variant timed over the same files.
	if rep.Cost == nil || len(rep.Cost.Times) != 3 || rep.Cost.Files == 0 || db.Cost == nil {
		t.Fatalf("cost %+v", rep.Cost)
	}
	if s := db.Summary(); !strings.HasPrefix(s, "TP +1 · FP +1 · cost ") {
		t.Fatal(s)
	}
	// Messages: progress snapshots with the run's ID, the cost stage, one Done last.
	var sawCost bool
	for _, m := range rec.msgs[:len(rec.msgs)-1] {
		p, ok := m.(ruletest.Progress)
		if !ok || p.ID != rep.ID {
			t.Fatalf("message %T", m)
		}
		sawCost = sawCost || p.Report.Stage == StageCost
	}
	if d, ok := rec.msgs[len(rec.msgs)-1].(Done); !ok || d.Report != rep || !sawCost {
		t.Fatalf("last %T, cost stage %v", rec.msgs[len(rec.msgs)-1], sawCost)
	}
}

// TestGoodwareStopPartial: every variant has an fp_files goal, so the
// goodware scan stops once each broke it, and the goodware lists say so.
func TestGoodwareStopPartial(t *testing.T) {
	h := newHome(t, fixture())
	req := Request{Prelude: rulesets.DefaultPrelude, Variants: []Variant{{Text: ruleA}, {Text: ruleB}},
		Spec: ruletest.Spec{Goals: []string{"fp_files == 0"}}, Workers: 1, NoCost: true}
	rep, err := Run(context.Background(), ruletest.Env{DB: h.db, Store: h.store}, req, nil)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Test.Stopped != scan.StopGoodLimit || !rep.Diffs[0].GoodPartial || rep.Cost != nil {
		t.Fatalf("stopped %q partial %v cost %+v", rep.Test.Stopped, rep.Diffs[0].GoodPartial, rep.Cost)
	}
}

func TestNoCorpusAndErrors(t *testing.T) {
	data := body(1, "ALPHA_ONE", "ALPHA_TWO")
	sha := evidence.BufferID(sha256.Sum256(data))
	req := Request{Prelude: rulesets.DefaultPrelude, Variants: []Variant{{Text: ruleA}, {Text: ruleC}},
		Sample: &ruletest.Sample{SHA256: sha, Data: data, Format: "unknown"}}
	rep, err := Run(context.Background(), ruletest.Env{}, req, nil)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Test.Corpus || rep.Diffs[0].Sample == "" || rep.Cost == nil || rep.Cost.Files != 1 {
		t.Fatalf("%+v %+v", rep.Diffs[0], rep.Cost)
	}
	// A variant that does not compile fails the run with its error.
	req.Variants[1].Text = "rule Bad { strings: $a = \"x\" $b = \"y\" condition: $a }"
	if _, err := Run(context.Background(), ruletest.Env{}, req, nil); err == nil || !strings.Contains(err.Error(), "variant B does not compile") {
		t.Fatalf("ran a broken variant: %v", err)
	}
	// A cancelled run still reports what it has.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	req.Variants[1].Text = ruleB
	rep, err = Run(ctx, ruletest.Env{}, req, nil)
	if err == nil || rep == nil || rep.Cost != nil {
		t.Fatalf("cancelled: %v %+v", err, rep)
	}
}

func TestHistory(t *testing.T) {
	path := HistoryPath(filepath.Join(t.TempDir(), "x", "R.yar"), "R")
	d := Decision{Date: "2026-11-13", Kept: "B", KeptFrom: "fork of A", Summary: "TP +1 · FP +1",
		Dropped: []Dropped{{Label: "A", From: "draft", Text: ruleA + "\n// \"quotes\" and '''\n"}}}
	if n, err := SaveHistory(path, "R", []Decision{d}); err != nil || n != 1 {
		t.Fatal(n, err)
	}
	if n, err := SaveHistory(path, "R", []Decision{d}); err != nil || n != 0 {
		t.Fatal("added twice", n, err)
	}
	d2 := d
	d2.Kept, d2.Dropped = "A", []Dropped{{Label: "C", Text: ruleC}}
	if n, err := SaveHistory(path, "R", []Decision{d, d2}); err != nil || n != 1 {
		t.Fatal(n, err)
	}
	got, err := LoadHistory(path)
	if err != nil || len(got) != 2 || got[0].Dropped[0].Text != d.Dropped[0].Text || got[1].Kept != "A" {
		t.Fatalf("%v %+v", err, got)
	}
	if m := d.Meta(); m != "B kept over A on 2026-11-13: TP +1 · FP +1" {
		t.Fatal(m)
	}
	if ds, err := LoadHistory(filepath.Join(t.TempDir(), "none")); err != nil || ds != nil {
		t.Fatal(ds, err)
	}
}

// FuzzLoadHistory: any history file loads or fails cleanly, and what
// loads saves and loads back the same.
func FuzzLoadHistory(f *testing.F) {
	f.Add("rule = \"R\"\n[[decision]]\ndate = \"2026-11-13\"\nkept = \"B\"\nsummary = \"x\"\n[[decision.dropped]]\nlabel = \"A\"\ntext = \"rule R { condition: true }\"\n")
	f.Add("[[decision]]\nkept = 1\n")
	f.Add("nope = true\n")
	f.Fuzz(func(t *testing.T, src string) {
		dir := t.TempDir()
		path := filepath.Join(dir, "R"+HistorySuffix)
		if err := os.WriteFile(path, []byte(src), 0o600); err != nil {
			t.Fatal(err)
		}
		ds, err := LoadHistory(path)
		if err != nil {
			return
		}
		out := filepath.Join(dir, "S"+HistorySuffix)
		if _, err := SaveHistory(out, "S", ds); err != nil {
			t.Fatalf("save: %v", err)
		}
		back, err := LoadHistory(out)
		if err != nil || len(back) != len(ds) {
			t.Fatalf("round trip: %v %d/%d", err, len(back), len(ds))
		}
		for i := range ds {
			if !same(ds[i], back[i]) && !(len(ds[i].Dropped) == 0 && len(back[i].Dropped) == 0) {
				t.Fatalf("round trip %+v != %+v", ds[i], back[i])
			}
		}
	})
}
