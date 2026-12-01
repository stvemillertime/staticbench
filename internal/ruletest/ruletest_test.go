package ruletest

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
	"staticbench/internal/scan"
	"staticbench/testdata/gen"
)

var now = time.Date(2026, 11, 13, 12, 0, 0, 0, time.UTC)

type sample struct {
	name      string
	data      []byte
	mal, good bool
	os        string // goodware category
}

type home struct {
	t     *testing.T
	db    *index.DB
	store *corpus.Store
	dir   string
	ids   map[string]int64
	shas  map[string]evidence.BufferID
}

func body(seed uint64, needles ...string) []byte {
	b := gen.Random(2048, seed)
	for i, n := range needles {
		copy(b[100+i*200:], n)
	}
	return b
}

// fixture: T_Alpha needs ALPHA_ONE and ALPHA_TWO.
//
//	mal0  ONE TWO  → TP           good0 win11  ONE TWO → FP
//	mal1  ONE TWO  → TP           good1 win10  TWO     → near-miss
//	mal2  ONE      → near-miss    good2        —
//	mal3  ONE TWO  → TP
//	mal4  —
//	mal5  —
func fixture() []sample {
	return []sample{
		{name: "mal0", data: body(1, "ALPHA_ONE", "ALPHA_TWO"), mal: true},
		{name: "mal1", data: body(2, "ALPHA_ONE", "ALPHA_TWO"), mal: true},
		{name: "mal2", data: body(3, "ALPHA_ONE"), mal: true},
		{name: "mal3", data: body(4, "ALPHA_ONE", "ALPHA_TWO"), mal: true},
		{name: "mal4", data: body(5), mal: true},
		{name: "mal5", data: body(6), mal: true},
		{name: "good0", data: body(10, "ALPHA_ONE", "ALPHA_TWO"), good: true, os: "win11"},
		{name: "good1", data: body(11, "", "ALPHA_TWO"), good: true, os: "win10"},
		{name: "good2", data: body(12), good: true, os: "win10"},
	}
}

const alphaRule = `rule T_Alpha
{
    strings:
        $a = "ALPHA_ONE"
        $b = "ALPHA_TWO"
    condition:
        filesize < 1MB and all of them
}
`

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
	h := &home{t: t, db: db, store: st, dir: dir, ids: map[string]int64{}, shas: map[string]evidence.BufferID{}}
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
			h.ids[s.name], h.shas[s.name] = id, sha
			if s.mal {
				if err := tx.AddMember(ctx, mal, id, fmt.Sprintf("m%d", i), ""); err != nil {
					return err
				}
			}
			if s.good {
				// Its OS folder is in its path, as an ingest records it.
				path := fmt.Sprintf("g%d", i)
				if s.os != "" {
					path = s.os + "/" + path
				}
				if err := tx.AddMember(ctx, good, id, path, s.os); err != nil {
					return err
				}
				if err := tx.UpsertSourceFile(ctx, index.SourceFile{CorpusID: good, Path: path, Size: int64(len(s.data)), SampleID: id, Status: index.StatusOK}); err != nil {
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
		if strings.HasPrefix(rule, "Gone_") {
			return nil // a key its rule left: no rule row
		}
		set, err := tx.UpsertRuleset(ctx, index.Ruleset{Name: "prod", Role: index.RoleProd, Path: "/prod"})
		if err != nil {
			return err
		}
		return tx.UpsertRule(ctx, set, index.RuleRow{Name: rule, SourceHash: []byte{1}, KeyID: kid, Status: index.StatusPublished})
	}); err != nil {
		h.t.Fatal(err)
	}
}

func (h *home) env() Env { return Env{DB: h.db, Store: h.store} }

type recorder struct {
	mu   sync.Mutex
	msgs []tea.Msg
}

func (r *recorder) publish(m tea.Msg) {
	r.mu.Lock()
	r.msgs = append(r.msgs, m)
	r.mu.Unlock()
}

func run(t *testing.T, h *home, req Request) (*Report, *recorder) {
	t.Helper()
	if req.Prelude == "" {
		req.Prelude = rulesets.DefaultPrelude
	}
	if req.Source == "" {
		req.Source = alphaRule
	}
	rec := &recorder{}
	env := Env{}
	if h != nil {
		env = h.env()
	}
	rep, err := Run(context.Background(), env, req, rec.publish)
	if err != nil {
		t.Fatal(err)
	}
	return rep, rec
}

func TestMetricsGoalsNearMisses(t *testing.T) {
	h := newHome(t, fixture())
	h.post("P_Old", "mal0", "mal1", "mal3", "mal4")
	// A deleted rule's key, still posted until a reindex: not compared.
	h.post("Gone_Old", "mal0", "mal1", "mal3", "mal4")
	h.post("P_Other", "mal1")
	cur := body(99, "ALPHA_ONE", "ALPHA_TWO")
	spec := Spec{Goals: []string{"fp_files <= 5", "tp_files >= 3", "tp_files > 3", "near_misses == 1", "overlap < 0.9"}}
	rep, rec := run(t, h, Request{Specs: map[string]Spec{"T_Alpha": spec}, Workers: 2,
		Sample: &Sample{SHA256: evidence.BufferID(sha256.Sum256(cur)), Data: cur, Format: "unknown"}})
	r := rep.Rule("T_Alpha")
	if r == nil || rep.Stage != StageDone || !rep.Corpus {
		t.Fatalf("report: %+v", rep)
	}
	// The current sample: matched, with offsets.
	if s := r.Sample; s == nil || !s.Matched || len(s.Patterns) != 2 || s.Patterns[0].Offsets[0] != 100 || s.Patterns[1].Offsets[0] != 300 || len(s.Missing) != 0 {
		t.Fatalf("sample: %+v", r.Sample)
	}
	m := r.Metrics
	if m.TPFiles != 3 || m.FPFiles != 1 || m.FPByCategory["win11"] != 1 || len(m.FPByCategory) != 1 {
		t.Fatalf("metrics: %+v", m)
	}
	if m.NearMisses != [3]int{1, 1, 0} || len(r.NearMisses) != 2 {
		t.Fatalf("near-misses: %v %+v", m.NearMisses, r.NearMisses)
	}
	if nm := r.NearMisses[0]; nm.Phase != "malware" || nm.SHA256 != h.shas["mal2"].String() || !slices.Equal(nm.Hit, []string{"$a"}) || !slices.Equal(nm.Missing, []string{"$b"}) {
		t.Fatalf("first near-miss: %+v", nm)
	}
	if len(r.TP) != 3 || len(r.FP) != 1 || r.FP[0].SHA256 != h.shas["good0"] {
		t.Fatalf("lists: %d TP, %+v", len(r.TP), r.FP)
	}
	// Redundancy: P_Old matches every TP file.
	if len(r.Overlaps) != 2 || r.Overlaps[0].Rule != "yara:prod/P_Old" || r.Overlaps[0].Overlap != 1 || !r.Overlaps[0].Redundant ||
		r.Overlaps[0].TheirOnly != 1 || r.Overlaps[0].OursOnly != 0 || r.Overlaps[1].Redundant {
		t.Fatalf("overlaps: %+v", r.Overlaps)
	}
	want := map[string]GoalState{"fp_files <= 5": GoalPass, "tp_files >= 3": GoalPass, "tp_files > 3": GoalFail,
		"near_misses == 1": GoalPass, "overlap < 0.9": GoalFail}
	if len(r.Goals) != len(want) {
		t.Fatalf("goals: %+v", r.Goals)
	}
	for _, g := range r.Goals {
		if want[g.Goal] != g.State {
			t.Errorf("goal %s: %s (%s), want %s", g.Goal, g.State, g.Have, want[g.Goal])
		}
	}
	// The verdict is the goals'. A redundant overlap is on its own row
	// (Overlaps), never among the reasons the test did not pass.
	if r.Verdict != Fail || len(r.Why) == 0 || slices.ContainsFunc(r.Why, func(s string) bool { return strings.Contains(s, "redundant") }) {
		t.Fatalf("verdict %s: %v", r.Verdict, r.Why)
	}
	// Atoms: both fine.
	if len(r.Atoms) != 2 || r.Atoms[0].Sev != "ok" {
		t.Fatalf("atoms: %+v", r.Atoms)
	}
	// Stages arrive in order, then one Done.
	var stages []Stage
	for _, msg := range rec.msgs {
		if p, ok := msg.(Progress); ok && (len(stages) == 0 || stages[len(stages)-1] != p.Report.Stage) {
			stages = append(stages, p.Report.Stage)
		}
	}
	if !slices.Equal(stages, []Stage{StageSample, StageCorpus, StageRedundancy}) {
		t.Fatalf("stages %v", stages)
	}
	if _, ok := rec.msgs[len(rec.msgs)-1].(Done); !ok {
		t.Fatal("no Done last")
	}
}

func TestUnitTests(t *testing.T) {
	h := newHome(t, fixture())
	spec := Spec{
		Match: []Ref{
			{SHA256: h.shas["mal0"].String(), ExpectStrings: []string{"$a", "$b"}, ExpectOffsets: map[string]int64{"$a": 100}},
			{SHA256: h.shas["mal1"].String(), ExpectOffsets: map[string]int64{"$b": 0x999}},
			{SHA256: h.shas["mal2"].String()},
			{SHA256: strings.Repeat("ab", 32)}, // not in the store
		},
		NoMatch: []Ref{{SHA256: h.shas["good2"].String()}, {SHA256: h.shas["good0"].String()}},
	}
	rep, _ := run(t, h, Request{Specs: map[string]Spec{"T_Alpha": spec}, NoCorpus: true})
	r := rep.Rule("T_Alpha")
	if rep.Corpus || len(r.Units) != 6 {
		t.Fatalf("units: %+v", r.Units)
	}
	pass := []bool{true, false, false, false, true, false}
	for i, u := range r.Units {
		if u.Pass != pass[i] {
			t.Errorf("unit %d (%.8s): pass %v, why %v", i, u.Ref.SHA256, u.Pass, u.Why)
		}
	}
	if !slices.Equal(r.Units[1].Why, []string{"$b not at 0x999"}) || r.Units[2].Why[0] != "did not match" ||
		r.Units[3].Why[0] != "missing from the store" || r.Units[5].Why[0] != "matched a no_match reference" || r.Units[0].Phase != "malware" {
		t.Fatalf("whys: %+v", r.Units)
	}
	if r.Verdict != Fail {
		t.Fatalf("verdict %s", r.Verdict)
	}
}

func TestGoodwareStopAndBounds(t *testing.T) {
	h := newHome(t, fixture())
	spec := Spec{Goals: []string{"fp_files == 0", "fp_files <= 5"}}
	rep, _ := run(t, h, Request{Specs: map[string]Spec{"T_Alpha": spec}, Workers: 1})
	r := rep.Rule("T_Alpha")
	if rep.Stopped != scan.StopGoodLimit || rep.StopGood != 1 || r.Metrics.FPFiles != 1 {
		t.Fatalf("stopped %q at %d, fp %d", rep.Stopped, rep.StopGood, r.Metrics.FPFiles)
	}
	if r.Goals[0].State != GoalFail || r.Goals[0].Have != "≥ 1" {
		t.Fatalf("fp goal: %+v", r.Goals[0])
	}
	// The count is a lower bound once goodware stops early: ≥ 1 <= 5
	// cannot be decided.
	if r.Goals[1].State != GoalUnknown || r.Goals[1].Have != "≥ 1" {
		t.Fatalf("the second fp goal: %+v", r.Goals[1])
	}
	if r.Verdict != Fail {
		t.Fatalf("verdict %s", r.Verdict)
	}
}

func TestCancelledIsIncomplete(t *testing.T) {
	h := newHome(t, fixture())
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	rep, err := Run(ctx, h.env(), Request{Prelude: rulesets.DefaultPrelude, Source: alphaRule,
		Specs: map[string]Spec{"T_Alpha": {Goals: []string{"tp_files >= 1"}}}}, nil)
	if err == nil || rep == nil {
		t.Fatalf("err %v", err)
	}
	if r := rep.Rule("T_Alpha"); r.Verdict != Incomplete {
		t.Fatalf("verdict %s %v", r.Verdict, r.Why)
	}
}

func TestNoIndexAndUntested(t *testing.T) {
	cur := body(99, "ALPHA_ONE")
	rep, _ := run(t, nil, Request{Sample: &Sample{SHA256: evidence.BufferID(sha256.Sum256(cur)), Data: cur}})
	r := rep.Rule("T_Alpha")
	if rep.Corpus || r.Sample.Matched || !slices.Equal(r.Sample.Missing, []string{"$b"}) || r.Verdict != Fail {
		t.Fatalf("%+v %+v", rep, r.Sample)
	}
	rep, _ = run(t, nil, Request{})
	if r := rep.Rule("T_Alpha"); r.Verdict != Untested {
		t.Fatalf("verdict %s", r.Verdict)
	}
}

func TestFeatureOnlyRuleHasNoShadow(t *testing.T) {
	h := newHome(t, fixture())
	src := "rule T_Size { condition: filesize == 2048 }\nrule T_Both { strings: $a = \"ALPHA_ONE\" condition: $a }\n"
	rep, _ := run(t, h, Request{Source: src})
	if a, b := rep.Rule("T_Size"), rep.Rule("T_Both"); a.Shadow || !b.Shadow || a.Metrics.TPFiles != 6 || b.Metrics.TPFiles != 4 {
		t.Fatalf("%+v %+v", a, b)
	}
}

func TestAddReference(t *testing.T) {
	h := newHome(t, fixture())
	tr := NewTester(h.db, h.store, h.dir)
	ctx := context.Background()
	data := body(77, "ALPHA_ONE", "ALPHA_TWO")
	sha := evidence.BufferID(sha256.Sum256(data))
	added, err := tr.AddReference(ctx, sha, data, "", "unknown")
	if err != nil || !added {
		t.Fatalf("added %v err %v", added, err)
	}
	if added, err := tr.AddReference(ctx, sha, data, "", "unknown"); err != nil || added {
		t.Fatalf("again: %v %v", added, err)
	}
	// A corpus sample is never moved into references.
	if added, err := tr.AddReference(ctx, h.shas["mal0"], fixture()[0].data, "", "unknown"); err != nil || added {
		t.Fatalf("corpus sample: %v %v", added, err)
	}
	if _, err := tr.AddReference(ctx, sha, []byte("x"), "", ""); err == nil {
		t.Fatal("bad bytes accepted")
	}
	c, err := h.db.Corpus(ctx, index.ReferencesCorpus)
	if err != nil || c.Polarity != index.Unknown {
		t.Fatalf("%+v %v", c, err)
	}
	// Left out of default scans; the unit test finds it.
	ts, err := h.db.ScanTargets(ctx, nil)
	if err != nil || slices.ContainsFunc(ts, func(t index.ScanTarget) bool { return t.SHA256 == sha }) {
		t.Fatalf("references scanned by default: %v", err)
	}
	rep, _ := run(t, h, Request{Specs: map[string]Spec{"T_Alpha": {Match: []Ref{{SHA256: sha.String()}}}}, NoCorpus: true})
	if u := rep.Rule("T_Alpha").Units[0]; !u.Pass || u.Phase != "references" {
		t.Fatalf("%+v", u)
	}
	if fi, err := os.Stat(tr.References); err != nil || !fi.IsDir() {
		t.Fatal("references root missing")
	}
}

func TestSpecRoundTrip(t *testing.T) {
	src := `goals = ["fp_files == 0", "tp_files >= 3"]

[[match]]
sha256 = "` + strings.Repeat("3b", 32) + `"
note = "original"
expect_strings = ["$url", "$xor_loop"]
expect_offsets = { "$xor_loop" = 0x4c12 }

[[no_match]]
sha256 = "` + strings.Repeat("a4", 32) + `"
`
	s, err := Parse([]byte(src))
	if err != nil {
		t.Fatal(err)
	}
	if len(s.Goals) != 2 || s.Match[0].ExpectOffsets["$xor_loop"] != 0x4c12 || len(s.NoMatch) != 1 {
		t.Fatalf("%+v", s)
	}
	out, err := s.Encode("R")
	if err != nil {
		t.Fatal(err)
	}
	back, err := Parse(out)
	if err != nil || back.Match[0].Note != "original" || !slices.Equal(back.Goals, s.Goals) {
		t.Fatalf("%v %+v\n%s", err, back, out)
	}
	for _, bad := range []string{`bogus = 1`, `goals = ["fp == 0"]`, "[[match]]\nsha256 = \"ab\"", "[[no_match]]\nsha256 = \"" + strings.Repeat("aa", 32) + "\"\nexpect_strings = [\"$a\"]"} {
		if _, err := Parse([]byte(bad)); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	var sp Spec
	id := evidence.BufferID{1}
	if !sp.AddRef(id, true, "n") || sp.AddRef(id, true, "") || !sp.AddRef(id, false, "") || len(sp.Match) != 0 || len(sp.NoMatch) != 1 {
		t.Fatalf("%+v", sp)
	}
	sp.Merge(Spec{Match: []Ref{{SHA256: id.String()}, {SHA256: evidence.BufferID{2}.String()}}})
	if len(sp.Match) != 1 || !sp.RemoveRef(id) {
		t.Fatalf("%+v", sp)
	}
}

func TestGoals(t *testing.T) {
	for _, c := range []struct {
		goal string
		v    Value
		want GoalState
	}{
		{"fp_files == 0", Exact(0, "0"), GoalPass},
		{"fp_files == 0", AtLeast(1, "1", ""), GoalFail},
		{"fp_files == 0", AtLeast(0, "0", ""), GoalUnknown},
		{"tp_files >= 3", AtLeast(4, "4", ""), GoalPass},
		{"tp_files >= 3", AtLeast(2, "2", ""), GoalUnknown},
		{"overlap >= 0.9", AtMost(0.5, "0.5", ""), GoalFail},
		{"overlap >= 0.4", AtMost(0.5, "0.5", ""), GoalUnknown},
		{"overlap < 0.5", Exact(0.5, ""), GoalFail},
		{"near_misses != 2", Exact(3, ""), GoalPass},
		{"overlap > 0.1", Unknown(""), GoalUnknown},
	} {
		g, err := ParseGoal(c.goal)
		if err != nil {
			t.Fatal(err)
		}
		if got := g.Eval(c.v).State; got != c.want {
			t.Errorf("%s over %+v: %s, want %s", c.goal, c.v, got, c.want)
		}
	}
	for _, bad := range []string{"fp_files", "tp_files(x) > 1", "foo >= 1", "overlap >= x"} {
		if _, err := ParseGoal(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	gs, err := SplitGoals(" fp_files == 0 ; tp_files>=3;; ")
	if err != nil || !slices.Equal(gs, []string{"fp_files == 0", "tp_files>=3"}) {
		t.Fatalf("%v %v", gs, err)
	}
	stops := map[string]int{"fp_files == 0": 1, "fp_files <= 2": 3, "fp_files < 2": 2, "fp_files < 0.5": 1, "fp_files >= 1": 0, "tp_files == 0": 0}
	for s, want := range stops {
		g, _ := ParseGoal(s)
		if got := g.GoodStop(); got != want {
			t.Errorf("%s stops at %d, want %d", s, got, want)
		}
	}
}

// TestTimeoutsWidenCounts: files that timed out or failed
// are not non-matches. A finished phase with unscanned files bounds TP
// and FP between the count and the count plus those files, so
// fp_files == 0 is undecided (Incomplete, which blocks promotion) while
// fp_files <= 1 still passes.
func TestTimeoutsWidenCounts(t *testing.T) {
	rep := &Report{Corpus: true, Stage: StageDone}
	rep.Phases[scan.PhaseMal] = scan.PhaseStats{Planned: 9, Done: 9, Scanned: 7, Errors: 1, Timeouts: 1}
	rep.Phases[scan.PhaseGood] = scan.PhaseStats{Planned: 4, Done: 4, Scanned: 3, Timeouts: 1}
	tt := &tested{rep: &RuleReport{Metrics: Metrics{TPFiles: 5}}}
	for _, c := range []struct {
		goal string
		want GoalState
	}{
		{"fp_files == 0", GoalUnknown},
		{"fp_files <= 1", GoalPass},
		{"tp_files >= 5", GoalPass},
		{"tp_files >= 6", GoalUnknown},
		{"tp_files >= 8", GoalFail},
	} {
		g, err := ParseGoal(c.goal)
		if err != nil {
			t.Fatal(err)
		}
		r := g.Eval(tt.value(g, rep))
		if r.State != c.want {
			t.Errorf("%s: %s (%s), want %s", c.goal, r.State, r.Have, c.want)
		}
		if c.goal == "fp_files == 0" && (r.Have != "0 to 1" || !strings.Contains(r.Why, "1 goodware file timed out or failed: not counted as non-matches")) {
			t.Errorf("fp: %+v", r)
		}
	}
	tt.goals = []Goal{mustGoal(t, "fp_files == 0")}
	decide([]*tested{tt}, rep, false)
	if tt.rep.Verdict != Incomplete {
		t.Errorf("verdict %s %v", tt.rep.Verdict, tt.rep.Why)
	}
}

func mustGoal(t *testing.T, s string) Goal {
	t.Helper()
	g, err := ParseGoal(s)
	if err != nil {
		t.Fatal(err)
	}
	return g
}
