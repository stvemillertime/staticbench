package analyze

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"staticbench/internal/buffer"
	"staticbench/internal/config"
	"staticbench/internal/corpus"
	"staticbench/internal/engine"
	"staticbench/internal/evidence"
	"staticbench/internal/index"
	"staticbench/internal/rulesets"
	"staticbench/testdata/gen"
)

// Everything here is synthetic: the corpus comes from gen.Corpus, the
// rules are written by the tests, and nothing is executed. Features run on
// the native parsers (no yr), so the tests do not depend on PATH.

var now = time.Date(2026, 11, 11, 12, 0, 0, 0, time.UTC)

type env struct {
	paths config.Paths
	db    *index.DB
	raw   *sql.DB
	m     *gen.Manifest
	rs    *engine.RuleSets
	prod  string
}

func setup(t *testing.T) *env {
	t.Helper()
	empty := filepath.Join(t.TempDir(), "gitconfig")
	if err := os.WriteFile(empty, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GIT_CONFIG_GLOBAL", empty)
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	t.Setenv(config.EnvHome, t.TempDir())
	paths, err := config.Load()
	if err != nil {
		t.Fatal(err)
	}
	if err := paths.Ensure(); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	db, err := index.Open(ctx, paths.Index)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	raw, err := sql.Open("sqlite3", "file:"+paths.Index+"?mode=ro")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = raw.Close() })
	m, err := gen.Corpus(filepath.Join(t.TempDir(), "corpus"), 1)
	if err != nil {
		t.Fatal(err)
	}
	e := &env{paths: paths, db: db, raw: raw, m: m, prod: filepath.Join(paths.Rulesets, rulesets.ProdName)}
	if _, err := rulesets.EnsureProd(ctx, e.prod); err != nil {
		t.Fatal(err)
	}
	e.rs = engine.NewRuleSets(paths.Rulesets, paths.Compiled, 0, 0)
	t.Cleanup(e.rs.Close)
	for _, c := range []struct {
		name string
		pol  index.Polarity
	}{{"malware", index.Mal}, {"goodware", index.Good}} {
		if _, err := corpus.Add(ctx, db, paths, c.name, c.pol, filepath.Join(m.Dir, string(c.pol)), now); err != nil {
			t.Fatal(err)
		}
		if _, err := corpus.Ingest(ctx, db, paths, c.name, corpus.Options{Now: func() time.Time { return now }}); err != nil {
			t.Fatal(err)
		}
	}
	return e
}

func markerRule(name, fam string) string {
	return "rule " + name + " {\n  strings:\n    $m = \"sbgen/" + fam + "/marker\"\n  condition:\n    $m\n}\n"
}

func (e *env) writeRules(t *testing.T, rules ...string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(e.prod, "test.yar"), []byte(strings.Join(rules, "\n")), 0o600); err != nil {
		t.Fatal(err)
	}
}

func (e *env) opts(t *testing.T, names ...string) Options {
	t.Helper()
	specs, err := Engines(names, e.rs, nil)
	if err != nil {
		t.Fatal(err)
	}
	return Options{Engines: specs, RuleSets: e.rs, Cache: engine.NewResultCache(e.paths.Cache), Now: func() time.Time { return now }}
}

func (e *env) run(t *testing.T, o Options) Stats {
	t.Helper()
	st, err := Run(context.Background(), e.db, e.paths, o)
	if err != nil {
		t.Fatalf("analyze: %v", err)
	}
	return st
}

func (e *env) count(t *testing.T, q string, args ...any) int {
	t.Helper()
	var n int
	if err := e.raw.QueryRow(q, args...).Scan(&n); err != nil {
		t.Fatalf("%s: %v", q, err)
	}
	return n
}

// want counts the distinct samples per polarity whose bytes contain
// needle, from the manifest (an independent recount of what YARA-X should
// match). A file also in goodware counts on both sides.
func (e *env) want(t *testing.T, needle string) (mal, good int) {
	t.Helper()
	malSeen, goodSeen := map[string]bool{}, map[string]bool{}
	for _, f := range e.m.Files {
		if f.Size == 0 {
			continue
		}
		b, err := os.ReadFile(filepath.Join(e.m.Dir, filepath.FromSlash(f.Path)))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Contains(b, []byte(needle)) {
			continue
		}
		if f.Corpus == "mal" {
			malSeen[f.SHA256] = true
		} else {
			goodSeen[f.SHA256] = true
		}
	}
	return len(malSeen), len(goodSeen)
}

func (e *env) prevalence(t *testing.T, keys ...string) map[string]evidence.Prevalence {
	t.Helper()
	p, err := e.db.Prevalence(context.Background(), keys)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func yk(rule string) string { return "yara:prod/" + rule }

// checkPostings recomputes every sample's keys with fresh engine runs (no
// cache) and compares them to its postings in each engine's scope, then
// checks every prevalence row against a recount of the postings.
func (e *env) checkPostings(t *testing.T, o Options) {
	t.Helper()
	ctx := context.Background()
	targets, err := e.db.AnalyzeTargets(ctx, 0, "")
	if err != nil {
		t.Fatal(err)
	}
	store, err := corpus.OpenStore(e.paths.Store)
	if err != nil {
		t.Fatal(err)
	}
	for _, tg := range targets {
		path := store.Path(tg.SHA256)
		b, err := buffer.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		for _, sp := range o.Engines {
			want := map[string]bool{}
			if sp.Engine.Info().Cover.Covers(tg.Format) {
				res, err := engine.Run(ctx, sp.Engine, nil, b, engine.Hints{Format: tg.Format, Path: path}, nil)
				if err != nil {
					t.Fatal(err)
				}
				for k := range scoped(res.Evidence, sp.Scope) {
					want[k] = true
				}
			}
			got := e.postedKeys(t, tg.ID, sp.Scope)
			if index.LoneScope(sp.Scope) {
				// A key only this sample carries is a lone row (index keys.go).
				lone := 0
				for k := range want {
					if !got[k] && e.count(t, `SELECT count(*) FROM lone WHERE h = ? AND sample_id = ?`, index.H128(k), tg.ID) == 1 {
						got[k] = true
						lone++
					}
				}
				if n := e.count(t, `SELECT count(*) FROM lone WHERE sample_id = ?`, tg.ID); n != lone {
					t.Errorf("sample %s: %d lone rows, %d of them its keys", tg.SHA256, n, lone)
				}
			}
			if !mapsEqual(got, want) {
				t.Errorf("sample %s %s: posted %d keys, engine reports %d", tg.SHA256, sp.Engine.Info().Slot, len(got), len(want))
			}
		}
		_ = b.Close()
	}
	// Prevalence equals a recount from postings and memberships.
	bad := e.count(t, `SELECT count(*) FROM prevalence pr WHERE pr.mal_files <> (
		  SELECT count(DISTINCT p.sample_id) FROM posting p JOIN corpus_member cm ON cm.sample_id = p.sample_id
		  JOIN corpus c ON c.id = cm.corpus_id WHERE p.key_id = pr.key_id AND c.polarity = 'mal')
		OR pr.good_files <> (
		  SELECT count(DISTINCT p.sample_id) FROM posting p JOIN corpus_member cm ON cm.sample_id = p.sample_id
		  JOIN corpus c ON c.id = cm.corpus_id WHERE p.key_id = pr.key_id AND c.polarity = 'good')`)
	if bad != 0 {
		t.Errorf("%d prevalence rows disagree with their postings", bad)
	}
	if n := e.count(t, `SELECT count(*) FROM posting p WHERE NOT EXISTS (SELECT 1 FROM prevalence pr WHERE pr.key_id = p.key_id)`); n != 0 {
		t.Errorf("%d postings have no prevalence row", n)
	}
	if n := e.count(t, `SELECT count(*) FROM dirty_key`); n != 0 {
		t.Errorf("%d keys still queued", n)
	}
}

func (e *env) postedKeys(t *testing.T, sampleID int64, scope index.PostingScope) map[string]bool {
	t.Helper()
	rows, err := e.raw.Query(`SELECT k.key, k.kind, k.source FROM posting p JOIN evidence_key k ON k.id = p.key_id WHERE p.sample_id = ?`, sampleID)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	out := map[string]bool{}
	for rows.Next() {
		var k, src string
		var kind int
		if err := rows.Scan(&k, &kind, &src); err != nil {
			t.Fatal(err)
		}
		if slices.Contains(scope.Kinds, evidence.Kind(kind)) && (len(scope.Sources) == 0 || slices.Contains(scope.Sources, src)) {
			out[k] = true
		}
	}
	return out
}

func mapsEqual(a, b map[string]bool) bool {
	if len(a) != len(b) {
		return false
	}
	for k := range a {
		if !b[k] {
			return false
		}
	}
	return true
}

func TestAnalyzePostsAndResumes(t *testing.T) {
	e := setup(t)
	e.writeRules(t, markerRule("SB_Alpha", "alpha"), markerRule("SB_Bravo", "bravo"))
	o := e.opts(t)
	st := e.run(t, o)
	samples := e.count(t, `SELECT count(*) FROM sample`)
	if !st.Finished || st.Samples != samples || st.Analyzed != samples || st.UpToDate != 0 {
		t.Fatalf("stats %+v, want %d samples analyzed", st, samples)
	}
	if r := st.Runs[SlotYara]; r.OK != samples || r.Errors != 0 {
		t.Errorf("yara-x runs %+v", r)
	}
	// Every format in the synthetic corpora has a native parser
	// (the documents and containers, and sb.raw for what no
	// format claims), so the features adapter runs on every sample.
	if r := st.Runs["features"]; r.Unsupported != 0 || r.Errors != 0 || r.OK != samples {
		t.Errorf("features runs %+v", r)
	}
	if st.Rules == nil || !st.Rules.Indexed || st.Rules.Added != 2 {
		t.Errorf("rules %+v", st.Rules)
	}
	if n := e.count(t, `SELECT count(*) FROM generation WHERE gen = ? AND reason = 'analyze' AND finished IS NOT NULL`, st.Gen); n != 1 {
		t.Errorf("generation %d not finished", st.Gen)
	}
	e.checkPostings(t, o)

	p := e.prevalence(t, yk("SB_Alpha"), yk("SB_Bravo"))
	for rule, fam := range map[string]string{"SB_Alpha": "alpha", "SB_Bravo": "bravo"} {
		mal, good := e.want(t, "sbgen/"+fam+"/marker")
		got := p[yk(rule)]
		if got.MalFiles != mal || got.GoodFiles != good || got.Stale || got.Gen != st.Gen {
			t.Errorf("%s: %+v, want %dm %dg gen %d", rule, got, mal, good, st.Gen)
		}
	}
	if mal, good := e.want(t, "sbgen/alpha/marker"); mal != 9 || good != 2 {
		t.Fatalf("fixture changed: alpha marker in %d mal and %d good samples", mal, good)
	}

	// Rerun: nothing to do.
	st2 := e.run(t, o)
	if st2.Analyzed != 0 || st2.UpToDate != samples || !st2.Finished {
		t.Errorf("rerun: %+v", st2)
	}
}

func TestAnalyzeInterruptedResumes(t *testing.T) {
	e := setup(t)
	e.writeRules(t, markerRule("SB_Alpha", "alpha"))
	o := e.opts(t)
	o.BatchSize, o.Workers = 5, 2
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var tick atomic.Int64 // a clock that moves, so the rate is defined
	o.Now = func() time.Time { return now.Add(time.Duration(tick.Add(1)) * time.Second) }
	var rates []float64
	o.Progress = func(s Stats) {
		rates = append(rates, s.Rate())
		if s.Analyzed >= 10 {
			cancel()
		}
	}
	st, err := Run(ctx, e.db, e.paths, o)
	// Progress snapshots carry the elapsed time, so the CLI's "… N
	// analyzed (R/s)" line is not stuck at 0/s (found at the M1 gate).
	if len(rates) == 0 || slices.Contains(rates, 0) {
		t.Errorf("progress rates %v, want every one > 0", rates)
	}
	if !errors.Is(err, ErrInterrupted) || st.Finished {
		t.Fatalf("err %v, stats %+v", err, st)
	}
	if st.Analyzed < 10 || st.Analyzed >= st.Samples {
		t.Fatalf("interrupted after %d of %d", st.Analyzed, st.Samples)
	}
	if n := e.count(t, `SELECT count(*) FROM dirty_key`); n == 0 {
		t.Error("committed batches left nothing queued")
	}
	if n := e.count(t, `SELECT count(*) FROM generation WHERE gen = ? AND finished IS NULL`, st.Gen); n != 1 {
		t.Error("generation closed by an interrupted pass")
	}
	// The rule is not indexed yet, so its badge is stale.
	if p := e.prevalence(t, yk("SB_Alpha"))[yk("SB_Alpha")]; !p.Stale {
		t.Errorf("interrupted: %+v, want stale", p)
	}

	o.Progress = nil
	st2 := e.run(t, o)
	if !st2.Resumed || st2.Gen != st.Gen || st2.UpToDate != st.Analyzed || st2.Analyzed != st.Samples-st.Analyzed {
		t.Errorf("resume: %+v after %d", st2, st.Analyzed)
	}
	e.checkPostings(t, o)
	mal, good := e.want(t, "sbgen/alpha/marker")
	if p := e.prevalence(t, yk("SB_Alpha"))[yk("SB_Alpha")]; p.MalFiles != mal || p.GoodFiles != good || p.Stale {
		t.Errorf("resumed: %+v", p)
	}
}

func TestReindexChangedAddedDeleted(t *testing.T) {
	e := setup(t)
	e.writeRules(t, markerRule("SB_Alpha", "alpha"), markerRule("SB_Bravo", "bravo"), markerRule("SB_Charlie", "charlie"))
	o := e.opts(t)
	first := e.run(t, o)
	bravoBefore := e.prevalence(t, yk("SB_Bravo"))[yk("SB_Bravo")]

	// Edit Alpha to match delta, add Echo, delete Charlie; Bravo unchanged.
	e.writeRules(t, markerRule("SB_Alpha", "delta"), markerRule("SB_Bravo", "bravo"), markerRule("SB_Echo", "echo"))
	if _, err := rulesets.CompileAndSync(context.Background(), e.db, e.paths.Rulesets, e.paths.Compiled); err != nil {
		t.Fatal(err)
	}
	p := e.prevalence(t, yk("SB_Alpha"), yk("SB_Bravo"), yk("SB_Charlie"), yk("SB_Echo"))
	if !p[yk("SB_Alpha")].Stale || !p[yk("SB_Charlie")].Stale || p[yk("SB_Bravo")].Stale {
		t.Errorf("before reindex: %+v", p)
	}
	if echo, ok := p[yk("SB_Echo")]; !ok || !echo.Stale || echo.MalFiles != 0 {
		t.Errorf("added rule before reindex: %+v %v", echo, ok)
	}

	ro := e.opts(t, SlotYara)
	ro.Reindex = true
	st := e.run(t, ro)
	if st.Rules.Changed != 0 || st.Rules.Unindexed != 2 || st.Rules.DroppedKeys != 1 || st.Rules.DroppedPostings == 0 || !st.Rules.Indexed {
		t.Errorf("rules %+v", st.Rules)
	}
	if st.Analyzed != first.Samples || st.Runs[SlotYara].Unposted == 0 || st.Runs[SlotYara].Posted == 0 {
		t.Errorf("reindex stats %+v", st)
	}
	if st.Runs["features"] != nil {
		t.Error("reindex ran features")
	}
	p = e.prevalence(t, yk("SB_Alpha"), yk("SB_Bravo"), yk("SB_Charlie"), yk("SB_Echo"))
	for rule, fam := range map[string]string{"SB_Alpha": "delta", "SB_Echo": "echo"} {
		mal, good := e.want(t, "sbgen/"+fam+"/marker")
		if got := p[yk(rule)]; got.MalFiles != mal || got.GoodFiles != good || got.Stale || got.Gen != st.Gen {
			t.Errorf("%s: %+v, want %dm %dg", rule, got, mal, good)
		}
	}
	if _, ok := p[yk("SB_Charlie")]; ok {
		t.Error("deleted rule still has prevalence")
	}
	// Unchanged rule: same counts, prevalence not recomputed (its gen stays).
	if got := p[yk("SB_Bravo")]; !reflect.DeepEqual(got, bravoBefore) {
		t.Errorf("unchanged rule: %+v, was %+v", got, bravoBefore)
	}
	if n := e.count(t, `SELECT count(*) FROM evidence_key WHERE key = ?`, yk("SB_Charlie")); n != 0 {
		t.Error("deleted rule's key kept")
	}
	e.checkPostings(t, e.opts(t))
}

func TestReindexDeletionOnlyRelabels(t *testing.T) {
	e := setup(t)
	e.writeRules(t, markerRule("SB_Alpha", "alpha"), markerRule("SB_Charlie", "charlie"))
	o := e.opts(t)
	first := e.run(t, o)
	e.writeRules(t, markerRule("SB_Alpha", "alpha"))
	ro := e.opts(t, SlotYara)
	ro.Reindex = true
	st := e.run(t, ro)
	if st.Analyzed != 0 || st.Rules.Relabeled != first.Samples || st.Rules.DroppedKeys != 1 || !st.Rules.Indexed {
		t.Errorf("deletion-only reindex rescanned: %+v rules %+v", st, st.Rules)
	}
	// A whitespace edit changes the compiled hash but no source hash.
	e.writeRules(t, "// comment\n"+markerRule("SB_Alpha", "alpha"))
	st = e.run(t, ro)
	if st.Analyzed != 0 || st.Rules.Relabeled != first.Samples {
		t.Errorf("layout edit rescanned: %+v rules %+v", st, st.Rules)
	}
	// analyze agrees nothing is left to do.
	if st := e.run(t, o); st.Analyzed != 0 {
		t.Errorf("analyze after relabel ran %d samples", st.Analyzed)
	}
	e.checkPostings(t, o)
}

// A reindex limited to analyzed samples leaves new samples to analyze, and
// a corpus-limited analyze keeps the rule stale while another corpus's runs
// are outdated.
func TestReindexScopeAndCorpusLimit(t *testing.T) {
	e := setup(t)
	e.writeRules(t, markerRule("SB_Alpha", "alpha"))
	o := e.opts(t)
	o.Corpus = "malware"
	st := e.run(t, o)
	mal := e.count(t, `SELECT count(*) FROM corpus_member cm JOIN corpus c ON c.id = cm.corpus_id WHERE c.name = 'malware'`)
	if st.Samples != mal || !st.Rules.Indexed {
		t.Fatalf("malware pass: %+v", st)
	}
	e.writeRules(t, markerRule("SB_Alpha", "bravo"))
	// Only malware samples have runs (the goodware copies of malware are the
	// same samples), so a malware pass leaves nothing outdated.
	st = e.run(t, o)
	if !st.Rules.Indexed || st.Rules.Outdated != 0 || st.Analyzed != mal {
		t.Errorf("malware pass after an edit: %+v rules %+v", st, st.Rules)
	}
	ro := e.opts(t, SlotYara)
	ro.Reindex = true
	st = e.run(t, ro)
	if st.Samples != mal {
		t.Errorf("reindex looked at %d samples, want the %d analyzed", st.Samples, mal)
	}
	all := e.count(t, `SELECT count(*) FROM sample`)
	o.Corpus = ""
	st = e.run(t, o)
	if st.Analyzed != all-mal {
		t.Errorf("analyze after reindex ran %d, want %d", st.Analyzed, all-mal)
	}
	e.checkPostings(t, o)
}

func TestCorpusLimitedPassLeavesRuleStale(t *testing.T) {
	e := setup(t)
	e.writeRules(t, markerRule("SB_Alpha", "alpha"))
	o := e.opts(t)
	e.run(t, o)
	e.writeRules(t, markerRule("SB_Alpha", "bravo"))
	o.Corpus = "goodware"
	st := e.run(t, o)
	if st.Rules.Indexed || st.Rules.Outdated == 0 {
		t.Errorf("goodware-only pass indexed the rule: %+v", st.Rules)
	}
	if p := e.prevalence(t, yk("SB_Alpha"))[yk("SB_Alpha")]; !p.Stale {
		t.Errorf("%+v, want stale while malware runs are outdated", p)
	}
	o.Corpus = "malware"
	st = e.run(t, o)
	if !st.Rules.Indexed || st.Rules.Outdated != 0 {
		t.Errorf("malware pass: %+v", st.Rules)
	}
	mal, good := e.want(t, "sbgen/bravo/marker")
	if p := e.prevalence(t, yk("SB_Alpha"))[yk("SB_Alpha")]; p.Stale || p.MalFiles != mal || p.GoodFiles != good {
		t.Errorf("%+v, want %dm %dg fresh", p, mal, good)
	}
	e.checkPostings(t, e.opts(t))
}

// fakeEngine fails on samples whose sha256 starts with an even byte. Its
// Run is called from every analyze worker, so calls is atomic.
type fakeEngine struct{ calls atomic.Int64 }

func (*fakeEngine) Info() engine.Info { return engine.Info{Slot: "fake", Name: "fake", Version: "1"} }
func (*fakeEngine) Config() string    { return "" }
func (f *fakeEngine) Run(_ context.Context, buf *evidence.Buffer, _ engine.Hints, emit engine.Emit) error {
	f.calls.Add(1)
	if buf.ID[0]%2 == 0 {
		return errors.New("fake failure")
	}
	k, _ := evidence.FeatureKey("fake.size", "x")
	return emit(engine.Batch{Evidence: []evidence.Evidence{evidence.New(k, "fake", "x")}})
}

func TestErrorsRetriedOnlyOnRequest(t *testing.T) {
	e := setup(t)
	f := &fakeEngine{}
	o := Options{Engines: []Spec{{Engine: f, Scope: index.PostingScope{Kinds: []evidence.Kind{evidence.KindFeature}}}}, Now: func() time.Time { return now }}
	st := e.run(t, o)
	r := st.Runs["fake"]
	if r.Errors == 0 || r.OK == 0 || st.Rules != nil {
		t.Fatalf("runs %+v", r)
	}
	p := e.prevalence(t, "feature:fake.size=x")["feature:fake.size=x"]
	if p.MalFiles+p.GoodFiles == 0 {
		t.Errorf("%+v", p)
	}
	f.calls.Store(0)
	if st := e.run(t, o); st.Analyzed != 0 || f.calls.Load() != 0 {
		t.Errorf("errors retried without --retry-errors: %+v", st)
	}
	o.RetryErrors = true
	if st := e.run(t, o); st.Analyzed != r.Errors {
		t.Errorf("retried %d, want %d", st.Analyzed, r.Errors)
	}
}

func TestEnginesRefuseStringsAndCapa(t *testing.T) {
	for _, n := range []string{"strings", "floss", "capa", "bogus"} {
		if _, err := Engines([]string{n}, nil, nil); err == nil {
			t.Errorf("%s accepted", n)
		}
	}
	specs, err := Engines(nil, nil, nil)
	if err != nil || len(specs) != 2 {
		t.Fatalf("%v %v", specs, err)
	}
	if _, err := Run(context.Background(), nil, config.Paths{}, Options{Engines: []Spec{{Engine: &fakeEngine{}, Scope: index.PostingScope{Kinds: []evidence.Kind{evidence.KindString}}}}}); err == nil {
		t.Error("string scope accepted")
	}
}

// The removal pass: a deleted and a changed malware file lose their
// memberships at the next ingest, their only-copy samples go with their
// postings and store files, and prevalence is recomputed.
func TestIngestRemovalPass(t *testing.T) {
	e := setup(t)
	e.writeRules(t, markerRule("SB_Bravo", "bravo"))
	o := e.opts(t)
	e.run(t, o)
	before := e.prevalence(t, yk("SB_Bravo"))[yk("SB_Bravo")]

	var bravo []gen.CorpusFile
	for _, f := range e.m.Files {
		if f.Strain == "bravo" {
			bravo = append(bravo, f)
		}
	}
	gone, changed := bravo[0], bravo[1]
	if err := os.Remove(filepath.Join(e.m.Dir, gone.Path)); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(e.m.Dir, changed.Path), []byte("no longer a bravo sample"), 0o600); err != nil {
		t.Fatal(err)
	}
	st, err := corpus.Ingest(context.Background(), e.db, e.paths, "malware", corpus.Options{Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	if st.Deleted != 1 || st.Pruned.Paths != 1 || st.Pruned.Members != 2 || st.Pruned.Orphans != 2 || st.StoreDeleted != 2 || st.New != 1 {
		t.Fatalf("ingest %+v pruned %+v", st, st.Pruned)
	}
	for _, f := range []gen.CorpusFile{gone, changed} {
		id, _ := evidence.ParseBufferID(f.SHA256)
		if n := e.count(t, `SELECT count(*) FROM sample WHERE sha256 = ?`, id[:]); n != 0 {
			t.Errorf("%s still registered", f.Path)
		}
		store, _ := corpus.OpenStore(e.paths.Store)
		if store.Has(id) {
			t.Errorf("%s still stored", f.Path)
		}
	}
	after := e.prevalence(t, yk("SB_Bravo"))[yk("SB_Bravo")]
	if after.MalFiles != before.MalFiles-2 || after.Gen != st.Gen {
		t.Errorf("prevalence %+v, was %+v", after, before)
	}
	if n := e.count(t, `SELECT count(*) FROM posting p WHERE NOT EXISTS (SELECT 1 FROM sample s WHERE s.id = p.sample_id)`); n != 0 {
		t.Errorf("%d postings of deleted samples", n)
	}
	// The changed file is a new sample awaiting analyze.
	if st := e.run(t, o); st.Analyzed != 1 {
		t.Errorf("analyze after ingest ran %d samples, want the changed file", st.Analyzed)
	}
	e.checkPostings(t, o)
}

// plugEngine is a stand-in for an engine plugin's adapter: it emits one
// key in its namespace per sample, and a second one while extra is set.
type plugEngine struct {
	cfg   string
	extra bool
}

func (*plugEngine) Info() engine.Info {
	return engine.Info{Slot: "plugin.px", Name: "px", Version: "1"}
}
func (p *plugEngine) Config() string { return p.cfg }
func (p *plugEngine) Run(_ context.Context, _ *evidence.Buffer, _ engine.Hints, emit engine.Emit) error {
	k, _ := evidence.FeatureKey("plugin.px.seen", "1")
	evs := []evidence.Evidence{evidence.New(k, "plugin.px", "1")}
	if p.extra {
		k2, _ := evidence.FeatureKey("plugin.px.extra", "1")
		evs = append(evs, evidence.New(k2, "plugin.px", "1"))
	}
	return emit(engine.Batch{Evidence: evs})
}

// TestPluginScope: an engine plugin's pass posts its keys and a features
// pass leaves them alone, in either order; the plugin's own next pass
// drops the keys it no longer reports, and no feature key of another
// engine; and a plugin is never part of a pass that does not name it.
func TestPluginScope(t *testing.T) {
	e := setup(t)
	now := func() time.Time { return now }
	const seen, extra = "feature:plugin.px.seen=1", "feature:plugin.px.extra=1"
	p := &plugEngine{cfg: "a", extra: true}
	spec, err := PluginSpec(p, "feature:plugin.px.")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := PluginSpec(p, "feature:pe."); err == nil {
		t.Error("a spec over another engine's keys")
	}
	if specs, _ := Engines(nil, e.rs, nil); len(specs) != 2 {
		t.Errorf("the default pass has %d engines", len(specs))
	}
	if _, err := Engines([]string{"plugin.px"}, e.rs, nil); err == nil {
		t.Error("Engines built a plugin")
	}
	st := e.run(t, Options{Engines: []Spec{spec}, Now: now})
	total := st.Samples
	if r := st.Runs["plugin.px"]; total == 0 || r.OK != total || r.Posted != 2*total {
		t.Fatalf("the plugin's pass: %+v of %d", r, total)
	}
	count := func(key string) int {
		pv := e.prevalence(t, key)[key]
		return pv.MalFiles + pv.GoodFiles
	}
	// A sample in both corpora counts once in each, so the count that
	// stands for "every sample" is what this first pass gives.
	all := count(seen)
	if all < total || count(extra) != all {
		t.Fatalf("posted %d and %d of %d", count(seen), count(extra), total)
	}

	// The features pass owns every other feature key and none of these.
	fst := e.run(t, e.opts(t, "features"))
	if fst.Runs["features"].OK == 0 || fst.Runs["features"].Unposted != 0 {
		t.Fatalf("the features pass: %+v", fst.Runs["features"])
	}
	if count(seen) != all || count(extra) != all {
		t.Errorf("after the features pass: %d and %d of %d", count(seen), count(extra), all)
	}
	nfeat := e.count(t, `SELECT count(*) FROM posting p JOIN evidence_key k ON k.id = p.key_id WHERE k.key NOT LIKE 'feature:plugin.%'`)
	if nfeat == 0 {
		t.Fatal("the features pass posted nothing")
	}

	// The plugin was built again and reports less: its own key goes, and
	// nothing of the features'.
	p.cfg, p.extra = "b", false
	st = e.run(t, Options{Engines: []Spec{spec}, Now: now})
	if r := st.Runs["plugin.px"]; r.OK != total || r.Unposted != total || r.Posted != 0 {
		t.Errorf("the plugin's second pass: %+v", r)
	}
	if count(seen) != all || count(extra) != 0 {
		t.Errorf("after the second pass: %d and %d", count(seen), count(extra))
	}
	if n := e.count(t, `SELECT count(*) FROM posting p JOIN evidence_key k ON k.id = p.key_id WHERE k.key NOT LIKE 'feature:plugin.%'`); n != nfeat {
		t.Errorf("the plugin's pass changed the other postings: %d, were %d", n, nfeat)
	}
}
