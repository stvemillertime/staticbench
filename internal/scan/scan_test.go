package scan

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"

	"staticbench/internal/buffer"
	"staticbench/internal/config"
	"staticbench/internal/corpus"
	"staticbench/internal/evidence"
	"staticbench/internal/format"
	"staticbench/internal/index"
	"staticbench/internal/rulesets"
	"staticbench/testdata/gen"
)

var now = time.Date(2026, 11, 13, 12, 0, 0, 0, time.UTC)

func hermetic(t *testing.T) {
	t.Helper()
	empty := filepath.Join(t.TempDir(), "gitconfig")
	if err := os.WriteFile(empty, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GIT_CONFIG_GLOBAL", empty)
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	t.Setenv(config.EnvHome, t.TempDir())
}

// compile compiles src as the drafts set of a fresh rulesets dir.
func compile(t *testing.T, src string) *rulesets.Compiled {
	t.Helper()
	dir := t.TempDir()
	prod := filepath.Join(dir, rulesets.ProdName)
	if err := os.MkdirAll(filepath.Join(prod, "_global"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(prod, rulesets.PreludeRel), []byte(rulesets.DefaultPrelude), 0o600); err != nil {
		t.Fatal(err)
	}
	drafts := filepath.Join(dir, rulesets.DraftsName)
	if err := os.MkdirAll(drafts, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(drafts, "t.yar"), []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	set, err := rulesets.SetFor(dir, rulesets.DraftsName)
	if err != nil {
		t.Fatal(err)
	}
	s, err := rulesets.Load(set, filepath.Join(prod, rulesets.PreludeRel))
	if err != nil {
		t.Fatal(err)
	}
	c, err := rulesets.Compile(s, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func ruleSet(t *testing.T, src string, po rulesets.PoolOptions) *RuleSet {
	t.Helper()
	rs := FromCompiled(compile(t, src), po)
	t.Cleanup(rs.Pool.Close)
	return rs
}

// --- a hand-built store, no index ---

type file struct {
	data       []byte
	mal, good  bool
	notStored  bool
	formatHint string // overrides format.Sniff
}

func store(t *testing.T, files []file) (*corpus.Store, []index.ScanTarget) {
	t.Helper()
	st, err := corpus.OpenStore(filepath.Join(t.TempDir(), "store"))
	if err != nil {
		t.Fatal(err)
	}
	tmp := t.TempDir()
	var ts []index.ScanTarget
	for i, f := range files {
		sha := evidence.BufferID(sha256.Sum256(f.data))
		if !f.notStored {
			p := filepath.Join(tmp, sha.String())
			if err := os.WriteFile(p, f.data, 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := st.Put(p, f.data, sha); err != nil {
				t.Fatal(err)
			}
		}
		fm := format.Sniff(f.data).Format
		if f.formatHint != "" {
			fm = f.formatHint
		}
		ts = append(ts, index.ScanTarget{ID: int64(i + 1), SHA256: sha, Size: int64(len(f.data)), Format: fm,
			Mal: f.mal, Good: f.good})
	}
	return st, ts
}

func blob(s string) []byte { return append(gen.Random(300, uint64(len(s))), s...) }

type recorder struct {
	mu   sync.Mutex
	msgs []tea.Msg
}

func (r *recorder) publish(m tea.Msg) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.msgs = append(r.msgs, m)
}

func TestRunMalwareFirst(t *testing.T) {
	files := []file{
		{data: blob("good one MARK"), good: true},
		{data: blob("mal a MARK"), mal: true},
		{data: blob("other MARK")}, // references corpus
		{data: blob("both MARK"), mal: true, good: true},
		{data: blob("mal b MARK OTHER"), mal: true},
		{data: blob("nothing"), mal: true},
		{data: blob("gone MARK"), good: true, notStored: true},
	}
	st, ts := store(t, files)
	rs := ruleSet(t, `rule Mark { strings: $m = "MARK" condition: $m }
rule Other { strings: $o = "OTHER" $x = "never" condition: any of them }
private rule P { condition: true }`, rulesets.PoolOptions{})
	if !slices.Equal(rs.Rules, []string{"Mark", "Other"}) {
		t.Fatalf("public rules %v", rs.Rules)
	}
	plan := NewPlan(ts, rs.Guard)
	var order []int64
	for _, tg := range plan.Targets {
		order = append(order, tg.ID)
	}
	if !slices.Equal(order, []int64{2, 4, 5, 6, 1, 7, 3}) {
		t.Fatalf("plan order %v", order)
	}
	var rec recorder
	res, err := Run(context.Background(), rs, plan, Options{Store: st, Workers: 3}, rec.publish)
	if err != nil {
		t.Fatal(err)
	}
	mark := res.Rule("Mark")
	if !slices.Equal(mark.Mal, []int64{2, 4, 5}) || !slices.Equal(mark.Good, []int64{1, 4}) || !slices.Equal(mark.Other, []int64{3}) {
		t.Fatalf("Mark %+v", mark)
	}
	if mark.Patterns["$m"] != 5 {
		t.Fatalf("Mark patterns %+v", mark)
	}
	if other := res.Rule("Other"); !slices.Equal(other.Mal, []int64{5}) || other.Patterns["$o"] != 1 || other.Patterns["$x"] != 0 {
		t.Fatalf("Other %+v", other)
	}
	mal, good, oth := res.Phases[PhaseMal], res.Phases[PhaseGood], res.Phases[PhaseOther]
	if mal.Planned != 4 || mal.Scanned != 4 || mal.Matched != 3 || good.Scanned != 1 || good.Missing != 1 || oth.Matched != 1 {
		t.Fatalf("phases %+v", res.Phases)
	}
	if len(res.Errors) != 1 || res.Errors[0].SampleID != 7 || res.Stopped != Completed {
		t.Fatalf("errors %+v stopped %q", res.Errors, res.Stopped)
	}
	var hitOrder []int64
	for _, h := range res.Hits {
		hitOrder = append(hitOrder, h.Target.ID)
	}
	if !slices.Equal(hitOrder, []int64{2, 4, 5, 1, 3}) {
		t.Fatalf("hits %v", hitOrder)
	}
	// Every hit is published exactly once, then Done.
	seen := map[int64]int{}
	for i, m := range rec.msgs {
		switch m := m.(type) {
		case Progress:
			for _, h := range m.New {
				seen[h.Target.ID]++
			}
		case Done:
			if i != len(rec.msgs)-1 || m.Result != res || m.Err != nil {
				t.Fatalf("Done %d of %d: %+v", i, len(rec.msgs), m)
			}
		}
	}
	if len(seen) != 5 || seen[2] != 1 || seen[3] != 1 {
		t.Fatalf("published hits %v", seen)
	}
}

func TestGuardsSkipAndCheck(t *testing.T) {
	pe := gen.PE(gen.Section(".data", []byte("PEMARK")))
	elf := gen.ELF(gen.Section(".data", []byte("PEMARK")))
	// A PE truncated inside its COFF header: format.Sniff says unknown,
	// is_pe still matches.
	lfanew := int(pe[0x3c]) | int(pe[0x3d])<<8
	trunc := append(slices.Clone(pe[:lfanew+8]), "PEMARK"...)
	if format.Sniff(trunc).Format != format.Unknown {
		t.Fatal("truncated PE sniffs as a format")
	}
	files := []file{
		{data: pe, mal: true},
		{data: elf, mal: true},
		{data: trunc, mal: true},
		{data: blob("PEMARK"), mal: true}, // unknown, not a PE
		{data: gen.Pad(5000), good: true}, // unknown, too large
	}
	st, ts := store(t, files)
	src := `rule R { strings: $m = "PEMARK" condition: is_pe and $m and filesize < 4KB }`
	guarded := ruleSet(t, src, rulesets.PoolOptions{})
	plan := NewPlan(ts, guarded.Guard)
	if plan.GuardSkipped[PhaseMal] != 1 || plan.GuardSkipped[PhaseGood] != 1 || plan.Planned[PhaseMal] != 3 {
		t.Fatalf("plan %+v (guard %s)", plan, guarded.Guard)
	}
	res, err := Run(context.Background(), guarded, plan, Options{Store: st}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(res.Rule("R").Mal, []int64{1, 3}) || res.Phases[PhaseMal].DataSkipped != 1 || res.Phases[PhaseMal].Scanned != 2 {
		t.Fatalf("guarded %+v %+v", res.Rule("R"), res.Phases[PhaseMal])
	}
	// The same rule with guards off scans everything and matches the same.
	open := ruleSet(t, src, rulesets.PoolOptions{})
	res2, err := Run(context.Background(), open, NewPlan(ts, rulesets.AnyFile()), Options{Store: st}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(res2.Rule("R").Mal, res.Rule("R").Mal) || res2.Phases[PhaseMal].Scanned != 4 {
		t.Fatalf("unguarded %+v %+v", res2.Rule("R"), res2.Phases)
	}
}

func TestStopAfterGood(t *testing.T) {
	var files []file
	files = append(files, file{data: blob("m X "), mal: true})
	for i := range 40 {
		files = append(files, file{data: blob("g X " + strings.Repeat("y", i)), good: true})
	}
	st, ts := store(t, files)
	rs := ruleSet(t, `rule X { strings: $x = " X " condition: $x }`, rulesets.PoolOptions{})
	res, err := Run(context.Background(), rs, NewPlan(ts, rs.Guard), Options{Store: st, Workers: 1, StopAfterGood: 3}, nil)
	if err != nil {
		t.Fatal(err)
	}
	// Files already handed to a worker when the limit is reached finish,
	// so up to Workers-1 more goodware files are scanned.
	g := res.Phases[PhaseGood]
	if res.Stopped != StopGoodLimit || len(res.Rule("X").Good) < 3 || g.Scanned != 3 || g.Done != 40 || len(res.Rule("X").Mal) != 1 {
		t.Fatalf("stopped %q good %+v rule %+v", res.Stopped, g, res.Rule("X"))
	}
}

// StopRules: only the named rules hold the stop back; NoHits keeps
// Result.Hits empty while Progress still carries them; Open reads bytes
// that are not in the store.
func TestStopRulesNoHitsOpen(t *testing.T) {
	var files []file
	files = append(files, file{data: blob("m X Y"), mal: true})
	for i := range 20 {
		files = append(files, file{data: blob("g X " + strings.Repeat("z", i)), good: true})
	}
	files = append(files, file{data: blob("only in memory X "), mal: true, notStored: true})
	st, ts := store(t, files)
	rs := ruleSet(t, `rule X { strings: $x = " X " condition: $x }
rule Y { strings: $y = "Y" condition: $y }`, rulesets.PoolOptions{})
	mem := files[len(files)-1].data
	open := func(tg Target) ([]byte, func() error, error) {
		if tg.SHA256 == ts[len(ts)-1].SHA256 {
			return mem, func() error { return nil }, nil
		}
		return buffer.Map(st.Path(tg.SHA256))
	}
	rec := &recorder{}
	res, err := Run(context.Background(), rs, NewPlan(ts, rs.Guard), Options{Store: st, Workers: 1, StopAfterGood: 2, StopRules: []string{"X"}, NoHits: true, Open: open}, rec.publish)
	if err != nil {
		t.Fatal(err)
	}
	// Y never matches goodware, but only X counts toward the stop.
	if res.Stopped != StopGoodLimit || res.Phases[PhaseGood].Scanned != 2 || len(res.Hits) != 0 || len(res.Rule("X").Mal) != 2 || res.Phases[PhaseMal].Missing != 0 {
		t.Fatalf("stopped %q phases %+v hits %d rule %+v", res.Stopped, res.Phases, len(res.Hits), res.Rule("X"))
	}
	n := 0
	for _, m := range rec.msgs {
		if p, ok := m.(Progress); ok {
			n += len(p.New)
		}
	}
	if n != 4 { // 2 malware, 2 goodware
		t.Fatalf("%d hits in progress", n)
	}
	if _, err := Run(context.Background(), rs, NewPlan(ts, rs.Guard), Options{Open: open}, nil); err != nil {
		t.Fatalf("Open without a store: %v", err)
	}
}

func TestCancelAndThrottle(t *testing.T) {
	var files []file
	for i := range 30 {
		files = append(files, file{data: blob("Z" + strings.Repeat("z", i)), mal: true})
	}
	st, ts := store(t, files)
	rs := ruleSet(t, `rule Z { strings: $z = "Z" condition: $z }`, rulesets.PoolOptions{})
	th := &Throttle{}
	th.Pause()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	var res *Result
	var err error
	go func() {
		defer close(done)
		res, err = Run(ctx, rs, NewPlan(ts, rs.Guard), Options{Store: st, Workers: 2, Throttle: th}, nil)
	}()
	select {
	case <-done:
		t.Fatal("a paused scan finished")
	case <-time.After(100 * time.Millisecond):
	}
	if !th.Paused() {
		t.Fatal("not paused")
	}
	th.Resume()
	<-done
	if err != nil || res.Phases[PhaseMal].Scanned != 30 {
		t.Fatalf("resumed: %v %+v", err, res.Phases[PhaseMal])
	}
	th.Pause()
	done = make(chan struct{})
	go func() {
		defer close(done)
		res, err = Run(ctx, rs, NewPlan(ts, rs.Guard), Options{Store: st, Workers: 2, Throttle: th}, nil)
	}()
	time.Sleep(20 * time.Millisecond)
	cancel()
	<-done
	if !errors.Is(err, context.Canceled) || res.Stopped != StopCancelled || res.Phases[PhaseMal].Scanned != 0 {
		t.Fatalf("cancelled: %v %q %+v", err, res.Stopped, res.Phases[PhaseMal])
	}
	var nilT *Throttle
	if nilT.Paused() || nilT.wait(context.Background()) != nil {
		t.Fatal("nil throttle")
	}
}

func TestKeepOffsetsAndFastScan(t *testing.T) {
	data := bytes.Repeat([]byte("AAAA-"), 100)
	st, ts := store(t, []file{{data: data, mal: true}})
	full := ruleSet(t, `rule A { strings: $a = "AAAA" condition: $a }`, rulesets.PoolOptions{})
	res, err := Run(context.Background(), full, NewPlan(ts, full.Guard), Options{Store: st, KeepOffsets: 4}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if n := len(res.Hits[0].Matches[0].Patterns[0].Matches); n != 4 {
		t.Fatalf("kept %d offsets", n)
	}
	fast := ruleSet(t, `rule A { strings: $a = "AAAA" condition: $a }`, rulesets.PoolOptions{FastScan: true})
	res, err = Run(context.Background(), fast, NewPlan(ts, fast.Guard), Options{Store: st, KeepOffsets: 1000}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Rule("A").Mal) != 1 {
		t.Fatalf("fast scan lost the match: %+v", res.Rule("A"))
	}
	t.Logf("fast scan kept %d matches of 100", len(res.Hits[0].Matches[0].Patterns[0].Matches))
}

// --- against a synthetic corpus ingested into index.db ---

func TestPlanCorporaAgainstIndex(t *testing.T) {
	hermetic(t)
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
	defer func() { _ = db.Close() }()
	m, err := gen.Corpus(filepath.Join(t.TempDir(), "corpus"), 1)
	if err != nil {
		t.Fatal(err)
	}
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
	st, err := corpus.OpenStore(paths.Store)
	if err != nil {
		t.Fatal(err)
	}
	before := fileSum(t, paths.Index)

	var b strings.Builder
	for _, f := range m.Strains {
		b.WriteString("rule M_" + f + ` { strings: $m = "sbgen/` + f + `/marker" condition: $m }` + "\n")
	}
	rs := ruleSet(t, b.String(), rulesets.PoolOptions{})
	plan, err := PlanCorpora(ctx, db, rs.Guard, PlanOptions{})
	if err != nil {
		t.Fatal(err)
	}
	res, err := Run(ctx, rs, plan, Options{Store: st}, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range m.Strains {
		wantMal, wantGood := recount(t, m, "sbgen/"+f+"/marker")
		rr := res.Rule("M_" + f)
		if len(rr.Mal) != wantMal || len(rr.Good) != wantGood || wantMal == 0 {
			t.Errorf("%s: %d mal / %d good, want %d / %d", f, len(rr.Mal), len(rr.Good), wantMal, wantGood)
		}
	}
	// Malware first: every malware target precedes every goodware-only one.
	seenGood := false
	for _, tg := range plan.Targets {
		if tg.Phase == PhaseGood {
			seenGood = true
		} else if seenGood && tg.Phase == PhaseMal {
			t.Fatal("malware after goodware")
		}
	}
	// A format filter and one corpus.
	pePlan, err := PlanCorpora(ctx, db, rulesets.AnyFile(), PlanOptions{Corpora: []string{"malware"}, Formats: []string{"elf"}})
	if err != nil {
		t.Fatal(err)
	}
	for _, tg := range pePlan.Targets {
		if tg.Format != "elf" || !tg.Mal {
			t.Fatalf("filtered plan has %+v", tg)
		}
	}
	if len(pePlan.Targets) == 0 || pePlan.Planned[PhaseGood] != 0 {
		t.Fatalf("elf plan %+v", pePlan.Planned)
	}
	if _, err := PlanCorpora(ctx, db, rs.Guard, PlanOptions{Corpora: []string{"nope"}}); err == nil {
		t.Fatal("unknown corpus accepted")
	}
	if after := fileSum(t, paths.Index); after != before {
		t.Fatal("the scan wrote index.db")
	}
}

func recount(t *testing.T, m *gen.Manifest, needle string) (mal, good int) {
	t.Helper()
	ms, gs := map[string]bool{}, map[string]bool{}
	for _, f := range m.Files {
		b, err := os.ReadFile(filepath.Join(m.Dir, filepath.FromSlash(f.Path)))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Contains(b, []byte(needle)) {
			continue
		}
		if f.Corpus == "mal" {
			ms[f.SHA256] = true
		} else {
			gs[f.SHA256] = true
		}
	}
	return len(ms), len(gs)
}

func fileSum(t *testing.T, path string) [32]byte {
	t.Helper()
	h := sha256.New()
	for _, p := range []string{path, path + "-wal"} {
		f, err := os.Open(p)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		_, err = io.Copy(h, f)
		_ = f.Close()
		if err != nil {
			t.Fatal(err)
		}
	}
	var s [32]byte
	h.Sum(s[:0])
	return s
}

// TestTimeoutIsNotANonMatch: a file whose scan hits the
// per-file timeout is counted under Timeouts and listed as a timed-out
// error, not counted as scanned or matched.
func TestTimeoutIsNotANonMatch(t *testing.T) {
	if testing.Short() {
		t.Skip("waits for a 1 s YARA-X timeout")
	}
	files := []file{
		{data: blob("mal MARK"), mal: true},
		{data: gen.Random(64<<10, 7), good: true},
	}
	st, ts := store(t, files)
	// $m settles the malware file at once; the goodware file runs the
	// quadratic loop to the timeout (uint8 is never 0x100).
	rs := ruleSet(t, `rule Slow { strings: $m = "MARK" condition: $m or
  for any i in (0..filesize) : ( for any j in (0..filesize) : ( uint8(i) + uint8(j) == 0x200 ) ) }`,
		rulesets.PoolOptions{Timeout: time.Second})
	res, err := Run(context.Background(), rs, NewPlan(ts, rs.Guard), Options{Store: st, Workers: 2}, nil)
	if err != nil {
		t.Fatal(err)
	}
	mal, good := res.Phases[PhaseMal], res.Phases[PhaseGood]
	if mal.Scanned != 1 || mal.Matched != 1 || good.Timeouts != 1 || good.Scanned != 0 || good.Done != 1 {
		t.Fatalf("phases %+v", res.Phases)
	}
	if len(res.Errors) != 1 || !res.Errors[0].Timeout || res.Errors[0].SampleID != 2 {
		t.Fatalf("errors %+v", res.Errors)
	}
	if got := good.Unscanned(); got != 1 {
		t.Errorf("unscanned %d", got)
	}
}

// TestPhaseElapsed: each phase's time runs from its own first file.
// The goodware phase used to be timed from the scan's
// start, so it was charged the malware phase's time.
func TestPhaseElapsed(t *testing.T) {
	files := []file{
		{data: blob("mal one"), mal: true},
		{data: blob("mal two"), mal: true},
		{data: blob("good one"), good: true},
		{data: blob("good two"), good: true},
	}
	st, ts := store(t, files)
	rs := ruleSet(t, `rule N { strings: $n = "never" condition: $n }`, rulesets.PoolOptions{})
	var mu sync.Mutex
	now := time.Unix(1_000_000, 0)
	clock := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}
	// A malware file costs a minute of the clock, a goodware one a second.
	open := func(tg Target) ([]byte, func() error, error) {
		mu.Lock()
		if tg.Phase == PhaseMal {
			now = now.Add(time.Minute)
		} else {
			now = now.Add(time.Second)
		}
		mu.Unlock()
		return buffer.Map(st.Path(tg.SHA256))
	}
	res, err := Run(context.Background(), rs, NewPlan(ts, rs.Guard), Options{Store: st, Workers: 1, Now: clock, Open: open}, nil)
	if err != nil {
		t.Fatal(err)
	}
	mal, good := res.Phases[PhaseMal], res.Phases[PhaseGood]
	if mal.Scanned != 2 || good.Scanned != 2 {
		t.Fatalf("phases %+v", res.Phases)
	}
	if mal.Start != 0 || mal.Elapsed < 2*time.Minute || mal.Elapsed > 2*time.Minute+2*time.Second {
		t.Errorf("mal: start %v, elapsed %v", mal.Start, mal.Elapsed)
	}
	if good.Start < 2*time.Minute || good.Elapsed < 2*time.Second || good.Elapsed >= time.Minute {
		t.Errorf("good: start %v, elapsed %v (the malware phase's time is not its own)", good.Start, good.Elapsed)
	}
	if good.Start+good.Elapsed > res.Elapsed {
		t.Errorf("good ends at %v, after the scan's %v", good.Start+good.Elapsed, res.Elapsed)
	}
}
