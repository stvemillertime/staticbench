package probe

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"

	"staticbench/internal/cart"
	"staticbench/internal/corpus"
	"staticbench/internal/evidence"
	"staticbench/internal/index"
	"staticbench/internal/rulesets"
	"staticbench/testdata/gen"
)

var now = time.Date(2026, 11, 13, 12, 0, 0, 0, time.UTC)

// --- patterns ---

func TestNewSpecNormalizes(t *testing.T) {
	a := NewSpec("x/F-0001", `"a  b" ascii`)
	b := NewSpec("y/F-0002", "  \"a  b\"\t ascii ")
	if a.Hash != b.Hash || a.Pattern != `$p = "a  b" ascii` {
		t.Fatalf("%q vs %q", a.Pattern, b.Pattern)
	}
	if c := NewSpec("", `"a b" ascii`); c.Hash == a.Hash {
		t.Fatal("spaces inside a literal must count")
	}
	two := NewSpec("", `"x"`, `"y"`)
	if two.Pattern != "$p = \"x\"\n$p2 = \"y\"" {
		t.Fatalf("%q", two.Pattern)
	}
	if !strings.HasPrefix(a.RuleName(), "probe_") || len(a.RuleName()) != 6+16 {
		t.Fatal(a.RuleName())
	}
}

func TestForItem(t *testing.T) {
	str := cart.Item{Kind: cart.KindString, Snippet: `$s1 = "krnl32.dll" ascii`}
	sp, ok := ForItem(str, &evidence.Evidence{Value: "krnl32.dll", Meta: map[string]string{"type": "static"}}, "")
	if !ok || sp.Pattern != `$p = "krnl32.dll" ascii` {
		t.Fatalf("%v %q", ok, sp.Pattern)
	}
	hexIt := cart.Item{Kind: cart.KindHex, Snippet: `$h1 = { 4D 5A 90 00 }`}
	if sp, ok := ForItem(hexIt, nil, ""); !ok || sp.Pattern != `$p = { 4D 5A 90 00 }` {
		t.Fatalf("%q", sp.Pattern)
	}
	// A FLOSS decoded string: xor and base64 of its plaintext.
	floss := cart.Item{Kind: cart.KindString, Snippet: `$s2 = "\\stager.dll" ascii`}
	sp, ok = ForItem(floss, &evidence.Evidence{Value: `\stager.dll`, Meta: map[string]string{"type": "decoded"}}, "")
	want := "$p = \"\\\\stager.dll\" ascii wide xor\n$p2 = \"\\\\stager.dll\" base64 base64wide"
	if !ok || sp.Pattern != want {
		t.Fatalf("%q\nwant %q", sp.Pattern, want)
	}
	// Short FLOSS text: no base64 (YARA-X needs 3 bytes).
	sp, _ = ForItem(floss, &evidence.Evidence{Value: "ab", Meta: map[string]string{"type": "stack"}}, "")
	if strings.Contains(sp.Pattern, "base64") {
		t.Fatal(sp.Pattern)
	}
	for _, it := range []cart.Item{{Kind: cart.KindFeature, Snippet: "pe.imphash() == \"x\""}, {Kind: cart.KindString, Pending: "waiting"}} {
		if _, ok := ForItem(it, nil, ""); ok {
			t.Fatalf("%v got a probe", it.Kind)
		}
	}
	if Probeable(cart.Item{Kind: cart.KindRule, Snippet: "rule x {}"}) || !Probeable(cart.Item{Kind: cart.KindBlob, Span: &evidence.Span{Length: 300}}) {
		t.Fatal("Probeable")
	}
}

func TestWindow(t *testing.T) {
	b := make([]byte, 1000) // zeros, then 100 distinct bytes at 700
	for i := range 100 {
		b[700+i] = byte(i + 1)
	}
	if off := Window(b, 64); off < 700-64+1 || off > 700+100-64 {
		t.Fatalf("window at %d", off)
	}
	if Window(b[:10], 64) != 0 || Window(make([]byte, 500), 64) != 0 {
		t.Fatal("short or flat input")
	}
	sp, ok := ForBlob(b, "")
	if !ok || strings.Count(sp.Pattern, " ")-3 != BlobWindow {
		t.Fatalf("%q", sp.Pattern)
	}
}

func TestSpecsCompile(t *testing.T) {
	floss := cart.Item{Kind: cart.KindString, Snippet: `$s1 = "x" ascii`}
	specs := []Spec{
		NewSpec("", `"krnl32.dll" ascii`),
		NewSpec("", `"k\x00r\"\\" wide`),
		NewSpec("", `{ 4D 5A 90 00 }`),
	}
	sp, _ := ForItem(floss, &evidence.Evidence{Value: `C:\Users\Public\a.bin`, Meta: map[string]string{"type": "tight"}}, "")
	specs = append(specs, sp)
	blob, _ := ForBlob(gen.Random(4096, 1), "")
	specs = append(specs, blob)
	var all strings.Builder
	for _, s := range specs {
		if _, err := rulesets.CompileBare("t", s.Rule()); err != nil {
			t.Fatalf("%s: %v", s.Rule(), err)
		}
		all.WriteString(s.Rule())
	}
	if _, err := rulesets.CompileBare("t", all.String()); err != nil {
		t.Fatal(err)
	}
}

// --- the carousel over a synthetic index ---

type sample struct {
	data      []byte
	mal, good bool
}

type home struct {
	db    *index.DB
	store *corpus.Store
	dir   string
	ids   []int64
	mal   index.Corpus
	good  index.Corpus
}

// newHome indexes samples into a fresh index.db and store, as generation 1.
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
	h := &home{db: db, store: st, dir: dir}
	if err := db.Write(ctx, func(tx *index.Tx) error {
		for _, c := range []*index.Corpus{{Name: "malware", Polarity: index.Mal, Root: "/m"}, {Name: "goodware", Polarity: index.Good, Root: "/g"}} {
			id, err := tx.AddCorpus(ctx, *c)
			if err != nil {
				return err
			}
			c.ID = id
			if c.Polarity == index.Mal {
				h.mal = *c
			} else {
				h.good = *c
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	h.add(t, samples, 1)
	return h
}

// add indexes samples under a new, finished generation gen.
func (h *home) add(t *testing.T, samples []sample, gen int64) []int64 {
	t.Helper()
	ctx := context.Background()
	var ids []int64
	if err := h.db.Write(ctx, func(tx *index.Tx) error {
		g, _, err := tx.BeginGeneration(ctx, fmt.Sprintf("ingest %d", gen), now)
		if err != nil {
			return err
		}
		for i, s := range samples {
			sha := evidence.BufferID(sha256.Sum256(s.data))
			p := filepath.Join(h.dir, "tmp-"+sha.String())
			if err := os.WriteFile(p, s.data, 0o600); err != nil {
				return err
			}
			if _, err := h.store.Put(p, s.data, sha); err != nil {
				return err
			}
			id, _, err := tx.InsertSample(ctx, index.Sample{SHA256: sha, Size: int64(len(s.data)), Format: "unknown", IngestedGen: g})
			if err != nil {
				return err
			}
			if s.mal {
				if err := tx.AddMember(ctx, h.mal.ID, id, fmt.Sprintf("m%d", i), ""); err != nil {
					return err
				}
			}
			if s.good {
				if err := tx.AddMember(ctx, h.good.ID, id, fmt.Sprintf("g%d", i), ""); err != nil {
					return err
				}
			}
			ids = append(ids, id)
		}
		return tx.FinishGeneration(ctx, g, now)
	}); err != nil {
		t.Fatal(err)
	}
	h.ids = append(h.ids, ids...)
	return ids
}

func body(seed uint64, needles ...string) []byte {
	b := gen.Random(2048, seed)
	for i, n := range needles {
		copy(b[100+i*200:], n)
	}
	return b
}

// corpusOf makes nMal malware and nGood goodware samples; the needle
// "MALONLY" is in mal samples 0, 5 and 9,
// "EVERYWHERE" in every goodware sample, and "NOWHERE" in none.
func corpusOf(nMal, nGood int) []sample {
	var out []sample
	for i := range nMal {
		s := sample{data: body(uint64(i + 1)), mal: true}
		switch i {
		case 0, 5, 9:
			s.data = body(uint64(i+1), "MALONLY")
		}
		out = append(out, s)
	}
	for i := range nGood {
		out = append(out, sample{data: body(uint64(1000+i), "EVERYWHERE"), good: true})
	}
	return out
}

type recorder struct {
	mu      sync.Mutex
	msgs    []tea.Msg
	changed chan struct{}
}

func newRecorder() *recorder { return &recorder{changed: make(chan struct{}, 1)} }

func (r *recorder) publish(m tea.Msg) {
	r.mu.Lock()
	r.msgs = append(r.msgs, m)
	r.mu.Unlock()
	select {
	case r.changed <- struct{}{}:
	default:
	}
}

// final waits for the finished Update of hash.
func (r *recorder) final(t *testing.T, h [32]byte) Update {
	t.Helper()
	deadline := time.After(20 * time.Second)
	for {
		r.mu.Lock()
		for _, m := range r.msgs {
			if u, ok := m.(Update); ok && u.Hash == h && u.State.Finished() {
				r.mu.Unlock()
				return u
			}
		}
		r.mu.Unlock()
		select {
		case <-r.changed:
		case <-deadline:
			t.Fatal("probe did not finish")
		}
	}
}

func (r *recorder) updates(h [32]byte) []Update {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []Update
	for _, m := range r.msgs {
		if u, ok := m.(Update); ok && u.Hash == h {
			out = append(out, u)
		}
	}
	return out
}

type shardLog struct {
	mu     sync.Mutex
	shards []ShardStats
}

func (l *shardLog) add(s ShardStats) { l.mu.Lock(); l.shards = append(l.shards, s); l.mu.Unlock() }
func (l *shardLog) n() int           { l.mu.Lock(); defer l.mu.Unlock(); return len(l.shards) }

// start runs a carousel over h; wants are wanted before it starts, so its
// first revolution takes them all at once (a Want after Start can land
// after a shard has begun, and then needs a revolution of its own).
func start(t *testing.T, h *home, cfg Config, wants ...Spec) (*Manager, *recorder, *shardLog) {
	t.Helper()
	log := &shardLog{}
	cfg.DB, cfg.Store, cfg.Now = h.db, h.store, func() time.Time { return now }
	if cfg.ShardFiles == 0 {
		cfg.ShardFiles = 8
	}
	prev := cfg.OnShard
	cfg.OnShard = func(s ShardStats) {
		log.add(s)
		if prev != nil {
			prev(s)
		}
	}
	m := New(cfg)
	for _, s := range wants {
		m.Want(s)
	}
	r := newRecorder()
	m.Start(context.Background(), r.publish)
	t.Cleanup(m.Close)
	return m, r, log
}

func TestCarouselCountsAndStores(t *testing.T) {
	h := newHome(t, corpusOf(20, 20))
	mal := NewSpec("abc/F-0001", `"MALONLY" ascii`)
	none := NewSpec("abc/F-0002", `"NOWHERE" ascii`)
	// Both wanted before the carousel starts, so one revolution answers
	// both, however loaded the machine (it scanned a sixth shard once
	// under go test -race ./..., when NOWHERE landed after the first).
	_, r, log := start(t, h, Config{Workers: 2}, mal, none)
	u := r.final(t, mal.Hash)
	if u.State != Done || u.Mal != 3 || u.Good != 0 || !u.Toast || u.Stored {
		t.Fatalf("MALONLY: %+v", u)
	}
	if u.Badge() != "3 mal / 0 good" {
		t.Fatal(u.Badge())
	}
	if n := r.final(t, none.Hash); n.State != Done || n.Mal+n.Good != 0 {
		t.Fatalf("NOWHERE: %+v", n)
	}
	// One revolution: 40 samples in shards of 8.
	if got := log.n(); got != 5 {
		t.Fatalf("%d shards scanned, want 5", got)
	}
	p, err := h.db.ProbeByHash(context.Background(), mal.Hash)
	if err != nil || p.State != index.ProbeDone || p.Mal != 3 || p.FirstFlag != "abc/F-0001" || p.ScannedGen != 1 {
		t.Fatalf("stored %+v %v", p, err)
	}
	hits, _ := h.db.ProbeHits(context.Background(), mal.Hash)
	if len(hits) != 3 {
		t.Fatalf("hits %v", hits)
	}
	// Probe hits are not postings: no evidence key was written.
	if n, _ := h.db.Probes(context.Background()); n != 2 {
		t.Fatalf("%d probes stored", n)
	}
}

func TestJoinMidRevolution(t *testing.T) {
	h := newHome(t, corpusOf(20, 20))
	late := NewSpec("", `"MALONLY" ascii`)
	var m *Manager
	var once sync.Once
	m, r, log := start(t, h, Config{Workers: 2, OnShard: func(s ShardStats) {
		if s.Shard == 1 {
			once.Do(func() { m.Want(late) })
		}
	}})
	first := NewSpec("", `"NOWHERE" ascii`)
	m.Want(first)
	u := r.final(t, late.Hash)
	// MALONLY's hits sit in shards 0 and 1 (malware interleaved with
	// goodware): the late probe finds them after wrapping around.
	if u.State != Done || u.Mal != 3 || u.Scanned != u.Total || u.Total != 40 {
		t.Fatalf("%+v", u)
	}
	r.final(t, first.Hash)
	// It joined at shard 2 or later and needed exactly 5 shards.
	if n := log.n(); n < 7 || n > 8 {
		t.Fatalf("%d shards", n)
	}
	var running []Update
	for _, x := range r.updates(late.Hash) {
		if x.State == Running {
			running = append(running, x)
		}
	}
	if len(running) == 0 {
		t.Fatal("no running update")
	}
}

func TestEarlyStopCommon(t *testing.T) {
	h := newHome(t, corpusOf(20, 60))
	m, r, log := start(t, h, Config{Workers: 2, CommonGood: 5})
	sp := NewSpec("", `"EVERYWHERE" ascii`)
	m.Want(sp)
	u := r.final(t, sp.Hash)
	if u.State != Common || u.Good < 5 || !u.Toast {
		t.Fatalf("%+v", u)
	}
	if !strings.HasPrefix(u.Badge(), "common: ") {
		t.Fatal(u.Badge())
	}
	if n := log.n(); n >= 10 {
		t.Fatalf("scanned %d of 10 shards: no early stop", n)
	}
	p, err := h.db.ProbeByHash(context.Background(), sp.Hash)
	if err != nil || p.State != index.ProbeCommon {
		t.Fatalf("%+v %v", p, err)
	}
}

func TestStoredAndCatchUp(t *testing.T) {
	h := newHome(t, corpusOf(20, 20))
	sp := NewSpec("", `"MALONLY" ascii`)
	m, r, _ := start(t, h, Config{Workers: 2})
	m.Want(sp)
	r.final(t, sp.Hash)
	m.Close()

	// A later case: answered from index.db, no scan, no toast.
	m2, r2, log2 := start(t, h, Config{Workers: 2})
	m2.Want(sp)
	u := r2.final(t, sp.Hash)
	if !u.Stored || u.Toast || u.Mal != 3 || log2.n() != 0 {
		t.Fatalf("%+v, %d shards", u, log2.n())
	}
	// Asked again in the same session: answered from memory.
	m2.Want(sp)
	m2.Close()

	// An ingest adds 3 malware samples, one with the needle.
	h.add(t, []sample{
		{data: body(501), mal: true},
		{data: body(502, "MALONLY"), mal: true},
		{data: body(503), mal: true},
	}, 2)
	m3, r3, log3 := start(t, h, Config{Workers: 2})
	m3.Want(sp)
	u = r3.final(t, sp.Hash)
	if u.Stored || u.Mal != 4 || u.State != Done {
		t.Fatalf("catch-up %+v", u)
	}
	// Only the shards holding new samples were scanned.
	if n := log3.n(); n == 0 || n > 2 {
		t.Fatalf("catch-up scanned %d shards", n)
	}
	p, _ := h.db.ProbeByHash(context.Background(), sp.Hash)
	if p.ScannedGen != 2 || p.Mal != 4 {
		t.Fatalf("%+v", p)
	}
}

func TestHoldPauses(t *testing.T) {
	h := newHome(t, corpusOf(20, 20))
	m, r, log := start(t, h, Config{Workers: 1, ShardFiles: 4})
	release := m.Hold()
	nested := m.Hold()
	if !m.Paused() {
		t.Fatal("not paused")
	}
	sp := NewSpec("", `"MALONLY" ascii`)
	m.Want(sp)
	time.Sleep(150 * time.Millisecond)
	if n := log.n(); n != 0 {
		t.Fatalf("%d shards scanned while held", n)
	}
	release()
	release() // idempotent
	if !m.Paused() {
		t.Fatal("a nested hold was released early")
	}
	nested()
	if u := r.final(t, sp.Hash); u.Mal != 3 {
		t.Fatalf("%+v", u)
	}
	var pauses []bool
	r.mu.Lock()
	for _, x := range r.msgs {
		if p, ok := x.(PauseMsg); ok {
			pauses = append(pauses, p.Paused)
		}
	}
	r.mu.Unlock()
	if fmt.Sprint(pauses) != "[true false]" {
		t.Fatalf("pause messages %v", pauses)
	}
}

func TestBadPatternFails(t *testing.T) {
	h := newHome(t, corpusOf(4, 4))
	m, r, log := start(t, h, Config{Workers: 1})
	bad := NewSpec("", `{ 4D 5A ZZ }`)
	good := NewSpec("", `"MALONLY" ascii`)
	m.Want(bad)
	m.Want(good)
	if u := r.final(t, bad.Hash); u.State != Failed || u.Err == "" || !strings.HasPrefix(u.Badge(), "probe failed") {
		t.Fatalf("%+v", u)
	}
	if u := r.final(t, good.Hash); u.State != Done || u.Mal != 1 {
		t.Fatalf("%+v", u) // the bad pattern does not break the set
	}
	if log.n() != 1 {
		t.Fatal(log.n())
	}
}

func TestEmptyCorpus(t *testing.T) {
	h := newHome(t, nil)
	m, r, _ := start(t, h, Config{})
	sp := NewSpec("", `"x" ascii`)
	m.Want(sp)
	if u := r.final(t, sp.Hash); u.State != Done || u.Toast || u.Total != 0 {
		t.Fatalf("%+v", u)
	}
}

func TestInterleave(t *testing.T) {
	var ts []index.ScanTarget
	for i := range 30 {
		ts = append(ts, index.ScanTarget{ID: int64(i), Mal: i < 10, Good: i >= 10})
	}
	out := interleave(ts)
	var pat bytes.Buffer
	for _, x := range out {
		if x.Mal {
			pat.WriteByte('m')
		} else {
			pat.WriteByte('g')
		}
	}
	if pat.String() != strings.Repeat("mgg", 10) {
		t.Fatal(pat.String())
	}
}

func TestBadge(t *testing.T) {
	for _, c := range []struct {
		s    Status
		want string
	}{
		{Status{State: Queued}, "probe queued"},
		{Status{State: Running}, "probe starting"},
		{Status{State: Running, Mal: 3, Scanned: 41, Total: 100}, "3 mal / 0 good · 41% scanned"},
		{Status{State: Done, Mal: 3}, "3 mal / 0 good"},
		{Status{State: Common, Good: 52, Mal: 7, CommonGood: 50}, "common: 52+ good (7 mal)"},
		{Status{State: Failed, Err: "bad hex\nmore"}, "probe failed: bad hex"},
		{Status{State: Done, Mal: 3, Unscanned: 2}, "3 mal / 0 good · 2 unscanned"},
		{Status{State: Running, Mal: 1, Scanned: 50, Total: 100, Unscanned: 1}, "1 mal / 0 good · 50% scanned · 1 unscanned"},
		{Status{State: Queued, Unscanned: 1}, "probe queued"},
	} {
		if got := c.s.Badge(); got != c.want {
			t.Errorf("%+v: %q want %q", c.s, got, c.want)
		}
	}
}

// A shard is reported (OnShard) before the Updates it causes are
// published, so a test that saw a probe finish always sees its shard; the
// other way round, TestBadPatternFails flaked under load.
func TestShardReportedBeforeUpdate(t *testing.T) {
	h := newHome(t, corpusOf(4, 4))
	var n atomic.Int32
	m := New(Config{Workers: 1, ShardFiles: 8, DB: h.db, Store: h.store, Now: func() time.Time { return now },
		OnShard: func(ShardStats) { time.Sleep(30 * time.Millisecond); n.Add(1) }})
	r := newRecorder()
	m.Start(context.Background(), r.publish)
	t.Cleanup(m.Close)
	sp := NewSpec("", `"MALONLY" ascii`)
	m.Want(sp)
	r.final(t, sp.Hash)
	if got := n.Load(); got != 1 {
		t.Fatalf("shards seen at the final Update = %d, want 1", got)
	}
}

// A string the file holds as is is probed as itself, however it was
// found; one only a deobfuscation built is probed with xor and base64.
func TestForItemInFile(t *testing.T) {
	it := cart.Item{Kind: cart.KindString, Snippet: `$s = "built twice" ascii`}
	static := &evidence.Evidence{Value: "built twice", Meta: map[string]string{"type": "stack"},
		Children: []evidence.Evidence{{Source: "floss", Value: "static"}}}
	if sp, ok := ForItem(it, static, ""); !ok || sp.Pattern != `$p = "built twice" ascii` {
		t.Errorf("in file: %+v", sp)
	}
	built := &evidence.Evidence{Value: "built twice", Meta: map[string]string{"type": "stack"}}
	if sp, _ := ForItem(it, built, ""); sp.Pattern == `$p = "built twice" ascii` {
		t.Errorf("built only: %+v", sp)
	}
}
