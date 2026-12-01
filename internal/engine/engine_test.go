package engine

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"

	"staticbench/internal/bus"
	"staticbench/internal/evidence"
)

// recorder is a Publisher that keeps every message.
type recorder struct {
	mu   sync.Mutex
	msgs []tea.Msg
	id   bus.JobID
}

func (r *recorder) Publish(m tea.Msg) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.msgs = append(r.msgs, m)
}

func (r *recorder) NewJobID() bus.JobID {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.id++
	return r.id
}

func (r *recorder) batches() []bus.EvidenceBatch {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []bus.EvidenceBatch
	for _, m := range r.msgs {
		if b, ok := m.(bus.EvidenceBatch); ok {
			out = append(out, b)
		}
	}
	return out
}

// fake is a scripted adapter.
type fake struct {
	info   Info
	config string
	ev     []evidence.Evidence // emitted one per batch
	err    error               // returned after emitting
	block  chan struct{}       // when set, Run waits for it or ctx
	mu     sync.Mutex
	runs   int
}

func (f *fake) Info() Info     { return f.info }
func (f *fake) Config() string { return f.config }

func (f *fake) Run(ctx context.Context, buf *evidence.Buffer, _ Hints, emit Emit) error {
	f.mu.Lock()
	f.runs++
	f.mu.Unlock()
	if f.block != nil {
		select {
		case <-f.block:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	for _, e := range f.ev {
		if err := emit(Batch{Evidence: []evidence.Evidence{e}}); err != nil {
			return err
		}
	}
	return f.err
}

func (f *fake) Runs() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.runs
}

func feature(t testing.TB, id evidence.BufferID, path, value string, off int64) evidence.Evidence {
	t.Helper()
	k, err := evidence.FeatureKey(path, value)
	if err != nil {
		t.Fatal(err)
	}
	e := evidence.New(k, "test", value)
	e.Spans = []evidence.Span{{BufferID: id, Offset: off, Length: 4, Label: path}}
	e.Meta = map[string]string{"path": path}
	return e
}

var pe64 = evidence.FormatInfo{Format: "pe", Arch: "x86_64", Bits: 64, Endian: "le"}

func TestRouter(t *testing.T) {
	r := NewRouter()
	floss := &fake{info: Info{Slot: "strings", Name: "floss", Version: "3.1.1", Cover: Coverage{Formats: []string{"pe"}, Archs: []string{"x86", "x86_64"}}}}
	native := &fake{info: Info{Slot: "strings", Name: "strx", Version: "1"}}
	capa := &fake{info: Info{Slot: "capa", Name: "capa", Version: "9", Cover: Coverage{Formats: []string{"pe", "elf"}, Archs: []string{"x86", "x86_64"}}}}
	for _, e := range []Engine{floss, native, capa} {
		if err := r.Register(e); err != nil {
			t.Fatal(err)
		}
	}
	if err := r.Register(floss); err == nil {
		t.Error("registering floss twice succeeded")
	}
	if err := r.Register(&fake{info: Info{Slot: "Bad Slot", Name: "x", Version: "1"}}); err == nil {
		t.Error("invalid slot accepted")
	}
	if err := r.Disable("features"); err != nil {
		t.Fatal(err)
	}

	rt, _ := r.Route("strings", pe64)
	if rt.Engine != floss {
		t.Errorf("x86_64 PE strings routed to %v, want floss", rt.Engine)
	}
	arm := evidence.FormatInfo{Format: "elf", Arch: "arm64", Bits: 64}
	if rt, _ = r.Route("strings", arm); rt.Engine != native {
		t.Errorf("ARM64 ELF strings routed to %v, want strx", rt.Engine)
	}
	rt, _ = r.Route("capa", arm)
	if rt.Engine != nil || rt.Gap == nil || rt.Gap.String() != "capa: unsupported (ARM64 ELF)" {
		t.Errorf("capa on ARM64 ELF = %+v", rt)
	}
	rt, _ = r.Route("features", pe64)
	if rt.Gap == nil || rt.Gap.String() != "features: not enabled" {
		t.Errorf("disabled slot = %+v", rt)
	}
	if _, ok := r.Route("nope", pe64); ok {
		t.Error("undeclared slot routed")
	}
	plan := r.Plan(arm)
	var got []string
	for _, p := range plan {
		if p.Gap != nil {
			got = append(got, p.Gap.String())
		} else {
			got = append(got, p.Slot+"="+p.Engine.Info().Name)
		}
	}
	want := []string{"strings=strx", "capa: unsupported (ARM64 ELF)", "features: not enabled"}
	if !slices.Equal(got, want) {
		t.Errorf("Plan = %q, want %q", got, want)
	}
	// Registering an adapter enables a disabled slot.
	if err := r.Register(&fake{info: Info{Slot: "features", Name: "yarax", Version: "1"}}); err != nil {
		t.Fatal(err)
	}
	if rt, _ = r.Route("features", pe64); rt.Engine == nil {
		t.Error("features still disabled after Register")
	}
}

func TestDescribeAndGapText(t *testing.T) {
	for _, c := range []struct {
		f    evidence.FormatInfo
		want string
	}{
		{evidence.FormatInfo{Format: "elf", Arch: "arm64"}, "ARM64 ELF"},
		{evidence.FormatInfo{Format: "macho", Arch: "x86_64"}, "x86_64 Mach-O"},
		{evidence.FormatInfo{Format: "pe", Arch: "x86"}, "X86 PE"},
		{evidence.FormatInfo{Format: "unknown"}, "unknown format"},
		{evidence.FormatInfo{Format: "macho-fat"}, "Mach-O universal"},
	} {
		if got := Describe(c.f); got != c.want {
			t.Errorf("Describe(%+v) = %q, want %q", c.f, got, c.want)
		}
	}
	g := evidence.Gap{Engine: "strings", Reason: evidence.GapPartial, Detail: "static only"}
	if g.String() != "strings: static only" {
		t.Errorf("partial gap = %q", g)
	}
}

func TestSchedulerPriorityOrder(t *testing.T) {
	rec := &recorder{}
	s := NewScheduler(context.Background(), 1, rec)
	defer s.Close()
	g := s.NewGroup("tab")
	gate := make(chan struct{})
	started := make(chan struct{})
	g.Submit(Background, "blocker", func(ctx context.Context) error {
		close(started)
		<-gate
		return nil
	})
	<-started
	var mu sync.Mutex
	var order []string
	note := func(name string) func(context.Context) error {
		return func(context.Context) error {
			mu.Lock()
			order = append(order, name)
			mu.Unlock()
			return nil
		}
	}
	g.Submit(Background, "bg1", note("bg1"))
	g.Submit(Foreground, "fg1", note("fg1"))
	g.Submit(Background, "bg2", note("bg2"))
	g.Submit(Interactive, "ia1", note("ia1"))
	g.Submit(Foreground, "fg2", note("fg2"))
	if n := s.Pending(); n != [numPriorities]int{1, 2, 2} {
		t.Errorf("Pending = %v", n)
	}
	close(gate)
	g.Wait()
	want := []string{"ia1", "fg1", "fg2", "bg1", "bg2"}
	if !slices.Equal(order, want) {
		t.Errorf("order %v, want %v", order, want)
	}
	var started2, done int
	for _, m := range rec.msgs {
		switch m.(type) {
		case bus.JobStarted:
			started2++
		case bus.JobDone:
			done++
		}
	}
	if started2 != 6 || done != 6 {
		t.Errorf("JobStarted %d, JobDone %d; want 6 each", started2, done)
	}
}

func TestSchedulerGroupCancel(t *testing.T) {
	s := NewScheduler(context.Background(), 2, nil)
	defer s.Close()
	a, b := s.NewGroup("tab a"), s.NewGroup("tab b")
	running := make(chan struct{}, 2)
	blockUntilCancel := func(ctx context.Context) error {
		running <- struct{}{}
		<-ctx.Done()
		return ctx.Err()
	}
	r1 := a.Submit(Foreground, "a1", blockUntilCancel)
	r2 := a.Submit(Foreground, "a2", blockUntilCancel)
	<-running
	<-running
	queued := a.Submit(Foreground, "a3", func(context.Context) error { t.Error("a3 ran after cancel"); return nil })
	ranB := b.Submit(Background, "b1", func(context.Context) error { return nil })
	a.Cancel()
	for _, j := range []*Job{r1, r2, queued} {
		if err := j.Err(); !errors.Is(err, context.Canceled) {
			t.Errorf("%s: err %v, want Canceled", j.Name, err)
		}
	}
	if err := ranB.Err(); err != nil {
		t.Errorf("other group's job: %v", err)
	}
	late := a.Submit(Interactive, "late", func(context.Context) error { t.Error("ran on a cancelled group"); return nil })
	if !errors.Is(late.Err(), context.Canceled) {
		t.Errorf("late submit err %v", late.Err())
	}
	a.Wait()
}

func TestSchedulerPanicAndClose(t *testing.T) {
	s := NewScheduler(context.Background(), 1, nil)
	g := s.NewGroup("g")
	j := g.Submit(Foreground, "boom", func(context.Context) error { panic("bad offset") })
	if err := j.Err(); err == nil || !strings.Contains(err.Error(), "panicked: bad offset") {
		t.Errorf("panic err %v", err)
	}
	gate := make(chan struct{})
	blk := g.Submit(Foreground, "block", func(ctx context.Context) error {
		close(gate)
		<-ctx.Done()
		return ctx.Err()
	})
	<-gate
	q := g.Submit(Background, "queued", func(context.Context) error { return nil })
	s.Close()
	if !errors.Is(q.Err(), ErrSchedulerClosed) {
		t.Errorf("queued at Close: %v", q.Err())
	}
	if !errors.Is(blk.Err(), context.Canceled) {
		t.Errorf("running at Close: %v", blk.Err())
	}
	if !errors.Is(g.Submit(Foreground, "after", func(context.Context) error { return nil }).Err(), ErrSchedulerClosed) {
		t.Error("submit after Close ran")
	}
	s.Close() // idempotent
}

func testBuffer(seed byte) *evidence.Buffer {
	data := make([]byte, 4096)
	for i := range data {
		data[i] = seed + byte(i)
	}
	var id evidence.BufferID
	id[0], id[1] = 0xab, seed
	b := evidence.NewBuffer(id, data, nil)
	b.Format = pe64
	return b
}

func TestResultCache(t *testing.T) {
	c := NewResultCache(t.TempDir())
	buf := testBuffer(1)
	other := testBuffer(2).ID
	ev := []evidence.Evidence{feature(t, buf.ID, "pe.machine", "MACHINE_AMD64", 4)}
	ev[0].Spans = append(ev[0].Spans, evidence.Span{BufferID: other, Offset: 9, Length: 1, Label: "parent"})
	ev[0].Children = []evidence.Evidence{feature(t, buf.ID, "pe.sections.name", ".text", 64)}
	k := ResultKey{Sample: buf.ID, Slot: "features", Name: "yarax", Version: "1.23.0", Config: "abc"}
	if _, ok, err := c.Get(k); ok || err != nil {
		t.Fatalf("empty cache: ok %v err %v", ok, err)
	}
	gaps := []evidence.Gap{{Engine: "features", Reason: evidence.GapPartial, Detail: "no dex"}}
	if err := c.Put(k, Result{Evidence: ev, Gaps: gaps}); err != nil {
		t.Fatal(err)
	}
	p := c.PackPath(buf.ID)
	if _, err := os.Stat(p); err != nil {
		t.Fatalf("entry not at cache/<ab>/<sha256>.sbp: %v", err)
	}
	if filepath.Base(filepath.Dir(p)) != "ab" {
		t.Errorf("entry path %s not under ab/", p)
	}
	got, ok, err := c.Get(k)
	if !ok || err != nil {
		t.Fatalf("hit: ok %v err %v", ok, err)
	}
	if fmt.Sprint(got.Evidence) != fmt.Sprint(ev) || !slices.Equal(got.Gaps, gaps) {
		t.Errorf("round trip:\n got %+v\nwant %+v", got, Result{Evidence: ev, Gaps: gaps})
	}
	for _, mod := range []func(*ResultKey){
		func(k *ResultKey) { k.Version = "1.24.0" },
		func(k *ResultKey) { k.Config = "def" },
	} {
		k2 := k
		mod(&k2)
		if _, ok, _ := c.Get(k2); ok {
			t.Errorf("%+v hit an entry written for %+v", k2, k)
		}
	}
	// A rule update: the next Put replaces the entry, and the old key misses.
	k3 := k
	k3.Config = "def"
	if err := c.Put(k3, Result{}); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := c.Get(k); ok {
		t.Error("old config still hits after replacement")
	}
	if _, ok, _ := c.Get(k3); !ok {
		t.Error("empty result is not cached")
	}
	// Corrupt entries miss and are removed.
	if err := os.WriteFile(p, []byte("SBRC2\ngarbage"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := c.Get(k3); ok || err != nil {
		t.Errorf("corrupt entry: ok %v err %v", ok, err)
	}
	if _, err := os.Stat(p); !os.IsNotExist(err) {
		t.Error("corrupt entry not removed")
	}
	if _, _, err := c.Get(ResultKey{Sample: buf.ID, Slot: "../x", Name: "y"}); !errors.Is(err, ErrCacheKey) {
		t.Errorf("path traversal key: %v", err)
	}
	if err := c.Drop(buf.ID); err != nil {
		t.Fatal(err)
	}
}

func TestPipeline(t *testing.T) {
	rec := &recorder{}
	s := NewScheduler(context.Background(), 4, rec)
	defer s.Close()
	buf := testBuffer(3)
	feat := &fake{info: Info{Slot: "features", Name: "fake", Version: "1"}, config: "rules-a",
		ev: []evidence.Evidence{feature(t, buf.ID, "pe.machine", "MACHINE_AMD64", 4), feature(t, buf.ID, "pe.subsystem", "SUBSYSTEM_WINDOWS_GUI", 8)}}
	gap := &fake{info: Info{Slot: "odd", Name: "odd", Version: "1"},
		err: &GapError{Gap: evidence.Gap{Engine: "odd", Reason: evidence.GapUnsupported, Detail: "packed .NET"}}}
	bad := &fake{info: Info{Slot: "bad", Name: "bad", Version: "1"}, err: errors.New("parse failed")}
	r := NewRouter()
	for _, e := range []Engine{feat, gap, bad} {
		if err := r.Register(e); err != nil {
			t.Fatal(err)
		}
	}
	if err := r.Disable("capa"); err != nil {
		t.Fatal(err)
	}
	p := &Pipeline{Router: r, Sched: s, Cache: NewResultCache(t.TempDir()), Pub: rec}

	run := func() map[string][]bus.EvidenceBatch {
		rec.mu.Lock()
		rec.msgs = nil
		rec.mu.Unlock()
		g := s.NewGroup("tab")
		p.Analyze(g, Foreground, buf, Hints{Format: buf.Format})
		g.Wait()
		by := map[string][]bus.EvidenceBatch{}
		for _, b := range rec.batches() {
			by[b.Engine] = append(by[b.Engine], b)
		}
		return by
	}

	first := run()
	fb := first["features"]
	if len(fb) != 3 || len(fb[0].Evidence) != 1 || !fb[2].Done || fb[2].Cached {
		t.Fatalf("features batches: %+v", fb)
	}
	for i, b := range fb {
		if b.Seq != i || b.Impl != "fake" || b.Version != "1" || b.Buffer != buf.ID {
			t.Errorf("batch %d header %+v", i, b)
		}
	}
	if b := first["capa"]; len(b) != 1 || b[0].Gap.String() != "capa: not enabled" || !b[0].Done {
		t.Errorf("capa: %+v", b)
	}
	if b := first["odd"]; len(b) != 1 || !b[0].Done || b[0].Gap == nil || b[0].Err != nil {
		t.Errorf("gap error: %+v", b)
	}
	if b := first["bad"]; len(b) != 1 || !b[0].Done || b[0].Err == nil {
		t.Errorf("failure: %+v", b)
	}

	second := run()
	if feat.Runs() != 1 || gap.Runs() != 1 {
		t.Errorf("reopen re-ran engines: features %d, gap %d", feat.Runs(), gap.Runs())
	}
	if bad.Runs() != 2 {
		t.Errorf("a failed run was cached (runs %d)", bad.Runs())
	}
	sb := second["features"]
	if len(sb) != 2 || len(sb[0].Evidence) != 2 || !sb[0].Cached || !sb[1].Done {
		t.Errorf("replay: %+v", sb)
	}
	if b := second["odd"]; len(b) != 2 || b[0].Gap == nil || !b[1].Done {
		t.Errorf("gap replay: %+v", b)
	}

	feat.config = "rules-b" // a rule update
	run()
	if feat.Runs() != 2 {
		t.Errorf("rule update did not invalidate (runs %d)", feat.Runs())
	}
}

func TestPipelineCancel(t *testing.T) {
	rec := &recorder{}
	s := NewScheduler(context.Background(), 2, rec)
	defer s.Close()
	buf := testBuffer(4)
	slow := &fake{info: Info{Slot: "slow", Name: "slow", Version: "1"}, block: make(chan struct{})}
	r := NewRouter()
	if err := r.Register(slow); err != nil {
		t.Fatal(err)
	}
	cache := NewResultCache(t.TempDir())
	p := &Pipeline{Router: r, Sched: s, Cache: cache, Pub: rec}
	g := s.NewGroup("tab")
	jobs := p.Analyze(g, Foreground, buf, Hints{Format: buf.Format})
	for slow.Runs() == 0 {
		time.Sleep(time.Millisecond)
	}
	g.Cancel() // closing the tab
	g.Wait()
	if err := jobs[0].Err(); !errors.Is(err, context.Canceled) {
		t.Errorf("job err %v", err)
	}
	for _, b := range rec.batches() {
		if b.Done {
			t.Errorf("cancelled run published a Done batch: %+v", b)
		}
	}
	if _, ok, _ := cache.Get(ResultKey{Sample: buf.ID, Slot: "slow", Name: "slow", Version: "1"}); ok {
		t.Error("cancelled run was cached")
	}
}

// TestSchedulerJobCancel (card C-2): a scheduler job's JobStarted names
// its group's owner and carries a Cancel that ends that job alone; the
// group's other job runs on. Report reaches the bus as JobProgress.
func TestSchedulerJobCancel(t *testing.T) {
	r := &recorder{}
	s := NewScheduler(context.Background(), 2, r)
	defer s.Close()
	g := s.NewGroupFor("sample", "tab")
	wait := func(ctx context.Context) error {
		Report(ctx, 1, 0)
		<-ctx.Done()
		return ctx.Err()
	}
	one := g.Submit(Foreground, "one", wait)
	two := g.Submit(Foreground, "two", wait)
	var js bus.JobStarted
	deadline := time.Now().Add(5 * time.Second)
	for js.Cancel == nil && time.Now().Before(deadline) {
		r.mu.Lock()
		for _, m := range r.msgs {
			if m, ok := m.(bus.JobStarted); ok && m.ID == one.ID {
				js = m
			}
		}
		r.mu.Unlock()
		time.Sleep(time.Millisecond)
	}
	if js.Cancel == nil || js.Owner != "tab" {
		t.Fatalf("JobStarted = %+v", js)
	}
	js.Cancel()
	if err := one.Err(); !errors.Is(err, context.Canceled) {
		t.Errorf("cancelled job: %v", err)
	}
	select {
	case <-two.Done():
		t.Fatal("the other job of the group ended too")
	case <-time.After(30 * time.Millisecond):
	}
	g.Cancel()
	g.Wait()
	r.mu.Lock()
	defer r.mu.Unlock()
	n := 0
	for _, m := range r.msgs {
		if p, ok := m.(bus.JobProgress); ok && p.Done == 1 {
			n++
		}
	}
	if n != 2 {
		t.Errorf("%d JobProgress, want 2", n)
	}
}
