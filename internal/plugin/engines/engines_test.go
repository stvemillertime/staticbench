package engines_test

import (
	"context"
	"crypto/sha256"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"staticbench/internal/engine"
	"staticbench/internal/evidence"
	"staticbench/internal/plugin"
	"staticbench/internal/plugin/engines"
	"staticbench/internal/plugin/plugintest"
)

func install(t *testing.T, name, mode string, more ...string) *plugin.Manifest {
	t.Helper()
	m, err := plugin.Load(plugintest.Install(t, t.TempDir(), name, mode, plugintest.Manifest(name, "engine", more...)))
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// op makes the fake's engine do something else from its next analysis.
func op(t *testing.T, m *plugin.Manifest, word string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(m.Dir, "engine"), []byte(word), 0o600); err != nil {
		t.Fatal(err)
	}
}

func newSet(t *testing.T, ms ...*plugin.Manifest) *engines.Set {
	t.Helper()
	s := engines.New(engines.Options{})
	t.Cleanup(s.Close)
	if r := s.Use(ms); len(r) > 0 {
		t.Fatalf("refused: %v", r)
	}
	return s
}

func buffer(data string) *evidence.Buffer {
	b := evidence.NewBuffer(sha256.Sum256([]byte(data)), []byte(data), nil)
	b.Format = evidence.FormatInfo{Format: "pe", Arch: "x86_64", Bits: 64}
	return b
}

// analyze runs the adapter over data as the pipeline does, in bounded
// time.
func analyze(t *testing.T, a engine.Engine, cache *engine.ResultCache, data string) (engine.Result, error) {
	t.Helper()
	b := buffer(data)
	type out struct {
		res engine.Result
		err error
	}
	ch := make(chan out, 1)
	go func() {
		res, err := engine.Run(context.Background(), a, cache, b, engine.Hints{Format: b.Format}, nil)
		ch <- out{res, err}
	}()
	select {
	case o := <-ch:
		return o.res, o.err
	case <-time.After(20 * time.Second):
		t.Fatal("the analysis did not end")
		return engine.Result{}, nil
	}
}

func keys(res engine.Result) string {
	var ks []string
	for _, e := range res.Evidence {
		ks = append(ks, e.Key)
	}
	return strings.Join(ks, " ")
}

// TestEngine: an engine plugin that is on is an engine.Engine in its own
// slot; what it emits is Evidence in its namespace with spans in the
// buffer; a second run of a sample is the cache's; a plugin that was
// built again analyzes again.
func TestEngine(t *testing.T) {
	m := install(t, "my-eng", "ok", "[engine]\nformats = [\"pe\", \"elf\"]")
	s := newSet(t, m)
	a, ok := s.Engine("my-eng")
	if !ok {
		t.Fatal("my-eng is not an engine")
	}
	in := a.Info()
	if in.Slot != "plugin.my-eng" || in.Name != "my-eng" || in.Version != "0.1.0" {
		t.Errorf("info %+v", in)
	}
	if !in.Cover.Covers(evidence.FormatInfo{Format: "elf"}) || in.Cover.Covers(evidence.FormatInfo{Format: "pdf"}) {
		t.Errorf("coverage %+v", in.Cover)
	}
	if a.KeyPrefix() != "feature:plugin.my_eng." {
		t.Errorf("key prefix %q", a.KeyPrefix())
	}
	r := engine.NewRouter()
	if err := s.Bind(r); err != nil {
		t.Fatal(err)
	}
	if rt, ok := r.Route("plugin.my-eng", evidence.FormatInfo{Format: "pe"}); !ok || rt.Engine == nil {
		t.Errorf("the router has no adapter for it: %+v %v", rt, ok)
	}
	if rt, _ := r.Route("plugin.my-eng", evidence.FormatInfo{Format: "pdf"}); rt.Gap == nil || rt.Gap.Reason != evidence.GapUnsupported {
		t.Errorf("a format it does not name: %+v", rt)
	}

	cache := engine.NewResultCache(t.TempDir())
	data := "MZ\x90\x00" + strings.Repeat("A", 3000) + "TAIL"
	res, err := analyze(t, a, cache, data)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := keys(res), "feature:plugin.my_eng.magic=4d5a9000 feature:plugin.my_eng.size=2 feature:plugin.my_eng.tail=5441494c"; got != want {
		t.Fatalf("keys %q, want %q", got, want)
	}
	id := buffer(data).ID
	magic, size, tail := res.Evidence[0], res.Evidence[1], res.Evidence[2]
	if magic.Kind != evidence.KindFeature || magic.Source != "plugin.my-eng" || magic.Value != "4d5a9000" || magic.Meta["format"] != "pe" {
		t.Errorf("magic %+v", magic)
	}
	if len(magic.Spans) != 1 || magic.Spans[0] != (evidence.Span{BufferID: id, Offset: 0, Length: 4, Label: "magic"}) {
		t.Errorf("magic's spans %+v", magic.Spans)
	}
	if size.Value != "2 KiB" || len(size.Spans) != 0 {
		t.Errorf("size %+v", size)
	}
	if len(tail.Children) != 1 || tail.Children[0].Key != "" || tail.Children[0].Spans[0] != (evidence.Span{BufferID: id, Offset: int64(len(data)) - 4, Length: 4}) {
		t.Errorf("tail %+v", tail)
	}

	// Again: the cache answers, whatever the plugin would now say.
	op(t, m, "refuse")
	res2, err := analyze(t, a, cache, data)
	if err != nil || keys(res2) != keys(res) {
		t.Errorf("the second run: %q, %v", keys(res2), err)
	}
	// Another sample is asked of the plugin, which now refuses; the
	// plugin goes on and the next one is analyzed.
	if _, err := analyze(t, a, cache, "another"); err == nil || err.Error() != "plugin my-eng could not analyze it: my license ran out" {
		t.Errorf("a refusal: %v", err)
	}
	op(t, m, "")
	if res, err := analyze(t, a, cache, "another"); err != nil || len(res.Evidence) != 2 {
		t.Errorf("after the refusal: %q, %v", keys(res), err)
	}

	// The config is the program and its plugin.toml: a change to either
	// is another config, so nothing cached or indexed is taken for the
	// new plugin's.
	c1 := a.Config()
	if c1 == "" || c1 != a.Config() {
		t.Errorf("config %q", c1)
	}
	toml := filepath.Join(m.Dir, plugin.ManifestName)
	text, _ := os.ReadFile(toml)
	if err := os.WriteFile(toml, append(text, "# edited\n"...), 0o600); err != nil {
		t.Fatal(err)
	}
	if c2 := a.Config(); c2 == c1 {
		t.Error("the config did not change with plugin.toml")
	}

	// Switched off: out of the router, and a run that was routed before
	// is refused.
	s.Use(nil)
	if _, ok := r.Route("plugin.my-eng", evidence.FormatInfo{Format: "pe"}); ok {
		t.Error("the slot is still routed after the plugin was switched off")
	}
	if _, err := analyze(t, a, nil, "a third"); err == nil || !strings.Contains(err.Error(), "switched off") {
		t.Errorf("a run after it was switched off: %v", err)
	}
}

// TestRefused: evidence that is not the plugin's to emit is refused, the
// plugin is told why, and the analyst is too: the run has a gap.
func TestRefused(t *testing.T) {
	m := install(t, "eng", "ok")
	a, _ := newSet(t, m).Engine("eng")
	data := "0123456789"
	for _, tc := range []struct {
		op, why string
		kept    int
	}{
		{"outside", "the key is outside this plugin's own: its keys are feature:plugin.eng.<path>=<value>", 0},
		{"notfeature", "a plugin's evidence is a feature, and this is a string key", 0},
		{"badspan", "span 0 (offset 9, length 2) is not inside the buffer, which is 10 bytes", 0},
		{"otherbuffer", "span 0 is in buffer 0000000000000…, which is not the one being analyzed", 0},
		{"mixed", "2 of its evidence.emit calls were refused, the first for evidence 1 (feature:pe.is_dll=1): the key is outside", 3},
	} {
		op(t, m, tc.op)
		res, err := analyze(t, a, nil, data)
		if err != nil {
			t.Errorf("%s: %v", tc.op, err)
			continue
		}
		if len(res.Evidence) != tc.kept {
			t.Errorf("%s: kept %q", tc.op, keys(res))
		}
		if len(res.Gaps) != 1 || res.Gaps[0].Reason != evidence.GapPartial || !strings.Contains(res.Gaps[0].String(), tc.why) || !strings.HasPrefix(res.Gaps[0].String(), "plugin.eng: ") {
			t.Errorf("%s: gaps %v, want %q", tc.op, res.Gaps, tc.why)
		}
	}
	// It says it does not cover the buffer: a gap, not a failure.
	op(t, m, "unsupported")
	res, err := analyze(t, a, nil, data)
	if err != nil || len(res.Gaps) != 1 || res.Gaps[0].String() != "plugin.eng: unsupported (it is not a format I read)" {
		t.Errorf("unsupported: %v %v", res.Gaps, err)
	}
	// A buffer it was not given is not there for it.
	op(t, m, "peek")
	if _, err := analyze(t, a, nil, data); err == nil || !strings.Contains(err.Error(), "no such buffer") {
		t.Errorf("peek: %v", err)
	}
	// Evidence after the answer belongs to no analysis.
	op(t, m, "late")
	if res, err := analyze(t, a, nil, data); err != nil || len(res.Evidence) != 0 {
		t.Errorf("late: %q %v", keys(res), err)
	}
	time.Sleep(100 * time.Millisecond)
	op(t, m, "")
	if res, err := analyze(t, a, nil, data); err != nil || len(res.Evidence) != 3 {
		t.Errorf("after late: %q %v", keys(res), err)
	}
}

// TestFaults: a hang, a crash, garbage and an oversized message in an
// analysis each end the run with the sentence, in bounded time, and the
// next buffer starts the plugin again.
func TestFaults(t *testing.T) {
	for _, tc := range []struct{ mode, want string }{
		{"hang-call", "plugin eng did not answer engine.analyze within 300ms and was stopped"},
		{"crash-call", "plugin eng stopped while engine.analyze was running: it ended with exit status 3; it last wrote: fakeplugin: cannot find my license file"},
		{"garbage-call", "plugin eng wrote something that is not JSON-RPC on its standard output while engine.analyze was running and was stopped"},
		{"big-call", "plugin eng sent a message over the limit of 16 MiB while engine.analyze was running and was stopped"},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			m := install(t, "eng", tc.mode, "[limits]\ntimeout_ms = 300")
			a, _ := newSet(t, m).Engine("eng")
			t0 := time.Now()
			_, err := analyze(t, a, nil, "0123456789")
			var f *plugin.Fault
			if !errors.As(err, &f) || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("%v, want %q", err, tc.want)
			}
			if d := time.Since(t0); d > 10*time.Second {
				t.Errorf("it took %s", d)
			}
			plugintest.SetMode(t, m.Dir, "ok")
			if res, err := analyze(t, a, nil, "0123456789"); err != nil || len(res.Evidence) != 3 {
				t.Errorf("the next buffer: %q, %v", keys(res), err)
			}
		})
	}
}

// TestOneAtATime: a plugin is asked for one buffer at a time, a run
// that is cancelled stops it, and Close ends everything.
func TestOneAtATime(t *testing.T) {
	m := install(t, "eng", "ok")
	s := newSet(t, m)
	a, _ := s.Engine("eng")
	op(t, m, "slow")
	var wg sync.WaitGroup
	t0 := time.Now()
	for _, d := range []string{"first buffer", "second buffer", "third buffer"} {
		wg.Go(func() {
			if res, err := analyze(t, a, nil, d); err != nil || len(res.Evidence) != 3 {
				t.Errorf("%s: %q %v", d, keys(res), err)
			}
		})
	}
	wg.Wait()
	if d := time.Since(t0); d < 850*time.Millisecond {
		t.Errorf("three analyses of 300 ms took %s: they were not one at a time", d)
	}

	// Cancelled while it waits for the plugin: the run ends at once and
	// the next one has a new process.
	ctx, cancel := context.WithCancel(context.Background())
	b := buffer("cancelled")
	done := make(chan error, 1)
	go func() {
		_, err := engine.Run(ctx, a, nil, b, engine.Hints{Format: b.Format}, nil)
		done <- err
	}()
	time.Sleep(100 * time.Millisecond)
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Errorf("a cancelled run: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("a cancelled run did not end")
	}
	op(t, m, "")
	if res, err := analyze(t, a, nil, "after"); err != nil || len(res.Evidence) != 2 {
		t.Errorf("after a cancelled run: %q %v", keys(res), err)
	}
	s.Close()
	if _, err := analyze(t, a, nil, "closed"); err == nil {
		t.Error("a run after Close")
	}
}

// TestUse: only engines are adapters; two whose names are one in a key
// cannot both run; a plugin whose manifest changed is a new adapter.
func TestUse(t *testing.T) {
	dir := t.TempDir()
	load := func(name, kind string, more ...string) *plugin.Manifest {
		m, err := plugin.Load(plugintest.Install(t, dir, name, "ok", plugintest.Manifest(name, kind, more...)))
		if err != nil {
			t.Fatal(err)
		}
		return m
	}
	a, b, v := load("my-eng", "engine"), load("my_eng", "engine"), load("a-view", "view")
	s := engines.New(engines.Options{})
	defer s.Close()
	r := engine.NewRouter()
	if err := s.Bind(r); err != nil {
		t.Fatal(err)
	}
	refused := s.Use([]*plugin.Manifest{a, v, b})
	if got := strings.Join(s.Names(), ","); got != "my-eng" {
		t.Errorf("on: %s", got)
	}
	if len(refused) != 1 || refused[0].Plugin != "my_eng" || !strings.Contains(refused[0].Err.Error(), "feature:plugin.my_eng.…, which are the plugin my-eng's") {
		t.Errorf("refused %+v", refused)
	}
	if got := strings.Join(r.Slots(), ","); got != "plugin.my-eng" {
		t.Errorf("slots %s", got)
	}
	first, _ := s.Engine("my-eng")
	s.Use([]*plugin.Manifest{a})
	if same, _ := s.Engine("my-eng"); same != first {
		t.Error("the adapter was replaced though nothing changed")
	}
	a2 := load("my-eng", "engine", "[limits]\ntimeout_ms = 900")
	s.Use([]*plugin.Manifest{a2, b})
	if next, _ := s.Engine("my-eng"); next == first {
		t.Error("the adapter was kept though its manifest changed")
	}
	if got := strings.Join(r.Slots(), ","); got != "plugin.my-eng" {
		t.Errorf("slots after the change: %s", got)
	}
	s.Use([]*plugin.Manifest{b})
	if got := strings.Join(r.Slots(), ","); got != "plugin.my_eng" {
		t.Errorf("slots with the other one: %s", got)
	}
}

// TestScaffoldEngine: the engine `plugin new` writes builds and, run by
// the adapter, emits evidence that is kept.
func TestScaffoldEngine(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "my-engine")
	if _, err := plugin.Scaffold(dir, plugin.Engine, plugin.Exec); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("go", "build", ".")
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GOWORK=off", "GOFLAGS=-mod=mod")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, out)
	}
	m, err := plugin.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	a, _ := newSet(t, m).Engine("my-engine")
	res, err := analyze(t, a, nil, "\x7fELF and the rest")
	if err != nil || keys(res) != "feature:plugin.my_engine.magic=7f454c46" || len(res.Gaps) != 0 {
		t.Fatalf("%q %v %v", keys(res), res.Gaps, err)
	}
	if e := res.Evidence[0]; e.Value != `"\x7fELF"` || len(e.Spans) != 1 || e.Spans[0].Length != 4 || e.Spans[0].Label != "magic" {
		t.Errorf("%+v", e)
	}
	if res, err := analyze(t, a, nil, ""); err != nil || len(res.Evidence) != 0 {
		t.Errorf("an empty buffer: %q %v", keys(res), err)
	}
}
