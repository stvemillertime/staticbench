package adapters

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"staticbench/internal/engine"
	"staticbench/internal/engine/adapters/flosstest"
	"staticbench/internal/evidence"
	"staticbench/internal/runlog"
)

// TestFLOSSSteps: an install's ledger steps for every way its run ends.
// Whatever happens, the install's step is in the
// result with why; strx's step is the strings slot's, never the
// install's.
func TestFLOSSSteps(t *testing.T) {
	data, planted, text, base := stringsPE(t)
	fn := base + text.Addr
	canned := func(t *testing.T, deob bool) {
		c := flossCase{base: base, fn: fn, decodedAt: fn + 0x10, pc: fn + 0x4, outside: 0xdead0000, langOff: planted[0].Offset, deob: deob, global: fn + 0x20}
		flosstest.Canned(t, c.json())
	}
	run := func(t *testing.T, fl *FLOSS, cache *engine.ResultCache) (engine.Result, error) {
		t.Helper()
		path := filepath.Join(t.TempDir(), "s.exe")
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		buf := memBuf(data)
		return engine.Run(context.Background(), fl, cache, buf, engine.Hints{Format: buf.Format, Path: path}, nil)
	}
	step := func(t *testing.T, res engine.Result, id string) runlog.Step {
		t.Helper()
		s, ok := runlog.Find(res.Steps, id)
		if !ok {
			t.Fatalf("no step %s in %+v", id, res.Steps)
		}
		return s
	}
	fstep := FLOSSStep("floss")
	// strxOK: the install's result has nothing of strx's.
	strxOK := func(t *testing.T, res engine.Result) {
		t.Helper()
		if s, ok := runlog.Find(res.Steps, StepStrx); ok {
			t.Errorf("the install sent strx's step %+v", s)
		}
		for _, e := range res.Evidence {
			if e.Source != "floss" {
				t.Errorf("%q: source %q", e.Value, e.Source)
			}
		}
	}

	t.Run("ran", func(t *testing.T) {
		canned(t, true)
		fl, _ := fakeFLOSS(t, FLOSSOptions{})
		res, err := run(t, fl, nil)
		if err != nil {
			t.Fatal(err)
		}
		strxOK(t, res)
		s := step(t, res, fstep)
		if s.State != runlog.OK || s.Exit != "0" || s.Version != "3.2.0" || s.Elapsed <= 0 {
			t.Errorf("FLOSS step %+v", s)
		}
		// The command line is the one that ran, the sample's path aside.
		if len(s.Cmd) < 4 || s.Cmd[0] != flosstest.Binary(t) || s.Cmd[len(s.Cmd)-1] != SamplePlaceholder || s.Cmd[len(s.Cmd)-2] != "--" ||
			!slices.Contains(s.Cmd, "--only") || !slices.Contains(s.Cmd, "-j") {
			t.Errorf("command line %q", s.Cmd)
		}
		if !slices.Contains(s.Env, "FLOSS_CACHE_ENABLE=0") || !slices.Contains(s.Env, "unset FLOSS_LOAD_VIV_WORKSPACE") {
			t.Errorf("env %q", s.Env)
		}
		for _, p := range []string{StringStatic, StringStack, StringTight, StringDecoded} {
			if ps := step(t, res, fstep+"."+p); ps.Parent != fstep || ps.State != runlog.OK || !ps.Counted {
				t.Errorf("part %s: %+v", p, ps)
			}
		}
		if ps := step(t, res, fstep+".stack"); ps.Count == 0 {
			t.Errorf("stack part counts nothing: %+v", ps)
		}
		// FLOSS 3 has no language pass and no XOR scan: neither is a gap.
		for _, p := range []string{"language", "xor"} {
			if ps := step(t, res, fstep+"."+p); ps.State != runlog.NA || ps.Why == "" {
				t.Errorf("part %s: %+v", p, ps)
			}
		}
	})
	t.Run("deobfuscation skipped", func(t *testing.T) {
		canned(t, false)
		fl, _ := fakeFLOSS(t, FLOSSOptions{})
		res, err := run(t, fl, nil)
		if err != nil {
			t.Fatal(err)
		}
		if s := step(t, res, fstep); s.State != runlog.Partial || !strings.Contains(s.Why, "decoded: FLOSS skipped it") {
			t.Errorf("FLOSS step %+v", s)
		}
		if ps := step(t, res, fstep+".decoded"); ps.State != runlog.Partial {
			t.Errorf("decoded part %+v", ps)
		}
		if ps := step(t, res, fstep+".static"); ps.State != runlog.OK {
			t.Errorf("static part %+v", ps)
		}
	})
	t.Run("missing", func(t *testing.T) {
		res, err := run(t, NewFLOSS(FLOSSOptions{Binary: "no-floss-on-path"}), nil)
		if err != nil {
			t.Fatal(err)
		}
		strxOK(t, res)
		if s := step(t, res, fstep); s.State != runlog.Partial || s.Why != "FLOSS not installed" || len(s.Cmd) != 0 {
			t.Errorf("FLOSS step %+v", s)
		}
		if len(res.Gaps) != 1 || res.Gaps[0].Engine != FLOSSSlot("floss") || res.Gaps[0].Reason != evidence.GapPartial || res.Gaps[0].Detail != "not run: FLOSS not installed" {
			t.Errorf("gaps %+v", res.Gaps)
		}
	})
	t.Run("timeout", func(t *testing.T) {
		canned(t, true)
		t.Setenv("FAKEFLOSS_SLEEP", "30s")
		fl, _ := fakeFLOSS(t, FLOSSOptions{Timeout: 300 * time.Millisecond})
		fl.Probe() // the probe sleeps too: not inside the run's timeout
		res, err := run(t, fl, nil)
		if err != nil {
			t.Fatal(err)
		}
		strxOK(t, res)
		if s := step(t, res, fstep); s.State != runlog.Partial || !strings.Contains(s.Why, "timed out after 300ms") || len(s.Cmd) == 0 || s.Exit != "killed" {
			t.Errorf("FLOSS step %+v", s)
		}
		if len(res.Gaps) != 1 || res.Gaps[0].Engine != FLOSSSlot("floss") || res.Gaps[0].Reason != evidence.GapPartial || res.Gaps[0].Detail != "timed out after 300ms" {
			t.Errorf("gaps %+v", res.Gaps)
		}
	})
	t.Run("exit 1", func(t *testing.T) {
		t.Setenv("FAKEFLOSS_EXIT", "1")
		fl, _ := fakeFLOSS(t, FLOSSOptions{})
		res, err := run(t, fl, nil)
		if err == nil {
			t.Fatal("a FLOSS that exits 1 is not an error")
		}
		strxOK(t, res)
		if s := step(t, res, fstep); s.State != runlog.Failed || s.Exit != "1" || !strings.Contains(s.Why, "canned failure") || len(s.Cmd) == 0 {
			t.Errorf("FLOSS step %+v", s)
		}
	})
	t.Run("bad JSON", func(t *testing.T) {
		flosstest.Canned(t, "{not json")
		fl, _ := fakeFLOSS(t, FLOSSOptions{})
		res, err := run(t, fl, nil)
		if err == nil {
			t.Fatal("output that is not JSON is not an error")
		}
		if s := step(t, res, fstep); s.State != runlog.Failed || !strings.Contains(s.Why, "not FLOSS's JSON") {
			t.Errorf("FLOSS step %+v", s)
		}
	})
	t.Run("a replay keeps how it ran", func(t *testing.T) {
		canned(t, true)
		fl, _ := fakeFLOSS(t, FLOSSOptions{})
		cache := engine.NewResultCache(t.TempDir())
		first, err := run(t, fl, cache)
		if err != nil {
			t.Fatal(err)
		}
		t.Setenv("FAKEFLOSS_EXIT", "9") // a second run would fail: this one must be the cache's
		again, err := run(t, fl, cache)
		if err != nil {
			t.Fatal(err)
		}
		a, b := step(t, first, fstep), step(t, again, fstep)
		if !slices.Equal(a.Cmd, b.Cmd) || len(b.Cmd) == 0 || b.Version != a.Version || b.State != runlog.OK || len(again.Steps) != len(first.Steps) {
			t.Errorf("replayed steps differ:\n first %+v\n again %+v", first.Steps, again.Steps)
		}
	})
	t.Run("strx's own", func(t *testing.T) {
		buf := memBuf(data)
		res, err := engine.Run(context.Background(), NewStrx(), nil, buf, engine.Hints{Format: buf.Format}, nil)
		if err != nil {
			t.Fatal(err)
		}
		if s := step(t, res, StepStrx); s.State != runlog.OK || !s.Counted || s.Count == 0 || s.Version != StrxVersion || len(res.Steps) != 1 {
			t.Errorf("strx steps %+v", res.Steps)
		}
	})
	t.Run("an install by another name", func(t *testing.T) {
		canned(t, true)
		fl, _ := fakeFLOSS(t, FLOSSOptions{Name: "Mine"})
		res, err := run(t, fl, nil)
		if err != nil {
			t.Fatal(err)
		}
		s := step(t, res, FLOSSStep("mine"))
		if s.Label != "mine" || s.Link == nil || s.Link.Source != "mine" || s.State != runlog.OK {
			t.Errorf("step %+v", s)
		}
		if ps := step(t, res, FLOSSStep("mine")+".stack"); ps.Parent != FLOSSStep("mine") {
			t.Errorf("part %+v", ps)
		}
		for _, e := range res.Evidence {
			if e.Source != "mine" {
				t.Fatalf("%q: source %q", e.Value, e.Source)
			}
		}
	})
}
