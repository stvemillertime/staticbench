package engine

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"staticbench/internal/evidence"
	"staticbench/internal/runlog"
)

func packEvidence(t testing.TB, self evidence.BufferID, n int) []evidence.Evidence {
	t.Helper()
	other := evidence.BufferID(sha256.Sum256([]byte("other")))
	out := make([]evidence.Evidence, n)
	for i := range out {
		k, err := evidence.FeatureKey("pe.sections.name", fmt.Sprintf(".s%d", i))
		if err != nil {
			t.Fatal(err)
		}
		e := evidence.New(k, []string{"pe", "elf", ""}[i%3], fmt.Sprintf(".s%d", i))
		switch i % 4 {
		case 0:
			e.Spans = []evidence.Span{{BufferID: self, Offset: int64(i), Length: 8, Label: "section"}}
			e.Meta = map[string]string{"path": "pe.sections.name", "mirror": "1"}
		case 1:
			e.Spans = []evidence.Span{{BufferID: other, Offset: -1, Length: 0}, {BufferID: self, Offset: 1 << 40, Length: 3}}
		case 2:
			c, _ := evidence.FeatureKey("pe.sections.md5", "00")
			e.Children = []evidence.Evidence{evidence.New(c, "pe", "00"), {Key: "x", Meta: map[string]string{"a": ""},
				Children: []evidence.Evidence{{Key: "deep", Spans: []evidence.Span{{BufferID: self, Length: 1}}}}}}
		}
		out[i] = e
	}
	return out
}

// TestPackRoundTrip: every field of Evidence and Gap comes back from a
// pack, over more than one chunk, and Replay gives at most ReplayBatch
// at a time.
func TestPackRoundTrip(t *testing.T) {
	c := NewResultCache(t.TempDir())
	self := evidence.BufferID(sha256.Sum256([]byte("self")))
	ev := packEvidence(t, self, 2*ReplayBatch+7)
	gaps := []evidence.Gap{{Engine: "strings", Reason: evidence.GapStaticOnly, Detail: "static only"}, {Engine: "x", Reason: evidence.GapUnsupported}}
	k := ResultKey{Sample: self, Slot: "strings", Name: "strx", Version: "3", Config: "c"}
	w, err := c.Writer(k)
	if err != nil {
		t.Fatal(err)
	}
	// Batches of odd sizes are coalesced into whole chunks.
	for i := 0; i < len(ev); i += 333 {
		if err := w.Add(ev[i:min(i+333, len(ev))]); err != nil {
			t.Fatal(err)
		}
	}
	for _, g := range gaps {
		w.Gap(g)
	}
	if err := w.Commit(); err != nil {
		t.Fatal(err)
	}
	var got []evidence.Evidence
	var sizes []int
	gg, ok, err := c.Replay(k, func(b []evidence.Evidence) error {
		sizes = append(sizes, len(b))
		got = append(got, b...)
		return nil
	})
	if !ok || err != nil {
		t.Fatalf("ok %v err %v", ok, err)
	}
	if !reflect.DeepEqual(got, ev) {
		for i := range ev {
			if !reflect.DeepEqual(got[i], ev[i]) {
				t.Fatalf("evidence %d:\n got %+v\nwant %+v", i, got[i], ev[i])
			}
		}
		t.Fatalf("got %d evidence, want %d", len(got), len(ev))
	}
	if !reflect.DeepEqual(gg, gaps) {
		t.Errorf("gaps %+v, want %+v", gg, gaps)
	}
	if want := []int{ReplayBatch, ReplayBatch, 7}; !reflect.DeepEqual(sizes, want) {
		t.Errorf("chunks %v, want %v", sizes, want)
	}
	// A second slot keeps the first; replacing the first keeps the second.
	k2 := k
	k2.Slot, k2.Name = "features", "yarax"
	if err := c.Put(k2, Result{Evidence: ev[:5]}); err != nil {
		t.Fatal(err)
	}
	if err := c.Put(k, Result{Evidence: ev[:3]}); err != nil {
		t.Fatal(err)
	}
	if r, ok, _ := c.Get(k2); !ok || len(r.Evidence) != 5 {
		t.Errorf("features slot after the strings slot was replaced: ok %v, %d", ok, len(r.Evidence))
	}
	if r, ok, _ := c.Get(k); !ok || len(r.Evidence) != 3 {
		t.Errorf("strings slot replaced: ok %v, %d", ok, len(r.Evidence))
	}
}

// TestPackClipsOldRegionLabels: a pack written before labels were cut
// holds a hostile tree's region labels whole (16,000 characters each on
// 33ab87d5…); they replay cut as a fresh run cuts them, and every other
// kind's labels come back as they were written.
func TestPackClipsOldRegionLabels(t *testing.T) {
	c := NewResultCache(t.TempDir())
	self := evidence.BufferID(sha256.Sum256([]byte("self")))
	long := strings.Repeat("\u3d56\u6124", 4000) + "/0/0"
	rk, err := evidence.RegionKey("resource", []byte("bytes"))
	if err != nil {
		t.Fatal(err)
	}
	region := evidence.New(rk, "sb.pe", long)
	for i := range 3 {
		region.Spans = append(region.Spans, evidence.Span{BufferID: self, Offset: int64(i), Length: 5, Label: long})
	}
	fk, _ := evidence.FeatureKey("pe.sections.name", ".text")
	feature := evidence.New(fk, "pe", ".text")
	feature.Spans = []evidence.Span{{BufferID: self, Offset: 9, Length: 1, Label: long}}
	k := ResultKey{Sample: self, Slot: "features", Name: "yarax-dump", Version: "1", Config: "features/8"}
	if err := c.Put(k, Result{Evidence: []evidence.Evidence{region, feature}}); err != nil {
		t.Fatal(err)
	}
	r, ok, err := c.Get(k)
	if !ok || err != nil || len(r.Evidence) != 2 {
		t.Fatalf("ok %v err %v, %d evidence", ok, err, len(r.Evidence))
	}
	want := evidence.ClipRegionLabel(long)
	if utf8.RuneCountInString(want) != evidence.MaxRegionLabel+1 {
		t.Fatalf("the clip is %d characters", utf8.RuneCountInString(want))
	}
	got := r.Evidence[0]
	if got.Value != want {
		t.Errorf("region value %d bytes, want %d", len(got.Value), len(want))
	}
	for _, sp := range got.Spans {
		if sp.Label != want {
			t.Errorf("region span label %d bytes, want %d", len(sp.Label), len(want))
		}
	}
	if r.Evidence[1].Spans[0].Label != long {
		t.Error("a feature's span label was cut: only a region's is")
	}
}

// TestPackTornIsMiss: a pack cut short or with a flipped byte is a miss
// and is removed.
func TestPackTornIsMiss(t *testing.T) {
	c := NewResultCache(t.TempDir())
	self := evidence.BufferID(sha256.Sum256([]byte("torn")))
	k := ResultKey{Sample: self, Slot: "features", Name: "x", Version: "1"}
	if err := c.Put(k, Result{Evidence: packEvidence(t, self, 50)}); err != nil {
		t.Fatal(err)
	}
	p := c.PackPath(self)
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range [][]byte{b[:len(b)-9], append(append([]byte{}, b[:len(b)-5]...), b[len(b)-5]^0xff, 0, 0, 0, 0)} {
		if err := os.WriteFile(p, bad, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, ok, err := c.Get(k); ok || err != nil {
			t.Errorf("torn pack: ok %v err %v", ok, err)
		}
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Error("torn pack not removed")
		}
	}
}

// TestEvictLRU: eviction removes the least recently used packs first,
// keeps what keep names, and leaves the cache's other files alone.
func TestEvictLRU(t *testing.T) {
	dir := t.TempDir()
	c := NewResultCache(dir)
	var ids []evidence.BufferID
	for i := range 4 {
		id := evidence.BufferID(sha256.Sum256(fmt.Appendf(nil, "lru%d", i)))
		ids = append(ids, id)
		if err := c.Put(ResultKey{Sample: id, Slot: "s", Name: "n", Version: "1"}, Result{Evidence: packEvidence(t, id, 200)}); err != nil {
			t.Fatal(err)
		}
		old := time.Now().Add(-time.Duration(10-i) * time.Hour)
		if err := os.Chtimes(c.PackPath(id), old, old); err != nil {
			t.Fatal(err)
		}
	}
	packs, err := c.Packs(nil)
	if err != nil || len(packs) != 4 {
		t.Fatalf("%d packs, %v", len(packs), err)
	}
	var total int64
	for _, p := range packs {
		total += p.Size
	}
	st, err := c.Evict(total-1, func(id evidence.BufferID) bool { return id == ids[0] })
	if err != nil {
		t.Fatal(err)
	}
	if st.Removed != 1 {
		t.Errorf("removed %d, want 1", st.Removed)
	}
	if _, err := os.Stat(c.PackPath(ids[0])); err != nil {
		t.Error("the kept (oldest) pack was evicted")
	}
	if _, err := os.Stat(c.PackPath(ids[1])); !os.IsNotExist(err) {
		t.Error("the least recently used pack that may go was kept")
	}
}

// TestRVSTOR008CacheWalkSkipsFinderFiles: the cache's walks skip
// Finder's .DS_Store files (259 of them in the real home's cache, R0):
// they are not packs, never counted or evicted, only reported as stray.
func TestRVSTOR008CacheWalkSkipsFinderFiles(t *testing.T) {
	dir := t.TempDir()
	c := NewResultCache(dir)
	id := evidence.BufferID(sha256.Sum256([]byte("ds")))
	if err := c.Put(ResultKey{Sample: id, Slot: "s", Name: "n", Version: "1"}, Result{}); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{filepath.Join(dir, ".DS_Store"), filepath.Join(c.Dir(id), ".DS_Store")} {
		if err := os.WriteFile(p, make([]byte, 8192), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	var stray []string
	packs, err := c.Packs(func(p string, _ os.DirEntry) { stray = append(stray, filepath.Base(p)) })
	if err != nil || len(packs) != 1 {
		t.Fatalf("%d packs, %v", len(packs), err)
	}
	if len(stray) != 1 || stray[0] != ".DS_Store" {
		t.Errorf("stray %v, want the folder's .DS_Store", stray)
	}
	if _, err := c.Evict(0, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(c.Dir(id), ".DS_Store")); err != nil {
		t.Error("evict removed a .DS_Store")
	}
}

// FuzzReplayPack: no pack bytes make Replay panic or hang.
func FuzzReplayPack(f *testing.F) {
	self := evidence.BufferID(sha256.Sum256([]byte("fuzz")))
	dir := f.TempDir()
	c := NewResultCache(dir)
	k := ResultKey{Sample: self, Slot: "s", Name: "n", Version: "1"}
	if err := c.Put(k, Result{Evidence: packEvidence(f, self, 20), Gaps: []evidence.Gap{{Engine: "s"}}}); err != nil {
		f.Fatal(err)
	}
	seed, err := os.ReadFile(c.PackPath(self))
	if err != nil {
		f.Fatal(err)
	}
	f.Add(seed)
	// A frame with ledger steps after its gaps.
	if err := c.Put(k, Result{Evidence: packEvidence(f, self, 3), Gaps: []evidence.Gap{{Engine: "s"}},
		Steps: []runlog.Step{{ID: "s.x", Group: "strings", Label: "x", State: runlog.Partial, Cmd: []string{"/bin/x", "--", "<sample>"}}}}); err != nil {
		f.Fatal(err)
	}
	if seed, err = os.ReadFile(c.PackPath(self)); err != nil {
		f.Fatal(err)
	}
	f.Add(seed)
	f.Add([]byte(packMagic))
	f.Fuzz(func(t *testing.T, b []byte) {
		if err := os.WriteFile(c.PackPath(self), b, 0o600); err != nil {
			t.Fatal(err)
		}
		_, _, _ = c.Replay(k, func([]evidence.Evidence) error { return nil })
	})
}

// TestPackSteps: a run's ledger steps are cached with it and come back
// on a replay; a frame written before steps were kept (one with none)
// reads as it did; a steps section that is not what was written is a
// corrupt frame, not a result without steps.
func TestPackSteps(t *testing.T) {
	self := evidence.BufferID(sha256.Sum256([]byte("steps")))
	c := NewResultCache(t.TempDir())
	k := ResultKey{Sample: self, Slot: "strings", Name: "floss", Version: "1"}
	steps := []runlog.Step{
		{ID: "strings.floss", Group: "strings", Label: "FLOSS", State: runlog.Partial, Why: "decoded: skipped", Version: "3.1.0",
			Count: 7, Counted: true, Unit: "strings", Elapsed: 1500 * time.Millisecond, Exit: "0",
			Cmd: []string{"/opt/floss", "-j", "--", "<sample>"}, Env: []string{"FLOSS_CACHE_ENABLE=0"}, Link: &runlog.Link{View: "strings", Source: "floss"}},
		{ID: "strings.floss.stack", Parent: "strings.floss", Group: "strings", Label: "stack", State: runlog.OK, Count: 7, Counted: true},
		{ID: "strings.floss.xor", Parent: "strings.floss", Group: "strings", Label: "xor", State: runlog.NA, Why: "flogg's"},
	}
	gaps := []evidence.Gap{{Engine: "strings", Reason: evidence.GapPartial, Detail: "x"}}
	if err := c.Put(k, Result{Evidence: packEvidence(t, self, 5), Gaps: gaps, Steps: steps}); err != nil {
		t.Fatal(err)
	}
	got, ok, err := c.Get(k)
	if !ok || err != nil {
		t.Fatalf("hit: ok %v err %v", ok, err)
	}
	if !reflect.DeepEqual(got.Steps, steps) || !slices.Equal(got.Gaps, gaps) || len(got.Evidence) != 5 {
		t.Errorf("round trip:\n got %+v\nwant %+v", got.Steps, steps)
	}
	// Replay, the older call, still gives the gaps alone.
	if g, ok, err := c.Replay(k, func([]evidence.Evidence) error { return nil }); !ok || err != nil || !slices.Equal(g, gaps) {
		t.Errorf("Replay: %v %v %v", g, ok, err)
	}
	// No steps: the frame ends at its gaps, as every frame did before.
	k2 := ResultKey{Sample: self, Slot: "features", Name: "n", Version: "1"}
	if err := c.Put(k2, Result{Evidence: packEvidence(t, self, 2), Gaps: gaps}); err != nil {
		t.Fatal(err)
	}
	if got, ok, err := c.Get(k2); !ok || err != nil || got.Steps != nil || len(got.Evidence) != 2 {
		t.Errorf("a frame with no steps: %+v %v %v", got.Steps, ok, err)
	}
	// The first slot's steps survived the second slot's write.
	if got, ok, _ := c.Get(k); !ok || len(got.Steps) != len(steps) {
		t.Errorf("steps after another slot was written: %+v", got.Steps)
	}
	// An unknown state word is not read as a success.
	var s runlog.State
	if err := s.UnmarshalText([]byte("brand-new")); err != nil || s != runlog.Partial {
		t.Errorf("unknown state reads as %s", s)
	}
}

// TestPrune: SBRC1 folders, old temporary files and the packs of samples
// nobody opened go; the kept sample's pack, fresh temporary files and
// .DS_Store stay.
func TestPrune(t *testing.T) {
	dir := t.TempDir()
	c := NewResultCache(dir)
	keep := evidence.BufferID(sha256.Sum256([]byte("keep")))
	drop := evidence.BufferID(sha256.Sum256([]byte("drop")))
	for _, id := range []evidence.BufferID{keep, drop} {
		if err := c.Put(ResultKey{Sample: id, Slot: "s", Name: "n", Version: "1"}, Result{}); err != nil {
			t.Fatal(err)
		}
	}
	legacy := filepath.Join(c.Dir(drop), drop.String())
	if err := os.MkdirAll(legacy, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(legacy, "features@yarax-dump.sbr"), []byte("SBRC1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	oldTmp, newTmp, ds := filepath.Join(c.Dir(keep), ".tmp-1"), filepath.Join(c.Dir(keep), ".tmp-2"), filepath.Join(c.Dir(keep), ".DS_Store")
	for _, p := range []string{oldTmp, newTmp, ds} {
		if err := os.WriteFile(p, nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	old := time.Now().Add(-2 * time.Hour)
	_ = os.Chtimes(oldTmp, old, old)
	st, err := c.Prune(func(id evidence.BufferID) bool { return id == keep }, false)
	if err != nil {
		t.Fatal(err)
	}
	if st.Legacy != 1 || st.LegacyFiles != 1 || st.Packs != 1 || st.Temp != 1 || st.Kept != 1 {
		t.Errorf("stats %+v", st)
	}
	for p, want := range map[string]bool{legacy: false, c.PackPath(drop): false, oldTmp: false, c.PackPath(keep): true, newTmp: true, ds: true} {
		if _, err := os.Stat(p); (err == nil) != want {
			t.Errorf("%s: exists %v, want %v", filepath.Base(p), err == nil, want)
		}
	}
}

// TestPackOldStaticOnlyGap: a strings gap written before GapStaticOnly
// (a partial gap whose text says "static only") comes back with that
// reason, so triage reads the reason, never the text.
func TestPackOldStaticOnlyGap(t *testing.T) {
	c := NewResultCache(t.TempDir())
	self := evidence.BufferID(sha256.Sum256([]byte("old")))
	k := ResultKey{Sample: self, Slot: "strings", Name: "strx", Version: "3", Config: "c"}
	w, err := c.Writer(k)
	if err != nil {
		t.Fatal(err)
	}
	w.Gap(evidence.Gap{Engine: "strings", Reason: evidence.GapPartial, Detail: "static only (FLOSS not installed)"})
	w.Gap(evidence.Gap{Engine: "strings", Reason: evidence.GapPartial, Detail: "FLOSS strings capped at 10 (2 dropped)"})
	if err := w.Commit(); err != nil {
		t.Fatal(err)
	}
	gg, ok, err := c.Replay(k, func([]evidence.Evidence) error { return nil })
	if err != nil || !ok || len(gg) != 2 {
		t.Fatalf("replay: %v %v %v", gg, ok, err)
	}
	if gg[0].Reason != evidence.GapStaticOnly || gg[1].Reason != evidence.GapPartial {
		t.Errorf("reasons %v, %v", gg[0].Reason, gg[1].Reason)
	}
}
