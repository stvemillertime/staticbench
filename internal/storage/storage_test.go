package storage

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"staticbench/internal/config"
	"staticbench/internal/engine"
	"staticbench/internal/evidence"
	"staticbench/internal/index"
)

// home is a throwaway home with a store, a cache of packs, chaff, a case
// and an index with a backup beside it.
func home(t *testing.T) (config.Paths, *index.DB) {
	t.Helper()
	p := config.PathsFor(t.TempDir())
	if err := p.Ensure(); err != nil {
		t.Fatal(err)
	}
	put := func(path string, n int) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, make([]byte, n), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for i := range 3 {
		h := sum(i)
		put(filepath.Join(p.Store, h[:2], h[2:4], h), 64<<10)
	}
	for i := range 4 {
		h := sum(100 + i)
		put(filepath.Join(p.Cache, h[:2], h+engine.PackExt), 100<<10)
		at := time.Now().Add(time.Duration(i-10) * time.Hour) // pack 0 the least recently used
		if err := os.Chtimes(filepath.Join(p.Cache, h[:2], h+engine.PackExt), at, at); err != nil {
			t.Fatal(err)
		}
	}
	put(filepath.Join(p.Cache, "rules", "prod", "x.yrx"), 8<<10)
	put(filepath.Join(p.Chaff, "b1", "filter.bin"), 32<<10)
	put(filepath.Join(p.Cases, "a.case"), 1<<10)
	db, err := index.Open(context.Background(), p.Index)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	put(p.Index+".bak-7", 16<<10)
	return p, db
}

func sum(i int) string {
	h := sha256.Sum256([]byte{byte(i)})
	return hex.EncodeToString(h[:])
}

// TestMeasure: each store is sized apart, the
// cache's packs from the rest of cache/, and the rest of the home leaves
// out what is counted elsewhere.
func TestMeasure(t *testing.T) {
	p, db := home(t)
	r, err := Measure(context.Background(), p, db, 0)
	if err != nil {
		t.Fatal(err)
	}
	if r.Store.Files != 3 || r.Store.Bytes < 3*64<<10 {
		t.Errorf("store %+v", r.Store)
	}
	if r.Cache.Packs != 4 || r.Cache.PackBytes < 4*100<<10 || r.Cache.Other() < 8<<10 || r.Cache.Files != 5 {
		t.Errorf("cache %+v (other %d)", r.Cache, r.Cache.Other())
	}
	if r.Cache.Cap != engine.DefaultCacheCap {
		t.Errorf("cap %d", r.Cache.Cap)
	}
	if r.Chaff.Files != 1 || len(r.Backups) != 1 || r.Backups[0].Version != 7 {
		t.Errorf("chaff %+v backups %+v", r.Chaff, r.Backups)
	}
	if r.Index.Path != p.Index || r.Index.Pages == 0 || r.IndexErr != "" {
		t.Errorf("index %+v %q", r.Index, r.IndexErr)
	}
	// The rest: the case (and Ensure's empty folders), not the store,
	// cache, chaff, index or backup.
	if r.Rest.Files != 1 || r.Rest.Bytes >= 64<<10 {
		t.Errorf("rest %+v", r.Rest)
	}
	if r.Total() < r.Store.Bytes+r.Cache.Bytes+r.Chaff.Bytes+r.Backups[0].Bytes || r.DiskFree <= 0 {
		t.Errorf("total %d, free %d", r.Total(), r.DiskFree)
	}
	// Without the index open, it is stat'ed.
	r, err = Measure(context.Background(), p, nil, 1<<20)
	if err != nil || r.Index.Bytes == 0 || r.Index.Pages != 0 || r.Cache.Cap != 1<<20 {
		t.Errorf("stat'ed index %+v, %v", r.Index, err)
	}
	// An empty home measures as nothing.
	e := config.PathsFor(t.TempDir())
	if r, err := Measure(context.Background(), e, nil, 0); err != nil || r.Index.Path != "" || r.Total() != 0 {
		t.Errorf("empty home %+v %v", r, err)
	}
	// A cancelled measure says so.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := Measure(ctx, p, db, 0); !errors.Is(err, context.Canceled) {
		t.Errorf("cancelled: %v", err)
	}
}

// TestHomeActions: compact (and a cancelled one, which leaves the index
// usable), remove a backup (only one that is listed), and the cache's
// cap with LRU eviction that keeps the samples asked for.
func TestHomeActions(t *testing.T) {
	p, db := home(t)
	h := &Home{Paths: p, DB: db}
	ctx := context.Background()
	if !h.Compactable() || (&Home{Paths: p}).Compactable() {
		t.Error("Compactable")
	}
	if _, _, err := (&Home{Paths: p}).Compact(ctx); !errors.Is(err, ErrNoIndex) {
		t.Errorf("no index: %v", err)
	}
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	if _, _, err := h.Compact(cctx); err == nil {
		t.Error("a cancelled compact did not fail")
	}
	before, after, err := h.Compact(ctx)
	if err != nil || before.Pages == 0 || after.FreePages != 0 {
		t.Fatalf("compact %+v → %+v: %v", before, after, err)
	}
	if _, err := db.Stats(ctx); err != nil {
		t.Errorf("the index after compacts: %v", err)
	}

	if _, err := h.RemoveBackup("index.db"); !errors.Is(err, index.ErrNotBackup) {
		t.Errorf("removing the index itself: %v", err)
	}
	if b, err := h.RemoveBackup("index.db.bak-7"); err != nil || b.Version != 7 {
		t.Errorf("remove: %+v %v", b, err)
	}
	if _, err := os.Stat(p.Index + ".bak-7"); !os.IsNotExist(err) {
		t.Errorf("the backup is still there: %v", err)
	}
	if _, err := os.Stat(p.Index); err != nil {
		t.Errorf("the index is gone: %v", err)
	}

	// The cap: 4 packs of ~100 KB under a cap of 250 KB keep the two
	// used last, but the oldest is an open tab's and stays.
	h.SetCacheCap(250 << 10)
	if r, err := h.Measure(ctx); err != nil || r.Cache.Cap != 250<<10 {
		t.Errorf("cap %d, %v", r.Cache.Cap, err)
	}
	var keep evidence.BufferID
	b, _ := hex.DecodeString(sum(100))
	copy(keep[:], b)
	ev, err := h.EvictCache(ctx, func(id evidence.BufferID) bool { return id == keep })
	if err != nil || ev.Removed != 2 || ev.Kept != 2 {
		t.Errorf("evict %+v %v", ev, err)
	}
	if _, err := os.Stat(filepath.Join(p.Cache, sum(100)[:2], sum(100)+engine.PackExt)); err != nil {
		t.Errorf("the kept pack was removed: %v", err)
	}
	for _, i := range []int{101, 102} {
		if _, err := os.Stat(filepath.Join(p.Cache, sum(i)[:2], sum(i)+engine.PackExt)); !os.IsNotExist(err) {
			t.Errorf("pack %d (least recently used) stayed: %v", i, err)
		}
	}
	if _, err := os.Stat(filepath.Join(p.Cache, "rules", "prod", "x.yrx")); err != nil {
		t.Errorf("the compiled rules were evicted: %v", err)
	}
	h.SetCacheCap(0)
	if h.cache().CapBytes() != engine.DefaultCacheCap {
		t.Errorf("cap 0 is %d", h.cache().CapBytes())
	}
}

// TestCompactLocked: another program's write lock held past the busy
// timeout makes the compact fail as locked, and the index is unchanged.
func TestCompactLocked(t *testing.T) {
	if testing.Short() {
		t.Skip("waits out the 5 s busy timeout")
	}
	p, db := home(t)
	other, err := index.Open(context.Background(), p.Index)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = other.Close() }()
	hold := make(chan struct{})
	held := make(chan struct{})
	go func() {
		_ = other.Write(context.Background(), func(*index.Tx) error {
			close(held)
			<-hold
			return nil
		})
	}()
	<-held
	_, _, err = (&Home{Paths: p, DB: db}).Compact(context.Background())
	close(hold)
	if !errors.Is(err, ErrLocked) {
		t.Errorf("compact under another writer: %v", err)
	}
}

func TestNextCap(t *testing.T) {
	for _, c := range [][2]int{{0, 4096}, {2048, 4096}, {512, 1024}, {16384, 512}, {3000, 4096}, {99999, 512}} {
		if got := NextCap(c[0]); got != c[1] {
			t.Errorf("NextCap(%d) = %d, want %d", c[0], got, c[1])
		}
	}
	if DefaultCapMB != 2048 {
		t.Errorf("default %d MiB", DefaultCapMB)
	}
}

// TestCompactCancelled: a compact cancelled while the VACUUM runs ends
// with the context's error, and the index keeps its data and compacts
// later.
func TestCompactCancelled(t *testing.T) {
	p, db := home(t)
	ctx := context.Background()
	var first int64
	if err := db.Write(ctx, func(tx *index.Tx) error {
		for i := range 40000 {
			id, err := tx.EnsureKeyString(ctx, "feature:test.k="+strconv.Itoa(i), "t", 0)
			if i == 0 {
				first = id
			}
			if err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	h := &Home{Paths: p, DB: db}
	for _, d := range []time.Duration{time.Millisecond, 5 * time.Millisecond, 20 * time.Millisecond} {
		cctx, cancel := context.WithTimeout(ctx, d)
		_, _, err := h.Compact(cctx)
		cancel()
		if err != nil && !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("a compact cancelled after %s: %v", d, err)
		}
	}
	if err := db.Write(ctx, func(tx *index.Tx) error {
		id, err := tx.EnsureKeyString(ctx, "feature:test.k=0", "t", 0)
		if err == nil && id != first {
			t.Errorf("the key is %d after the cancelled compacts, was %d", id, first)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := h.Compact(ctx); err != nil {
		t.Errorf("a compact after the cancelled ones: %v", err)
	}
}
