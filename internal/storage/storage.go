// Package storage is what the home's stores take on disk, and the three
// things done to them from Settings' STORAGE (card
// C-5) and the command line: index.db compacted (index.DB.Compact, the
// code of `staticbench index compact`), a backup of it removed
// (index.RemoveBackup, `index remove-backup`), and the result cache kept
// under its cap (engine.ResultCache.Evict, `cache prune`). Measure only
// reads: `staticbench storage` prints it, Settings draws it.
package storage

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"staticbench/internal/config"
	"staticbench/internal/engine"
	"staticbench/internal/evidence"
	"staticbench/internal/index"
)

// Size is one store on disk: its bytes (the blocks it takes, as du counts
// them) and its files.
type Size struct {
	Path  string `json:"path"`
	Bytes int64  `json:"bytes"`
	Files int    `json:"files"`
}

// Cache is cache/: the result packs, which the cap holds (Evict), and the
// rest (compiled rules, wasm builds, the agent's replies, derived-buffer
// lists, stray files), which it does not.
type Cache struct {
	Size
	Packs     int   `json:"packs"`
	PackBytes int64 `json:"pack_bytes"`
	Cap       int64 `json:"cap"`
}

// Other is Bytes - PackBytes: what the cap does not count.
func (c Cache) Other() int64 { return max(c.Bytes-c.PackBytes, 0) }

// Report is the home's storage.
type Report struct {
	Home string `json:"home"`
	// Index is index.db as index.DB.Stats measures it; IndexErr why it
	// could not be (no index: Index.Path is "").
	Index    index.FileStats `json:"index"`
	IndexErr string          `json:"index_error,omitempty"`
	Backups  []index.Backup  `json:"backups"`
	Store    Size            `json:"store"`
	Cache    Cache           `json:"cache"`
	Chaff    Size            `json:"chaff"`
	// Rest is everything else in the home: cases, rule sets, plugins,
	// the agent's answers, settings.
	Rest     Size          `json:"rest"`
	DiskFree int64         `json:"disk_free"` // on the home's volume; -1 unknown
	Elapsed  time.Duration `json:"elapsed_ns"`
}

// Total is every store's bytes.
func (r Report) Total() int64 {
	t := r.Index.Bytes + r.Index.WALBytes + r.Store.Bytes + r.Cache.Bytes + r.Chaff.Bytes + r.Rest.Bytes
	for _, b := range r.Backups {
		t += b.Bytes
	}
	return t
}

// Workers walk a store's top folders at once: the store is 256 folders of
// files, and on the real home (588,876 files, 211 GB) one walker takes
// 8 s, as du does.
const Workers = 4

// Measure measures the home's stores. db is the open index (nil: index.db
// is only stat'ed); cacheCap the result cache's cap (0: the default). It
// reads, never writes, and stops when ctx does.
func Measure(ctx context.Context, paths config.Paths, db *index.DB, cacheCap int64) (Report, error) {
	start := time.Now()
	r := Report{Home: paths.Home, DiskFree: -1}
	if cacheCap <= 0 {
		cacheCap = engine.DefaultCacheCap
	}
	r.Cache.Cap = cacheCap
	switch st, err := indexStats(ctx, paths.Index, db); {
	case errors.Is(err, fs.ErrNotExist):
	case err != nil:
		r.IndexErr = err.Error()
		r.Index.Path = paths.Index
	default:
		r.Index = st
	}
	bs, err := index.Backups(paths.Index)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return r, err
	}
	r.Backups = bs
	var mu sync.Mutex
	var firstErr error
	var wg sync.WaitGroup
	walk := func(dst *Size, root string, skip func(string) bool) {
		wg.Go(func() {
			s, err := du(ctx, root, skip)
			mu.Lock()
			defer mu.Unlock()
			*dst = s
			if err != nil && firstErr == nil {
				firstErr = err
			}
		})
	}
	walk(&r.Store, paths.Store, nil)
	walk(&r.Cache.Size, paths.Cache, nil)
	walk(&r.Chaff, paths.Chaff, nil)
	own := []string{paths.Store, paths.Cache, paths.Chaff, paths.Index, paths.Index + "-wal", paths.Index + "-shm"}
	for _, b := range bs {
		own = append(own, b.Path)
	}
	walk(&r.Rest, paths.Home, func(p string) bool { return slices.Contains(own, p) })
	wg.Wait()
	if firstErr != nil {
		return r, firstErr
	}
	packs, err := engine.NewResultCache(paths.Cache).Packs(nil)
	if err != nil {
		return r, err
	}
	r.Cache.Packs = len(packs)
	for _, p := range packs {
		r.Cache.PackBytes += p.Size
	}
	r.DiskFree = diskFree(paths.Home)
	r.Elapsed = time.Since(start)
	return r, ctx.Err()
}

func indexStats(ctx context.Context, path string, db *index.DB) (index.FileStats, error) {
	if db != nil {
		return db.Stats(ctx)
	}
	fi, err := os.Stat(path)
	if err != nil {
		return index.FileStats{}, err
	}
	st := index.FileStats{Path: path, Bytes: fi.Size()}
	if fi, err := os.Stat(path + "-wal"); err == nil {
		st.WALBytes = fi.Size()
	}
	return st, nil
}

// du is the blocks and files under root, a link to a folder at root
// followed (a home whose store is elsewhere) and none below it. skip
// names paths left out. Its top folders are walked by Workers at once.
func du(ctx context.Context, root string, skip func(string) bool) (Size, error) {
	s := Size{Path: root}
	real, err := filepath.EvalSymlinks(root)
	if errors.Is(err, fs.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return s, err
	}
	ents, err := os.ReadDir(real)
	if err != nil {
		return s, err
	}
	var mu sync.Mutex
	var top int64
	var topN int
	work := make(chan string)
	var wg sync.WaitGroup
	for range Workers {
		wg.Go(func() {
			for dir := range work {
				b, n := walkDir(ctx, dir)
				mu.Lock()
				s.Bytes += b
				s.Files += n
				mu.Unlock()
			}
		})
	}
	for _, e := range ents {
		p := filepath.Join(real, e.Name())
		if skip != nil && skip(filepath.Join(root, e.Name())) {
			continue
		}
		if e.IsDir() {
			select {
			case work <- p:
			case <-ctx.Done():
			}
			continue
		}
		if fi, err := e.Info(); err == nil {
			top += blocks(fi)
			topN++
		}
	}
	close(work)
	wg.Wait()
	s.Bytes += top // the files at root, counted here while the workers add theirs under mu
	s.Files += topN
	return s, ctx.Err()
}

// walkDir is the blocks and files under dir; an entry that cannot be read
// is not counted.
func walkDir(ctx context.Context, dir string) (int64, int) {
	var b int64
	var n int
	_ = filepath.WalkDir(dir, func(_ string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil //nolint:nilerr // what cannot be read is not counted
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		fi, err := d.Info()
		if err != nil {
			return nil //nolint:nilerr // gone since the folder was read
		}
		b += blocks(fi)
		if !d.IsDir() {
			n++
		}
		return nil
	})
	return b, n
}

// blocks is what a file takes on disk.
func blocks(fi fs.FileInfo) int64 {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return st.Blocks * 512
	}
	return fi.Size()
}

func diskFree(dir string) int64 {
	var fs syscall.Statfs_t
	if err := syscall.Statfs(dir, &fs); err != nil {
		return -1
	}
	return int64(fs.Bavail) * int64(fs.Bsize) //nolint:gosec,unconvert // block counts fit; Bsize is an int64 already on Linux
}

// CapSteps are the caps Settings steps the result cache through, in MiB:
// Enter raises it, and from the largest back to the smallest.
var CapSteps = []int{512, 1024, 2048, 4096, 8192, 16384}

// DefaultCapMB is engine.DefaultCacheCap in MiB: ui.toml's cache_cap_mb
// when it is not set.
const DefaultCapMB = engine.DefaultCacheCap >> 20

// NextCap is the step after mb (0: the default).
func NextCap(mb int) int {
	if mb <= 0 {
		mb = DefaultCapMB
	}
	for _, s := range CapSteps {
		if s > mb {
			return s
		}
	}
	return CapSteps[0]
}

// Home is a home's storage as the app works on it: Settings' STORAGE
// calls it from jobs.
type Home struct {
	Paths config.Paths
	DB    *index.DB           // nil: no index open (nothing to compact)
	Cache *engine.ResultCache // the app's result cache; nil: one over Paths.Cache
}

// ErrNoIndex: there is no open index to compact.
var ErrNoIndex = errors.New("no index is open in this staticbench")

func (h *Home) cache() *engine.ResultCache {
	if h.Cache == nil {
		h.Cache = engine.NewResultCache(h.Paths.Cache)
	}
	return h.Cache
}

// Compactable reports whether there is an index to compact.
func (h *Home) Compactable() bool { return h.DB != nil }

// Measure is Measure of this home, under the cache's cap.
func (h *Home) Measure(ctx context.Context) (Report, error) {
	return Measure(ctx, h.Paths, h.DB, h.cache().CapBytes())
}

// Compact is index.DB.Compact (`staticbench index compact`): VACUUM in
// place, which another staticbench's writer waits for and its readers do
// not; it refuses without room, and a cancel (ctx) rolls it back. A
// writer of another staticbench that holds the index longer than the
// busy timeout makes it fail as locked (ErrLocked), and nothing changes.
func (h *Home) Compact(ctx context.Context) (before, after index.FileStats, err error) {
	if h.DB == nil {
		return before, after, ErrNoIndex
	}
	before, after, err = h.DB.Compact(ctx)
	switch {
	case err != nil && ctx.Err() != nil:
		err = ctx.Err() // SQLite's interrupt: the VACUUM rolled back
	case err != nil && strings.Contains(err.Error(), "database is locked"):
		err = ErrLocked
	}
	return before, after, err
}

// ErrLocked: another program held index.db's write lock past the busy
// timeout.
var ErrLocked = errors.New("another staticbench is writing to the index (a corpus pass?): compact it when that is done")

// RemoveBackup is index.RemoveBackup (`staticbench index remove-backup`):
// only a file Backups lists is removed.
func (h *Home) RemoveBackup(name string) (index.Backup, error) {
	return index.RemoveBackup(h.Paths.Index, name)
}

// SetCacheCap sets the result cache's cap (bytes; 0 the default).
func (h *Home) SetCacheCap(b int64) { h.cache().SetCap(b) }

// EvictCache removes the least recently used packs until the cache is
// under its cap; keep names the samples that stay (the open tabs').
func (h *Home) EvictCache(ctx context.Context, keep func(evidence.BufferID) bool) (engine.EvictStats, error) {
	if err := ctx.Err(); err != nil {
		return engine.EvictStats{}, err
	}
	c := h.cache()
	return c.Evict(c.CapBytes(), keep)
}

// Human writes a size as Settings does: 1.5 GB, 12.0 MB, 640 KB (powers
// of 1024).
func Human(n int64) string {
	switch {
	case n >= 1<<30:
		return fmt.Sprintf("%.1f GB", float64(n)/(1<<30))
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MB", float64(n)/(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%d KB", n>>10)
	}
	return fmt.Sprintf("%d B", n)
}
