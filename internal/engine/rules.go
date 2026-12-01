package engine

import (
	"context"
	"path/filepath"
	"sync"
	"time"

	"staticbench/internal/rulesets"
)

// LoadedSet is a compiled rule set kept in memory with its scanner pool.
type LoadedSet struct {
	*rulesets.Compiled
	Pool *rulesets.Pool
}

// RuleSets keeps compiled rule sets in memory for the life of the process.
// Loading 10,000 rules from the compiled cache costs ~0.35 s (YARA-X
// rebuilds its code on ReadFrom), so
// the file cache is only for restarts and each set is loaded once. The
// first load of any set runs rulesets.EnsureProd, since every set compiles
// against the prod prelude. Safe for concurrent use; loads are serialized.
type RuleSets struct {
	rulesetsDir string
	cacheDir    string
	poolSize    int
	timeout     time.Duration

	mu    sync.Mutex
	prod  *rulesets.ProdInit
	sets  map[string]*LoadedSet
	close bool
}

// NewRuleSets serves the sets under rulesetsDir (config.Paths.Rulesets)
// through the compiled cache in cacheDir (config.Paths.Compiled). poolSize
// and timeout are passed to rulesets.NewPool.
func NewRuleSets(rulesetsDir, cacheDir string, poolSize int, timeout time.Duration) *RuleSets {
	return &RuleSets{rulesetsDir: rulesetsDir, cacheDir: cacheDir, poolSize: poolSize, timeout: timeout, sets: map[string]*LoadedSet{}}
}

// Prod reports what EnsureProd did on the first load, or nil before it.
func (r *RuleSets) Prod() *rulesets.ProdInit {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.prod
}

// Get returns the named set, loading it on first use. Later calls return
// the same LoadedSet without touching the disk; Refresh picks up edits.
func (r *RuleSets) Get(ctx context.Context, name string) (*LoadedSet, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if ls, ok := r.sets[name]; ok {
		return ls, nil
	}
	ls, _, err := r.load(ctx, name)
	return ls, err
}

// Refresh re-reads the named set's sources and reloads it when its
// compiled_hash changed (a rule edit, a prelude edit, a YARA-X bump).
// changed is true when a new LoadedSet replaced the old one, whose pool is
// closed; scans already running on it finish normally, and its Rules are
// freed by their finalizer once nothing holds them.
func (r *RuleSets) Refresh(ctx context.Context, name string) (ls *LoadedSet, changed bool, err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.load(ctx, name)
}

func (r *RuleSets) load(ctx context.Context, name string) (*LoadedSet, bool, error) {
	if r.close {
		return nil, false, rulesets.ErrPoolClosed
	}
	if err := ctx.Err(); err != nil {
		return nil, false, err
	}
	prodDir := filepath.Join(r.rulesetsDir, rulesets.ProdName)
	if r.prod == nil {
		p, err := rulesets.EnsureProd(ctx, prodDir)
		if err != nil {
			return nil, false, err
		}
		r.prod = &p
	}
	set, err := rulesets.SetFor(r.rulesetsDir, name)
	if err != nil {
		return nil, false, err
	}
	src, err := rulesets.Load(set, filepath.Join(prodDir, rulesets.PreludeRel))
	if err != nil {
		return nil, false, err
	}
	old := r.sets[name]
	if old != nil && old.Key == src.Key {
		return old, false, nil
	}
	c, err := rulesets.Compile(src, r.cacheDir)
	if err != nil {
		return nil, false, err
	}
	ls := &LoadedSet{Compiled: c, Pool: rulesets.NewPool(c.Yara, r.poolSize, r.timeout)}
	r.sets[name] = ls
	if old != nil {
		// The old pool destroys its rules once its last scan returns; the
		// load does not wait for that (up to a scan's timeout).
		old.Pool.CloseLater()
	}
	return ls, true, nil
}

// Close closes every pool. Later loads fail with rulesets.ErrPoolClosed.
func (r *RuleSets) Close() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.close = true
	for _, ls := range r.sets {
		ls.Pool.Close()
	}
	r.sets = map[string]*LoadedSet{}
}
