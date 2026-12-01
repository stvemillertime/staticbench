package rulesets

import (
	"context"
	"errors"
	"path/filepath"

	"staticbench/internal/index"
)

// ErrCompileFailed is returned by CompileAndSync when any rule set failed
// to compile; the other sets were still compiled and synced.
var ErrCompileFailed = errors.New("rulesets: compile failed")

// SetResult is one rule set's outcome, the `ruleset compile --json` record.
type SetResult struct {
	Set
	Files        int         `json:"files"`
	Rules        int         `json:"rules"`   // public rules, the ones with rule rows
	Private      int         `json:"private"` // private rules (no rows)
	CompiledHash string      `json:"compiled_hash,omitempty"`
	Cached       bool        `json:"cached"`
	ElapsedMS    float64     `json:"elapsed_ms"`
	Notes        []Note      `json:"notes"`
	Warnings     []Diag      `json:"warnings"`
	Errors       []Diag      `json:"errors,omitempty"`
	Sync         *SyncReport `json:"sync,omitempty"`
}

// BuildResult is the outcome of CompileAndSync.
type BuildResult struct {
	Prod     ProdInit    `json:"prod"`
	Rulesets []SetResult `json:"rulesets"`
}

// CompileAndSync makes sure the prod repo exists, then compiles every rule
// set under rulesetsDir (prod and the drafts), through the cache in
// cacheDir, and syncs each compiled set into the index. Compiled rules are
// not kept; callers that scan use Load, Compile and NewPool.
func CompileAndSync(ctx context.Context, db *index.DB, rulesetsDir, cacheDir string) (BuildResult, error) {
	var res BuildResult
	prodDir := filepath.Join(rulesetsDir, ProdName)
	var err error
	if res.Prod, err = EnsureProd(ctx, prodDir); err != nil {
		return res, err
	}
	sets, err := Discover(rulesetsDir)
	if err != nil {
		return res, err
	}
	failed := false
	for _, s := range sets {
		if err := ctx.Err(); err != nil {
			return res, err
		}
		r := SetResult{Set: s, Notes: []Note{}, Warnings: []Diag{}}
		src, err := Load(s, filepath.Join(prodDir, PreludeRel))
		if err != nil {
			return res, err
		}
		r.Files = len(src.Files)
		c, err := Compile(src, cacheDir)
		r.Notes = append(r.Notes, src.Notes...)
		var ce *CompileError
		switch {
		case errors.As(err, &ce):
			r.Errors = ce.Errors
			failed = true
			res.Rulesets = append(res.Rulesets, r)
			continue
		case err != nil:
			return res, err
		}
		for _, rule := range c.Rules {
			if rule.Private {
				r.Private++
			} else {
				r.Rules++
			}
		}
		r.CompiledHash, r.Cached = c.Hash(), c.Cached
		r.ElapsedMS = float64(c.Elapsed.Microseconds()) / 1000
		r.Warnings = append(r.Warnings, c.Warnings...)
		rep, err := Sync(ctx, db, c)
		if err != nil {
			return res, err
		}
		r.Sync = &rep
		res.Rulesets = append(res.Rulesets, r)
	}
	if failed {
		return res, ErrCompileFailed
	}
	return res, nil
}
