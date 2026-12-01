package ruletest

import (
	"context"
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"time"

	tea "charm.land/bubbletea/v2"

	"staticbench/internal/corpus"
	"staticbench/internal/evidence"
	"staticbench/internal/index"
)

// Tester runs tests over a staticbench home: the TUI's wizard and
// `staticbench rule test` use it. Its methods do I/O; call them off the
// UI goroutine.
type Tester struct {
	Env
	// References is the references corpus's root folder (created on first
	// use; nothing is ever written there, so an ingest of it finds no
	// files).
	References string
	Now        func() time.Time
}

// Run runs req (see Run).
func (t *Tester) Run(ctx context.Context, req Request, publish func(tea.Msg)) (*Report, error) {
	return Run(ctx, t.Env, req, publish)
}

// AddReference makes a reference binary findable by sha256:
// a sample some corpus already holds is left as it
// is; otherwise its bytes go into the store and it joins the references
// corpus, which prevalence counts leave out. src is where the bytes came
// from (the store clones it when it can). It reports whether the
// references corpus gained the sample.
func (t *Tester) AddReference(ctx context.Context, sha evidence.BufferID, data []byte, src, format string) (bool, error) {
	if t.DB == nil || t.Store == nil {
		return false, fmt.Errorf("ruletest: no index or sample store for the reference %s", sha)
	}
	if sum := evidence.BufferID(sha256.Sum256(data)); sum != sha {
		return false, fmt.Errorf("ruletest: reference bytes hash to %s, not %s", sum, sha)
	}
	if _, err := t.Store.Put(src, data, sha); err != nil {
		return false, err
	}
	if err := os.MkdirAll(t.References, 0o700); err != nil {
		return false, err
	}
	root, err := filepath.Abs(t.References)
	if err != nil {
		return false, err
	}
	now := time.Now
	if t.Now != nil {
		now = t.Now
	}
	return t.DB.AddReference(ctx, index.Sample{SHA256: sha, Size: int64(len(data)), Format: format}, root, now())
}

// NewTester is a Tester over an open index and store, with the references
// corpus root under home.
func NewTester(db *index.DB, store *corpus.Store, home string) *Tester {
	return &Tester{Env: Env{DB: db, Store: store}, References: filepath.Join(home, "references")}
}
