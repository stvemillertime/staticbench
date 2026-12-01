package llmstore

import (
	"encoding/hex"
	"fmt"
	"path/filepath"

	"staticbench/internal/llm"
)

// Cache is the replay cache, an llm.Cache: Dir/<ab>/<key>.json, keyed by
// llm.Agent.ReplayKey (the subject, the question, the thread so far, the
// prompts' versions, the provider and the model). Only answered turns are
// put; what a turn raised in its sample (llm-injection-text) is not kept,
// since a replay raises its own.
type Cache struct {
	Dir string
}

var _ llm.Cache = (*Cache)(nil)

func (c *Cache) path(key string) (string, error) {
	if b, err := hex.DecodeString(key); err != nil || len(b) != 32 {
		return "", fmt.Errorf("llmstore: replay key %q is not a sha256", key)
	}
	return filepath.Join(c.Dir, key[:2], key+".json"), nil
}

// Get is the cached turn for key. A missing, unreadable or unanswered
// entry is a miss.
func (c *Cache) Get(key string) (*llm.Result, bool) {
	p, err := c.path(key)
	if err != nil {
		return nil, false
	}
	var r llm.Result
	if err := readJSON(p, &r); err != nil || r.Status != llm.StatusAnswered || r.Answer == nil {
		return nil, false
	}
	return &r, true
}

// Put keeps an answered turn under key.
func (c *Cache) Put(key string, r *llm.Result) error {
	if r == nil || r.Status != llm.StatusAnswered || r.Answer == nil {
		return nil
	}
	p, err := c.path(key)
	if err != nil {
		return err
	}
	cp := *r
	cp.Raised, cp.Derived, cp.Replay, cp.Warning = nil, nil, false, ""
	return writeJSON(p, &cp)
}
