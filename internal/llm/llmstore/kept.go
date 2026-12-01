package llmstore

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// Kept is the kept answers: Dir/<sha256 of the
// subject key>/<thread id>.json under the home's llm/answers, not under
// cache/, so clearing the cache keeps them. Keep saves a whole thread; a
// kept thread continued is kept again after each turn.
type Kept struct {
	Dir string
}

// ErrNotKept is an id with no kept thread.
var ErrNotKept = errors.New("llmstore: no kept answer")

func subjectDir(key string) string {
	h := sha256.Sum256([]byte(key))
	return hex.EncodeToString(h[:])
}

func (k *Kept) path(t *Thread) (string, error) {
	if !validID(t.ID) {
		return "", fmt.Errorf("llmstore: thread id %q", t.ID)
	}
	if t.Subject == "" {
		return "", errors.New("llmstore: a thread with no subject")
	}
	return filepath.Join(k.Dir, subjectDir(t.Subject), t.ID+".json"), nil
}

// Keep saves t (a new thread, or a kept one with more turns or rulings).
func (k *Kept) Keep(t *Thread) error {
	if t.Latest() == nil {
		return errors.New("llmstore: nothing to keep: the thread has no answer")
	}
	p, err := k.path(t)
	if err != nil {
		return err
	}
	return writeJSON(p, t)
}

// Lookup is the kept threads about the subject key, newest first.
func (k *Kept) Lookup(key string) ([]*Thread, error) {
	return k.read(filepath.Join(k.Dir, subjectDir(key)), key)
}

// Has says whether the subject has a kept answer (the ✦ mark).
func (k *Kept) Has(key string) bool {
	ents, err := os.ReadDir(filepath.Join(k.Dir, subjectDir(key)))
	if err != nil {
		return false
	}
	for _, e := range ents {
		if strings.HasSuffix(e.Name(), ".json") && !strings.HasPrefix(e.Name(), ".") {
			return true
		}
	}
	return false
}

func (k *Kept) read(dir, key string) ([]*Thread, error) {
	ents, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []*Thread
	for _, e := range ents {
		n := e.Name()
		if e.IsDir() || strings.HasPrefix(n, ".") || !strings.HasSuffix(n, ".json") {
			continue
		}
		var t Thread
		if err := readJSON(filepath.Join(dir, n), &t); err != nil {
			return out, err
		}
		if key != "" && t.Subject != key || t.ID+".json" != n {
			continue // not where it belongs: not one Keep wrote
		}
		out = append(out, &t)
	}
	sortNewest(out)
	return out, nil
}

func sortNewest(ts []*Thread) {
	slices.SortStableFunc(ts, func(a, b *Thread) int {
		if c := b.Updated.Compare(a.Updated); c != 0 {
			return c
		}
		return strings.Compare(a.ID, b.ID)
	})
}

// All is every kept thread, newest first. A file that cannot be read is
// reported and skipped.
func (k *Kept) All() ([]*Thread, []error) {
	ents, err := os.ReadDir(k.Dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, []error{err}
	}
	var out []*Thread
	var errs []error
	for _, e := range ents {
		if !e.IsDir() || len(e.Name()) != 64 {
			continue
		}
		ts, err := k.read(filepath.Join(k.Dir, e.Name()), "")
		if err != nil {
			errs = append(errs, err)
		}
		for _, t := range ts {
			if subjectDir(t.Subject) == e.Name() {
				out = append(out, t)
			}
		}
	}
	sortNewest(out)
	return out, errs
}

// Get is the kept thread with id, or the one id is a unique prefix of.
func (k *Kept) Get(id string) (*Thread, error) {
	if !validID(id) {
		return nil, fmt.Errorf("%w: %q", ErrNotKept, id)
	}
	all, _ := k.All()
	var hit []*Thread
	for _, t := range all {
		if t.ID == id {
			return t, nil
		}
		if strings.HasPrefix(t.ID, id) {
			hit = append(hit, t)
		}
	}
	switch len(hit) {
	case 0:
		return nil, fmt.Errorf("%w: %s", ErrNotKept, id)
	case 1:
		return hit[0], nil
	}
	return nil, fmt.Errorf("llmstore: %s names %d kept answers; give more of the id", id, len(hit))
}

// Unkeep removes a kept thread.
func (k *Kept) Unkeep(id string) error {
	t, err := k.Get(id)
	if err != nil {
		return err
	}
	p, err := k.path(t)
	if err != nil {
		return err
	}
	if err := os.Remove(p); err != nil {
		return err
	}
	_ = os.Remove(filepath.Dir(p)) // only when empty
	return nil
}
