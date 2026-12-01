package publish

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"staticbench/internal/fsutil"
	"staticbench/internal/rulesets"
	"staticbench/internal/wizard"
)

// Discarding a draft, and putting it back. A discard reads
// the draft's files (the rule file, its test and its A/B history) into
// memory before it deletes them, so the app's undo can write them back
// exactly: the same bytes, the same mode, the same modification time,
// at the same paths in drafts. Nothing is kept on disk: the copy lives
// as long as the app's undo stack.

// Discarded is a discarded draft's files, as they were.
type Discarded struct {
	Rule  string
	Rel   string // the rule file's path in drafts
	Files []KeptFile
}

// KeptFile is one file of a discarded draft.
type KeptFile struct {
	Rel     string // relative to drafts, '/' separators
	Data    []byte
	Mode    fs.FileMode
	ModTime time.Time
}

// DiscardDraft deletes a draft: its rule file, its test and its A/B
// history, from drafts only. A published or switched-off rule of the
// same name is not touched. It returns what it deleted, which
// RestoreDraft puts back.
func (h *Home) DiscardDraft(rule string) (*Discarded, error) {
	if msg := wizard.CheckName(rule); msg != "" {
		return nil, errors.New(msg)
	}
	d, err := findSingle(h.Rulesets, rulesets.DraftsName, rule)
	if errors.Is(err, rulesets.ErrNoRule) {
		return nil, fmt.Errorf("drafts has no rule %s", rule)
	}
	if err != nil {
		return nil, err
	}
	dir := filepath.Join(h.Rulesets, rulesets.DraftsName)
	out := &Discarded{Rule: rule, Rel: d.rel}
	for i, p := range []string{d.path, d.test, d.history} {
		st, err := os.Lstat(p)
		if i > 0 && errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if !st.Mode().IsRegular() {
			return nil, fmt.Errorf("drafts/%s is not a plain file: not discarded", p)
		}
		b, err := os.ReadFile(p) //nolint:gosec // a file of the home's drafts set
		if err != nil {
			return nil, err
		}
		rel, err := filepath.Rel(dir, p)
		if err != nil {
			return nil, err
		}
		out.Files = append(out.Files, KeptFile{Rel: filepath.ToSlash(rel), Data: b, Mode: st.Mode().Perm(), ModTime: st.ModTime()})
	}
	for _, f := range out.Files {
		if err := os.Remove(filepath.Join(dir, filepath.FromSlash(f.Rel))); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return out, err
		}
	}
	return out, nil
}

// RestoreDraft writes a discarded draft's files back where they were,
// through an os.Root on drafts (no link in it takes a write out of it)
// and fsutil (each file whole or not at all). It refuses, writing
// nothing, when any of the paths holds a file again (a new draft of the
// same name was saved since).
func (h *Home) RestoreDraft(d *Discarded) error {
	if d == nil || len(d.Files) == 0 {
		return errors.New("nothing to restore")
	}
	dir := filepath.Join(h.Rulesets, rulesets.DraftsName)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	for _, f := range d.Files {
		if _, err := root.Lstat(filepath.FromSlash(f.Rel)); err == nil {
			return fmt.Errorf("drafts/%s exists again: not restored (discard or rename it first)", f.Rel)
		} else if !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	for _, f := range d.Files {
		name := filepath.FromSlash(f.Rel)
		if p := filepath.Dir(name); p != "." {
			if err := root.MkdirAll(p, 0o755); err != nil {
				return err
			}
		}
		if err := fsutil.WriteAtomicIn(root, name, f.Data, f.Mode); err != nil {
			return err
		}
		if err := root.Chmod(name, f.Mode); err != nil { // the umask's bits back
			return err
		}
		if err := root.Chtimes(name, f.ModTime, f.ModTime); err != nil {
			return err
		}
	}
	return nil
}
