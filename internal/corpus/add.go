// Package corpus registers corpus folders and ingests them into index.db
// and the content-addressed store (M0 phasing:
// walk, hash, store, register; analysis and postings start in M1).
//
// Ingest is a pipeline: one walker goroutine, N hash workers, and a single
// writer goroutine that commits batches of BatchSize results per
// transaction. Each walked path is recorded in source_file, so a rerun skips
// unchanged files and an interrupted run resumes where it stopped.
package corpus

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"staticbench/internal/config"
	"staticbench/internal/index"
)

var (
	// ErrBadName: corpus names become directory names under corpora/.
	ErrBadName = errors.New("corpus: name must be 1-64 characters of [A-Za-z0-9._-] and not start with '.' or '-'")
	// ErrRootInHome: a corpus root inside the staticbench home (or one that
	// contains it) would ingest the store and index themselves.
	ErrRootInHome = errors.New("corpus: root overlaps the staticbench home")
	ErrNotDir     = errors.New("corpus: root is not a directory")
)

var nameRE = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._-]{0,63}$`)

// OpenedName is the corpus of files opened in the app that no other
// corpus held (upkeep.Keeper.IndexFile). Its root is "/"
// and a member's source is the path it was opened from. It has no folder
// of its own, so it is never walked: Ingest refuses it.
const OpenedName = "opened"

// ValidName reports whether name is usable as a corpus name.
func ValidName(name string) bool { return nameRE.MatchString(name) }

// Add registers a corpus. root is resolved to an absolute path with symlinks
// evaluated; nothing under it is read yet. A duplicate name is
// index.ErrExists.
func Add(ctx context.Context, db *index.DB, paths config.Paths, name string, pol index.Polarity, root string, now time.Time) (index.Corpus, error) {
	if !ValidName(name) {
		return index.Corpus{}, fmt.Errorf("%w: %q", ErrBadName, name)
	}
	if !pol.Valid() {
		return index.Corpus{}, fmt.Errorf("corpus: polarity must be mal, good or unknown, got %q", pol)
	}
	abs, err := resolveDir(root)
	if err != nil {
		return index.Corpus{}, err
	}
	home, err := resolvePath(paths.Home)
	if err != nil {
		return index.Corpus{}, err
	}
	if within(abs, home) || within(home, abs) {
		return index.Corpus{}, fmt.Errorf("%w: root %s, home %s", ErrRootInHome, abs, home)
	}
	c := index.Corpus{Name: name, Polarity: pol, Root: abs, Created: now}
	err = db.Write(ctx, func(tx *index.Tx) error {
		c.ID, err = tx.AddCorpus(ctx, c)
		return err
	})
	return c, err
}

func resolveDir(p string) (string, error) {
	abs, err := resolvePath(p)
	if err != nil {
		return "", err
	}
	fi, err := os.Stat(abs)
	if err != nil {
		return "", fmt.Errorf("corpus: %w", err)
	}
	if !fi.IsDir() {
		return "", fmt.Errorf("%w: %s", ErrNotDir, abs)
	}
	return abs, nil
}

// resolvePath makes p absolute and evaluates symlinks. A path that does not
// exist yet (a home not created) resolves its longest existing prefix, so
// the overlap check still compares real paths.
func resolvePath(p string) (string, error) {
	abs, err := filepath.Abs(p)
	if err != nil {
		return "", fmt.Errorf("corpus: %w", err)
	}
	rest := ""
	for {
		r, err := filepath.EvalSymlinks(abs)
		if err == nil {
			return filepath.Join(r, rest), nil
		}
		if !errors.Is(err, os.ErrNotExist) {
			return "", fmt.Errorf("corpus: %w", err)
		}
		parent := filepath.Dir(abs)
		if parent == abs {
			return filepath.Join(abs, rest), nil
		}
		rest = filepath.Join(filepath.Base(abs), rest)
		abs = parent
	}
}

// within reports whether p is dir or below it. Both must be clean absolute
// paths.
func within(p, dir string) bool {
	if p == dir {
		return true
	}
	return strings.HasPrefix(p, strings.TrimSuffix(dir, string(filepath.Separator))+string(filepath.Separator))
}
