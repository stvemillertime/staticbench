// Package index is the SQLite corpus index, index.db.
//
// One writer connection takes every write as a BEGIN IMMEDIATE transaction;
// a separate read-only pool serves lookups, so badges never wait behind an
// ingest batch (WAL readers do not block on the writer). Open applies any
// pending migrations first.
package index

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"os"
	"runtime"
	"strconv"

	_ "github.com/mattn/go-sqlite3" // registers the "sqlite3" driver
)

var (
	ErrNotFound = errors.New("index: not found")
	ErrExists   = errors.New("index: already exists")
)

// DB is an open index.db.
type DB struct {
	path string
	w    *sql.DB // exactly one connection; every write goes through it
	r    *sql.DB // read-only pool
}

// dsn builds a sqlite file: URI. The path is percent-escaped so names with
// spaces, '?' or '#' survive. mattn/go-sqlite3 applies the _ parameters as
// pragmas on every new connection; SQLite ignores them in the URI.
// writerCacheKiB is the write connection's page cache (PRAGMA
// cache_size, negative = KiB).
const writerCacheKiB = 256 << 10

func dsn(path string, readOnly bool) string {
	q := url.Values{}
	q.Set("_foreign_keys", "on")
	q.Set("_busy_timeout", "5000")
	if readOnly {
		q.Set("mode", "ro")
	} else {
		q.Set("_journal_mode", "WAL")
		q.Set("_synchronous", "NORMAL")
		q.Set("_txlock", "immediate")
		// A 256 MiB page cache for the one writer connection (SQLite's
		// default is 2 MiB). Postings go into two B-trees in key order and
		// sample order; past a few GB of index, a 2 MiB cache re-reads
		// interior pages on every insert. Found at the M1 gate: the
		// goodware analyze pass fell to 45 samples/s with the writer
		// blocking every worker, and ran 574/s with this cache.
		q.Set("_cache_size", strconv.Itoa(-writerCacheKiB))
	}
	return "file:" + (&url.URL{Path: path}).EscapedPath() + "?" + q.Encode()
}

// Open opens (creating if needed) the index at path and migrates it to the
// latest schema, backing up a non-empty database first.
func Open(ctx context.Context, path string) (*DB, error) {
	return open(ctx, path, embedded)
}

func open(ctx context.Context, path string, ms migrations) (*DB, error) {
	if err := private(path); err != nil {
		return nil, fmt.Errorf("index: open %s: %w", path, err)
	}
	w, err := sql.Open(driverName, dsn(path, false))
	if err != nil {
		return nil, err
	}
	w.SetMaxOpenConns(1)
	w.SetMaxIdleConns(1)
	w.SetConnMaxLifetime(0)
	if err := w.PingContext(ctx); err != nil {
		_ = w.Close()
		return nil, fmt.Errorf("index: open %s: %w", path, err)
	}
	if err := migrate(ctx, w, path, ms); err != nil {
		_ = w.Close()
		return nil, err
	}
	// The read pool opens after migration: mode=ro cannot create the file.
	r, err := sql.Open(driverName, dsn(path, true))
	if err != nil {
		_ = w.Close()
		return nil, err
	}
	r.SetMaxOpenConns(runtime.GOMAXPROCS(0))
	if err := r.PingContext(ctx); err != nil {
		_ = w.Close()
		_ = r.Close()
		return nil, fmt.Errorf("index: open %s read-only: %w", path, err)
	}
	// SQLite makes -wal and -shm with the database's mode; an older home's
	// may be 0644 still.
	for _, f := range []string{path + "-wal", path + "-shm"} {
		_ = private(f)
	}
	return &DB{path: path, w: w, r: r}, nil
}

// OpenReadOnly opens the index at path for reading only: no migration,
// no writer connection, and Write returns ErrReadOnly. A dry run opens
// the analyst's index this way, so it can never change it. A missing
// file is an error, not a new index.
func OpenReadOnly(ctx context.Context, path string) (*DB, error) {
	if _, err := os.Stat(path); err != nil {
		return nil, fmt.Errorf("index: open %s: %w", path, err)
	}
	r, err := sql.Open(driverName, dsn(path, true))
	if err != nil {
		return nil, err
	}
	r.SetMaxOpenConns(runtime.GOMAXPROCS(0))
	if err := r.PingContext(ctx); err != nil {
		_ = r.Close()
		return nil, fmt.Errorf("index: open %s read-only: %w", path, err)
	}
	return &DB{path: path, r: r}, nil
}

// private makes the index file at path 0600: it holds every
// sample's hashes and corpus names. A file that is not there yet
// is made empty at 0600, which SQLite takes as a new database and whose
// mode it gives the -wal and -shm; one that is there (an older home's,
// 0644) loses its group and other bits. A file that cannot be found is
// left alone for SQLite to report.
func private(path string) error {
	st, err := os.Stat(path)
	switch {
	case errors.Is(err, os.ErrNotExist):
		f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600) //nolint:gosec // the home's own index
		if err != nil {
			if errors.Is(err, os.ErrExist) {
				return nil
			}
			if errors.Is(err, os.ErrNotExist) {
				return nil // no folder: SQLite says so
			}
			return err
		}
		return f.Close()
	case err != nil:
		return nil //nolint:nilerr // a file that cannot be stat'ed is SQLite's to report
	case st.Mode().IsRegular() && st.Mode().Perm()&0o077 != 0:
		return os.Chmod(path, st.Mode().Perm()&0o700)
	}
	return nil
}

// Path is the database file.
func (db *DB) Path() string { return db.path }

// Close closes both pools.
func (db *DB) Close() error {
	if db.w == nil {
		return db.r.Close()
	}
	return errors.Join(db.r.Close(), db.w.Close())
}

// Tx is a write transaction. Statements it prepares are cached for its
// lifetime, so batched writes (5,000 samples per transaction) prepare each
// statement once.
type Tx struct {
	tx    *sql.Tx
	stmts map[string]*sql.Stmt
}

func (t *Tx) stmt(ctx context.Context, q string) (*sql.Stmt, error) {
	if s, ok := t.stmts[q]; ok {
		return s, nil
	}
	s, err := t.tx.PrepareContext(ctx, q)
	if err != nil {
		return nil, fmt.Errorf("index: prepare: %w", err)
	}
	t.stmts[q] = s
	return s, nil
}

func (t *Tx) exec(ctx context.Context, q string, args ...any) (sql.Result, error) {
	s, err := t.stmt(ctx, q)
	if err != nil {
		return nil, err
	}
	return s.ExecContext(ctx, args...)
}

func (t *Tx) queryRow(ctx context.Context, q string, args ...any) (*sql.Row, error) {
	s, err := t.stmt(ctx, q)
	if err != nil {
		return nil, err
	}
	return s.QueryRowContext(ctx, args...), nil
}

// Write runs fn in one write transaction, committing when fn returns nil and
// rolling back otherwise.
func (db *DB) Write(ctx context.Context, fn func(*Tx) error) (err error) {
	if db.w == nil {
		return ErrReadOnly
	}
	sqlTx, err := db.w.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("index: begin: %w", err)
	}
	defer func() {
		if err != nil {
			_ = sqlTx.Rollback()
		}
	}()
	if err := fn(&Tx{tx: sqlTx, stmts: map[string]*sql.Stmt{}}); err != nil {
		return err
	}
	if err := sqlTx.Commit(); err != nil {
		return fmt.Errorf("index: commit: %w", err)
	}
	return nil
}

// Meta reads one meta value.
func (db *DB) Meta(ctx context.Context, k string) (string, error) {
	var v string
	err := db.r.QueryRowContext(ctx, `SELECT v FROM meta WHERE k = ?`, k).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNotFound
	}
	return v, err
}

// SetMeta writes one meta value.
func (t *Tx) SetMeta(ctx context.Context, k, v string) error {
	_, err := t.exec(ctx, `INSERT INTO meta (k, v) VALUES (?, ?) ON CONFLICT (k) DO UPDATE SET v = excluded.v`, k, v)
	return err
}
