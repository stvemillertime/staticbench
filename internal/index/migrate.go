package index

import (
	"context"
	"database/sql"
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

//go:embed migrations/*.sql
var migrationFiles embed.FS

// embedded is the binary's migration list. A malformed migrations directory
// is a build bug, so it fails loudly at startup.
var embedded = mustLoad(migrationFiles, "migrations")

var (
	// ErrNewerSchema: the database was migrated by a newer staticbench.
	ErrNewerSchema = errors.New("index: database schema is newer than this binary")
	// ErrForeignDB: user_version is 0 but the file already has tables, so it
	// is not an index.db this binary created. It is never migrated in place.
	ErrForeignDB = errors.New("index: not a staticbench index (tables present, user_version 0)")
)

type migration struct {
	version int
	name    string // file name, e.g. 0001_init.sql
	sql     string
	// fkOff: the file's header says "-- sb:foreign_keys=off": it rebuilds
	// a table others reference, so it runs with foreign keys off and
	// checks them (foreign_key_check) before it commits.
	fkOff bool
	// compact: "-- sb:compact": an upgrade through it ends with a VACUUM
	// (the lean migration frees a third of the file).
	compact bool
}

// directives reads a migration's "-- sb:" header lines.
func directives(sqlText string) (fkOff, compact bool) {
	for line := range strings.Lines(sqlText) {
		line = strings.TrimSpace(line)
		d, ok := strings.CutPrefix(line, "-- sb:")
		if !ok {
			break
		}
		switch d {
		case "foreign_keys=off":
			fkOff = true
		case "compact":
			compact = true
		}
	}
	return fkOff, compact
}

type migrations []migration

var migrationName = regexp.MustCompile(`^([0-9]{4})_[a-z0-9_]+\.sql$`)

// loadMigrations reads NNNN_name.sql files from dir. Versions must run 1..N
// with no gaps or duplicates.
func loadMigrations(fsys fs.FS, dir string) (migrations, error) {
	ents, err := fs.ReadDir(fsys, dir)
	if err != nil {
		return nil, err
	}
	var ms migrations // ReadDir sorts by name, so by version
	for _, e := range ents {
		m := migrationName.FindStringSubmatch(e.Name())
		if m == nil {
			return nil, fmt.Errorf("index: bad migration file name %q", e.Name())
		}
		v, _ := strconv.Atoi(m[1])
		if v != len(ms)+1 {
			return nil, fmt.Errorf("index: migration %s: want version %04d", e.Name(), len(ms)+1)
		}
		b, err := fs.ReadFile(fsys, path.Join(dir, e.Name()))
		if err != nil {
			return nil, err
		}
		fk, compact := directives(string(b))
		ms = append(ms, migration{version: v, name: e.Name(), sql: string(b), fkOff: fk, compact: compact})
	}
	if len(ms) == 0 {
		return nil, errors.New("index: no migrations")
	}
	return ms, nil
}

func mustLoad(fsys fs.FS, dir string) migrations {
	ms, err := loadMigrations(fsys, dir)
	if err != nil {
		panic(err)
	}
	return ms
}

// SchemaVersion is the schema version this binary migrates to.
func SchemaVersion() int { return len(embedded) }

func userVersion(ctx context.Context, q interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}) (int, error) {
	var v int
	err := q.QueryRowContext(ctx, `PRAGMA user_version`).Scan(&v)
	return v, err
}

// migrate brings the database at dbPath (open on w) up to len(ms). Each
// migration runs in its own transaction, which also sets user_version, so a
// crash leaves the database at a clean version. Before migrating a database
// that already has a version, it is copied to <dbPath>.bak-<version>; once
// every migration has applied, older backups are deleted (pruneBackups).
func migrate(ctx context.Context, w *sql.DB, dbPath string, ms migrations) error {
	var made string // the backup this upgrade wrote
	cur, err := userVersion(ctx, w)
	if err != nil {
		return fmt.Errorf("index: reading user_version: %w", err)
	}
	switch {
	case cur > len(ms):
		return fmt.Errorf("%w (database %d, binary %d)", ErrNewerSchema, cur, len(ms))
	case cur == len(ms):
		return nil
	case cur == 0:
		var n int
		if err := w.QueryRowContext(ctx, `SELECT count(*) FROM sqlite_schema`).Scan(&n); err != nil {
			return err
		}
		if n > 0 {
			return ErrForeignDB
		}
	default:
		if made, err = backup(ctx, w, dbPath, cur); err != nil {
			return err
		}
	}
	compact := false
	for _, m := range ms[cur:] {
		if err := apply(ctx, w, m); err != nil {
			return err // every backup is kept when a migration fails
		}
		compact = compact || (m.compact && cur > 0)
	}
	if compact {
		if err := vacuum(ctx, w); err != nil {
			return err
		}
	}
	if made != "" {
		return pruneBackups(dbPath, made)
	}
	return nil
}

// PendingUpgrade reports an index at path that opening will migrate: its
// schema version, this binary's, and the file's size (the upgrade copies
// it to a backup first, which takes minutes for a large index, so the
// command line says so before it opens it). ok is false for a missing or
// new file, or one already at this binary's version.
func PendingUpgrade(ctx context.Context, path string) (from, to int, size int64, ok bool) {
	fi, err := os.Stat(path)
	if err != nil || fi.Size() == 0 {
		return 0, 0, 0, false
	}
	db, err := sql.Open("sqlite3", dsn(path, true))
	if err != nil {
		return 0, 0, 0, false
	}
	defer func() { _ = db.Close() }()
	cur, err := userVersion(ctx, db)
	if err != nil || cur == 0 || cur >= len(embedded) {
		return 0, 0, 0, false
	}
	return cur, len(embedded), fi.Size(), true
}

// backupName matches the files backup writes: <db>.bak-<version>, with
// an optional .<n> suffix.
var backupName = regexp.MustCompile(`^\.bak-[0-9]+(\.[0-9]+)?$`)

// pruneBackups deletes every earlier backup of dbPath once a migration has
// succeeded, keeping only keep (the one just made): an index.db is
// several GB, and one backup per schema version would fill the disk.
// Only regular files named as backup names them are removed.
func pruneBackups(dbPath, keep string) error {
	dir, base := filepath.Split(dbPath)
	if dir == "" {
		dir = "."
	}
	ents, err := os.ReadDir(dir)
	if err != nil {
		return fmt.Errorf("index: pruning old backups: %w", err)
	}
	for _, e := range ents {
		name := e.Name()
		p := filepath.Join(dir, name)
		if !e.Type().IsRegular() || p == filepath.Clean(keep) || !strings.HasPrefix(name, base) ||
			!backupName.MatchString(name[len(base):]) {
			continue
		}
		if err := os.Remove(p); err != nil {
			return fmt.Errorf("index: pruning old backups: %w", err)
		}
	}
	return nil
}

func apply(ctx context.Context, w *sql.DB, m migration) (err error) {
	if m.fkOff {
		// w has one connection, so the pragma holds for the transaction.
		if _, err := w.ExecContext(ctx, `PRAGMA foreign_keys = OFF`); err != nil {
			return err
		}
		defer func() {
			if _, perr := w.ExecContext(ctx, `PRAGMA foreign_keys = ON`); perr != nil && err == nil {
				err = perr
			}
		}()
	}
	tx, err := w.BeginTx(ctx, nil) // BEGIN IMMEDIATE (_txlock): serializes racing migrators
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			_ = tx.Rollback()
		}
	}()
	// Another process may have applied it while we waited for the lock.
	cur, err := userVersion(ctx, tx)
	if err != nil {
		return err
	}
	if cur >= m.version {
		return tx.Rollback()
	}
	if cur != m.version-1 {
		return fmt.Errorf("index: migration %s: database is at version %d", m.name, cur)
	}
	if _, err := tx.ExecContext(ctx, m.sql); err != nil {
		return fmt.Errorf("index: migration %s: %w", m.name, err)
	}
	if m.fkOff {
		var bad int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM pragma_foreign_key_check`).Scan(&bad); err != nil {
			return fmt.Errorf("index: migration %s: foreign key check: %w", m.name, err)
		}
		if bad > 0 {
			return fmt.Errorf("index: migration %s: %d rows break a foreign key", m.name, bad)
		}
	}
	// PRAGMA takes no bound parameters; m.version is an int from the file name.
	if _, err := tx.ExecContext(ctx, fmt.Sprintf("PRAGMA user_version = %d", m.version)); err != nil {
		return err
	}
	return tx.Commit()
}

// backup writes a consistent copy of the database with VACUUM INTO. An
// existing backup is never overwritten; a numeric suffix is added instead.
func backup(ctx context.Context, w *sql.DB, dbPath string, ver int) (string, error) {
	base := fmt.Sprintf("%s.bak-%d", dbPath, ver)
	dst := base
	for i := 2; ; i++ {
		if _, err := os.Lstat(dst); errors.Is(err, fs.ErrNotExist) {
			break
		}
		dst = fmt.Sprintf("%s.%d", base, i)
	}
	if _, err := w.ExecContext(ctx, `VACUUM INTO ?`, dst); err != nil {
		return "", fmt.Errorf("index: backup before migrating: %w", err)
	}
	return dst, os.Chmod(dst, 0o600)
}

// vacuum compacts the database in place and empties the WAL it grew.
func vacuum(ctx context.Context, w *sql.DB) error {
	if _, err := w.ExecContext(ctx, `VACUUM`); err != nil {
		return fmt.Errorf("index: compact: %w", err)
	}
	if _, err := w.ExecContext(ctx, `PRAGMA wal_checkpoint(TRUNCATE)`); err != nil {
		return fmt.Errorf("index: compact: checkpoint: %w", err)
	}
	return nil
}
