package index

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

// FileStats is index.db on disk: its pages, the free ones a compact
// gives back, and the WAL beside it.
type FileStats struct {
	Path      string `json:"path"`
	Bytes     int64  `json:"bytes"`
	PageSize  int64  `json:"page_size"`
	Pages     int64  `json:"pages"`
	FreePages int64  `json:"free_pages"`
	WALBytes  int64  `json:"wal_bytes"`
	DiskFree  int64  `json:"disk_free"` // bytes free on the index's volume
}

// FreeShare is the share of the file's pages that are free.
func (s FileStats) FreeShare() float64 {
	if s.Pages == 0 {
		return 0
	}
	return float64(s.FreePages) / float64(s.Pages)
}

// CompactNeeds is the free disk a compact needs: SQLite's VACUUM writes
// the compacted copy to a temporary file and then every page back through
// the WAL, so twice the file at most.
func (s FileStats) CompactNeeds() int64 { return 2 * s.Bytes }

// Stats measures the file.
func (db *DB) Stats(ctx context.Context) (FileStats, error) {
	st := FileStats{Path: db.path}
	if err := db.r.QueryRowContext(ctx, `SELECT (SELECT page_size FROM pragma_page_size), (SELECT page_count FROM pragma_page_count),
		(SELECT freelist_count FROM pragma_freelist_count)`).Scan(&st.PageSize, &st.Pages, &st.FreePages); err != nil {
		return st, fmt.Errorf("index: stats: %w", err)
	}
	if fi, err := os.Stat(db.path); err == nil {
		st.Bytes = fi.Size()
	}
	if fi, err := os.Stat(db.path + "-wal"); err == nil {
		st.WALBytes = fi.Size()
	}
	st.DiskFree = diskFree(filepath.Dir(db.path))
	return st, nil
}

func diskFree(dir string) int64 {
	var fs unix.Statfs_t
	if err := unix.Statfs(dir, &fs); err != nil {
		return -1
	}
	return int64(fs.Bavail) * int64(fs.Bsize) //nolint:gosec,unconvert // block counts fit; Bsize is an int64 already on Linux
}

// ErrNoRoom: the volume has less free space than a compact needs.
var ErrNoRoom = errors.New("index: not enough free disk to compact")

// Compact rewrites index.db without its free pages and with its B-trees
// in order (7.8 GiB to 7.1 GiB on the real index, and cold
// pivots of a large key read their postings in sequence again). It is
// SQLite's VACUUM in place, not R2's VACUUM INTO and a rename: a rename
// would leave another staticbench that has the file open (a TUI, a
// corpus pass) writing to the old file, which would then be lost. VACUUM
// takes the write lock, so a pass waits and readers keep reading. It
// needs free disk of up to twice the file (CompactNeeds) and refuses to
// start without it. It ends by emptying the WAL.
func (db *DB) Compact(ctx context.Context) (before, after FileStats, err error) {
	if db.w == nil {
		return before, after, ErrReadOnly
	}
	if before, err = db.Stats(ctx); err != nil {
		return before, after, err
	}
	if before.DiskFree >= 0 && before.DiskFree < before.CompactNeeds() {
		return before, after, fmt.Errorf("%w: it needs %s and the volume has %s", ErrNoRoom, GiB(before.CompactNeeds()), GiB(before.DiskFree))
	}
	if err := vacuum(ctx, db.w); err != nil {
		return before, after, err
	}
	after, err = db.Stats(ctx)
	return before, after, err
}

// GiB writes a size in GiB.
func GiB(b int64) string { return fmt.Sprintf("%.2f GiB", float64(b)/(1<<30)) }

// Backup is a copy of index.db that a migration made (<db>.bak-<n>):
// the index as it was before an upgrade. Only the newest
// is kept; it is not needed to run, and removing it gives its size back.
type Backup struct {
	Path    string    `json:"path"`
	Name    string    `json:"name"` // the file's name, e.g. index.db.bak-6
	Version int       `json:"schema"`
	Bytes   int64     `json:"bytes"`
	Made    time.Time `json:"made"`
}

// Backups lists the backups beside the index at dbPath, newest first.
func Backups(dbPath string) ([]Backup, error) {
	dir, base := filepath.Split(dbPath)
	if dir == "" {
		dir = "."
	}
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("index: backups: %w", err)
	}
	var out []Backup
	for _, e := range ents {
		name := e.Name()
		if !e.Type().IsRegular() || !strings.HasPrefix(name, base) || !backupName.MatchString(name[len(base):]) {
			continue
		}
		fi, err := e.Info()
		if err != nil {
			continue
		}
		v, _ := strconv.Atoi(strings.SplitN(strings.TrimPrefix(name[len(base):], ".bak-"), ".", 2)[0])
		out = append(out, Backup{Path: filepath.Join(dir, name), Name: name, Version: v, Bytes: fi.Size(), Made: fi.ModTime()})
	}
	slices.SortFunc(out, func(a, b Backup) int { return b.Made.Compare(a.Made) })
	return out, nil
}

// ErrNotBackup: the name given is not one of the index's backups.
var ErrNotBackup = errors.New("index: not a backup of this index")

// RemoveBackup deletes one backup, named by its file name (Backup.Name).
// Nothing but a file Backups lists is ever removed.
func RemoveBackup(dbPath, name string) (Backup, error) {
	bs, err := Backups(dbPath)
	if err != nil {
		return Backup{}, err
	}
	i := slices.IndexFunc(bs, func(b Backup) bool { return b.Name == name })
	if i < 0 {
		return Backup{}, fmt.Errorf("%w: %q", ErrNotBackup, name)
	}
	if err := os.Remove(bs[i].Path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return Backup{}, fmt.Errorf("index: remove backup: %w", err)
	}
	return bs[i], nil
}
