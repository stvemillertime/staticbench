package corpus

import (
	"cmp"
	"context"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"staticbench/internal/index"
)

// Skip reasons recorded in source_file.detail with status 'skipped'.
const (
	SkipSymlink    = "symlink"     // never followed
	SkipNotRegular = "not-regular" // FIFO, socket, device
	SkipEmpty      = "empty"       // zero bytes: nothing to analyze
	SkipMetadata   = "metadata"    // a root labels.csv or a .DS_Store
)

// maxOS is how many OS directories the chaff filter's bitmask can hold.
const maxOS = 64

// item is one walked path. status is set when the walker has already
// decided the outcome (a skip); otherwise a hash worker processes it.
type item struct {
	rel     string // relative to the corpus root, '/' separators
	abs     string
	size    int64
	mtimeNS int64
	os      string // goodware OS tag; "" means NULL
	status  string
	detail  string
}

// walkStats are the walker's own counts.
type walkStats struct {
	walked    int // non-directory entries seen
	unchanged int // size+mtime match their source_file row
	toHash    int
	osDirs    map[string]int // goodware files per OS dir, including unchanged ones
	// deleted are the known paths the walk did not see, in order. A path
	// under an entry that could not be read is not known to be gone and is
	// not in it. Only a complete walk's list is used.
	deleted []string
}

// DirMemo remembers each directory's modification time and entry count
// from the last walk of a corpus, so the next walk can trust a directory
// whose time and count are unchanged: no entry was added, removed or
// renamed in it, so its files with an 'ok' or 'skipped' row are counted
// as unchanged without a stat each. A file rewritten in
// place keeps its directory's time, so a walk with a memo does not see
// it; `corpus ingest` walks without one and does. The watched-folder
// sweep (upkeep) keeps one per corpus, read from index.db's source_dir
// rows at its first sweep (LoadDirMemo) and written back after each sweep
// that completed (Save; migration 0007). Safe for one walk
// at a time.
type DirMemo struct {
	mu   sync.Mutex
	dirs map[string]dirStamp
	// seen are the directories the walk since the last Save visited:
	// what Save writes, so a directory that went is forgotten.
	seen map[string]bool
}

// LoadDirMemo reads a corpus's memo from index.db.
func LoadDirMemo(ctx context.Context, db *index.DB, corpusID int64) (*DirMemo, error) {
	rows, err := db.SourceDirs(ctx, corpusID)
	if err != nil {
		return nil, err
	}
	m := &DirMemo{dirs: make(map[string]dirStamp, len(rows))}
	for _, r := range rows {
		m.dirs[r.Path] = dirStamp{mtimeNS: r.MtimeNS, entries: r.Entries}
	}
	return m, nil
}

// Save writes the directories the last complete walk visited as the
// corpus's rows. Call it only after a walk (an ingest) that completed:
// a directory is trusted only once its files are recorded.
func (m *DirMemo) Save(ctx context.Context, db *index.DB, corpusID int64) error {
	m.mu.Lock()
	rows := make([]index.SourceDir, 0, len(m.seen))
	for p := range m.seen {
		s := m.dirs[p]
		rows = append(rows, index.SourceDir{Path: p, MtimeNS: s.mtimeNS, Entries: s.entries})
	}
	for p := range m.dirs {
		if !m.seen[p] {
			delete(m.dirs, p)
		}
	}
	m.seen = nil
	m.mu.Unlock()
	return db.Write(ctx, func(tx *index.Tx) error { return tx.ReplaceSourceDirs(ctx, corpusID, rows) })
}

type dirStamp struct {
	mtimeNS int64
	entries int
}

func (m *DirMemo) get(rel string) (dirStamp, bool) {
	if m == nil {
		return dirStamp{}, false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.dirs[rel]
	return s, ok
}

func (m *DirMemo) put(rel string, s dirStamp) {
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.dirs == nil {
		m.dirs = map[string]dirStamp{}
	}
	if m.seen == nil {
		m.seen = map[string]bool{}
	}
	m.dirs[rel] = s
	m.seen[rel] = true
}

// walker is one walk: the directory tree in path order, merged with the
// corpus's source_file rows in the same order.
type walker struct {
	ctx      context.Context
	c        index.Corpus
	cur      *index.SourceCursor
	have     bool // cur is on a row not yet merged
	memo     *DirMemo
	warn     func(string)
	out      chan<- item
	st       walkStats
	warnedOS bool
	// rootFiles is how many new goodware files sit at the corpus root, in
	// no folder; rootFirst is the first of them.
	rootFiles int
	rootFirst string
	// gone are known rows passed over by the merge; special are paths
	// that were seen out of byte order (an unreadable directory's own row,
	// visited where its children would be): at the end, gone less special
	// is deleted.
	gone    []string
	special map[string]bool
	stat    fileStatter
}

// walk visits every entry under c.Root and sends each path that needs
// recording on out (nil: count only). It never follows symlinks. It reads
// the corpus's source_file rows through a cursor in path order and visits
// each directory's entries in the same order (a directory sorts as its
// name and a '/'), so the two are merged as they go and no map of every
// row or every path is held. Paths whose row is 'ok' or
// 'skipped' with the same size and mtime are counted and dropped; 'error'
// rows are retried.
func walk(ctx context.Context, db *index.DB, c index.Corpus, memo *DirMemo, warn func(string), out chan<- item) (walkStats, error) {
	cur, err := db.SourceFileCursor(ctx, c.ID)
	if err != nil {
		return walkStats{}, err
	}
	defer func() { _ = cur.Close() }()
	w := &walker{ctx: ctx, c: c, cur: cur, memo: memo, warn: warn, out: out,
		st: walkStats{osDirs: map[string]int{}}, special: map[string]bool{}}
	w.have = cur.Next()
	if _, err := os.Lstat(c.Root); err != nil {
		return w.st, fmt.Errorf("corpus: walking %s: %w", c.Root, err)
	}
	if err := w.dir("", c.Root); err != nil {
		return w.st, err
	}
	if w.rootFiles > 0 {
		warn(rootWarning(w.rootFiles, w.rootFirst))
	}
	for w.have { // rows past the last path walked
		w.gone = append(w.gone, w.cur.Row().Path)
		w.have = w.cur.Next()
	}
	if err := cur.Err(); err != nil {
		return w.st, err
	}
	for _, p := range w.gone {
		if !w.special[p] {
			w.st.deleted = append(w.st.deleted, p)
		}
	}
	return w.st, nil
}

// row merges up to p: rows before it are gone, and a row at p is
// returned.
func (w *walker) row(p string) (index.SourceFile, bool) {
	for w.have && w.cur.Row().Path < p {
		w.gone = append(w.gone, w.cur.Row().Path)
		w.have = w.cur.Next()
	}
	if w.have && w.cur.Row().Path == p {
		r := w.cur.Row()
		w.have = w.cur.Next()
		return r, true
	}
	return index.SourceFile{}, false
}

// keepUnder passes over the rows under directory rel, which could not be
// read: they are not known to be gone.
func (w *walker) keepUnder(rel string) {
	prefix := rel + "/"
	for w.have && w.cur.Row().Path < prefix {
		w.gone = append(w.gone, w.cur.Row().Path)
		w.have = w.cur.Next()
	}
	for w.have && strings.HasPrefix(w.cur.Row().Path, prefix) {
		w.have = w.cur.Next()
	}
}

// failed records entry rel (a directory or a file) that could not be
// read, as the walk's error row.
func (w *walker) failed(rel, abs string, err error, dir bool) error {
	w.special[rel] = true
	if dir {
		w.keepUnder(rel)
	}
	return send(w.ctx, w.out, item{rel: rel, abs: abs, status: index.StatusError, detail: err.Error()})
}

func join(dir, name string) string {
	if dir == "" {
		return name
	}
	return dir + "/" + name
}

// sortName is an entry's place among its siblings: a directory sorts as
// its name and a '/', where its children's paths do.
func sortName(e fs.DirEntry) string {
	if e.IsDir() {
		return e.Name() + "/"
	}
	return e.Name()
}

// dir walks directory rel (abs on disk; "" is the root).
func (w *walker) dir(rel, abs string) error {
	if err := w.ctx.Err(); err != nil {
		return err
	}
	f, err := os.Open(abs)
	if err != nil {
		if rel == "" {
			return fmt.Errorf("corpus: walking %s: %w", w.c.Root, err)
		}
		return w.failed(rel, abs, err, true)
	}
	defer func() { _ = f.Close() }()
	ents, rerr := f.ReadDir(-1)
	slices.SortFunc(ents, func(a, b fs.DirEntry) int { return cmp.Compare(sortName(a), sortName(b)) })
	var stamp dirStamp
	trusted := false
	if rerr == nil && w.memo != nil {
		if fi, err := f.Stat(); err == nil {
			stamp = dirStamp{mtimeNS: fi.ModTime().UnixNano(), entries: len(ents)}
			old, ok := w.memo.get(rel)
			trusted = ok && old == stamp
		}
	}
	if rerr != nil {
		// Entries read before the error are still walked; the rows below
		// this directory are kept. Errors are retried on every run.
		if rel == "" {
			return fmt.Errorf("corpus: walking %s: %w", w.c.Root, rerr)
		}
		if err := w.failed(rel, abs, rerr, false); err != nil {
			return err
		}
	}
	for _, e := range ents {
		if err := w.ctx.Err(); err != nil {
			return err
		}
		name := e.Name()
		if e.IsDir() {
			if err := w.dir(join(rel, name), filepath.Join(abs, name)); err != nil {
				return err
			}
			continue
		}
		if err := w.file(rel, abs, f, name, trusted); err != nil {
			return err
		}
	}
	if rerr != nil {
		w.keepUnder(rel)
	} else if w.memo != nil && stamp.mtimeNS != 0 {
		w.memo.put(rel, stamp)
	}
	return nil
}

// file merges one non-directory entry of directory rel (opened as f).
// In a trusted directory (DirMemo) a file whose row is 'ok' or
// 'skipped' is unchanged without a stat.
func (w *walker) file(rel, abs string, f *os.File, name string, trusted bool) error {
	w.st.walked++
	p := join(rel, name)
	k, known := w.row(p)
	reusable := known && (k.Status == index.StatusOK || k.Status == index.StatusSkipped)
	if trusted && reusable {
		w.st.unchanged++
		if k.Status == index.StatusOK {
			w.countOS(p)
		}
		return nil
	}
	size, mtimeNS, mode, err := w.stat.stat(f, abs, name)
	if err != nil {
		return send(w.ctx, w.out, item{rel: p, abs: filepath.Join(abs, name), status: index.StatusError, detail: err.Error()})
	}
	it := item{rel: p, size: size, mtimeNS: mtimeNS}
	switch {
	case mode&fs.ModeSymlink != 0:
		it.status, it.detail = index.StatusSkipped, SkipSymlink
	case !mode.IsRegular():
		it.status, it.detail = index.StatusSkipped, SkipNotRegular
	case p == "labels.csv" || path.Base(p) == ".DS_Store":
		it.status, it.detail = index.StatusSkipped, SkipMetadata
	case size == 0:
		it.status, it.detail = index.StatusSkipped, SkipEmpty
	}
	if it.status == "" {
		it.os = w.countOS(p)
	}
	if reusable && k.Size == it.size && k.MtimeNS == it.mtimeNS {
		w.st.unchanged++
		return nil
	}
	if it.status == "" {
		if w.c.Polarity == index.Good && it.os == "" {
			// One warning an ingest, not one a file: a goodware corpus
			// with no folders at all is a layout, not a mistake.
			if w.rootFiles == 0 {
				w.rootFirst = p
			}
			w.rootFiles++
		}
		w.st.toHash++
	}
	it.abs = filepath.Join(abs, name)
	return send(w.ctx, w.out, it)
}

// rootWarning is the one warning for n new goodware files at the corpus
// root, the first of them named.
func rootWarning(n int, first string) string {
	if n == 1 {
		return fmt.Sprintf("%s: goodware file at the corpus root, in no folder: the goodware split by folder counts it under (top)", first)
	}
	return fmt.Sprintf("%d goodware files at the corpus root, in no folder (the first: %s): the goodware split by folder counts them under (top)", n, first)
}

// countOS counts goodware file p under its OS directory and returns the
// directory ("" for malware, or a file at the root).
func (w *walker) countOS(p string) string {
	if w.c.Polarity != index.Good {
		return ""
	}
	top, _, ok := strings.Cut(p, "/")
	if !ok {
		return ""
	}
	if _, seen := w.st.osDirs[top]; !seen {
		if len(w.st.osDirs) == maxOS && !w.warnedOS {
			w.warnedOS = true
			w.warn(fmt.Sprintf("more than %d OS directories under %s; the chaff filter's OS bitmask holds %d", maxOS, w.c.Root, maxOS))
		}
		top = strings.Clone(top) // not a slice of one file's path
	}
	w.st.osDirs[top]++
	return top
}

func send(ctx context.Context, out chan<- item, it item) error {
	if out == nil { // dry run: count only
		return nil
	}
	select {
	case out <- it:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
