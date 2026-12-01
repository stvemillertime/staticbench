package index

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"staticbench/internal/evidence"
)

// Polarity is a corpus's label: malware, goodware or unknown.
type Polarity string

const (
	Mal     Polarity = "mal"
	Good    Polarity = "good"
	Unknown Polarity = "unknown"
)

// Valid reports whether p is one of the three polarities.
func (p Polarity) Valid() bool { return p == Mal || p == Good || p == Unknown }

// Corpus is one registered corpus folder.
type Corpus struct {
	ID       int64
	Name     string
	Polarity Polarity
	Root     string // absolute, symlinks resolved (the corpus package checks this)
	Created  time.Time
}

func isUnique(err error) bool {
	return err != nil && strings.Contains(err.Error(), "UNIQUE constraint failed")
}

// AddCorpus inserts a corpus row and returns its id. A duplicate name is
// ErrExists.
func (t *Tx) AddCorpus(ctx context.Context, c Corpus) (int64, error) {
	if c.Name == "" || !c.Polarity.Valid() || c.Root == "" {
		return 0, fmt.Errorf("index: invalid corpus %+v", c)
	}
	res, err := t.exec(ctx, `INSERT INTO corpus (name, polarity, root, created) VALUES (?, ?, ?, ?)`,
		c.Name, string(c.Polarity), c.Root, c.Created.Unix())
	if isUnique(err) {
		return 0, fmt.Errorf("%w: corpus %q", ErrExists, c.Name)
	}
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

const corpusCols = `id, name, polarity, root, created`

func scanCorpus(s interface{ Scan(...any) error }) (Corpus, error) {
	var c Corpus
	var pol string
	var created int64
	if err := s.Scan(&c.ID, &c.Name, &pol, &c.Root, &created); err != nil {
		return c, err
	}
	c.Polarity = Polarity(pol)
	c.Created = time.Unix(created, 0)
	return c, nil
}

// Corpus looks a corpus up by name.
func (db *DB) Corpus(ctx context.Context, name string) (Corpus, error) {
	c, err := scanCorpus(db.r.QueryRowContext(ctx, `SELECT `+corpusCols+` FROM corpus WHERE name = ?`, name))
	if errors.Is(err, sql.ErrNoRows) {
		return c, fmt.Errorf("%w: corpus %q", ErrNotFound, name)
	}
	return c, err
}

// Corpora lists every corpus by name.
func (db *DB) Corpora(ctx context.Context) ([]Corpus, error) {
	rows, err := db.r.QueryContext(ctx, `SELECT `+corpusCols+` FROM corpus ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []Corpus
	for rows.Next() {
		c, err := scanCorpus(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// Sample is one row of the sample table. Zero values are stored as NULL
// (MD5, SHA1, TLSH, Arch, Bits, FirstSeen).
type Sample struct {
	ID          int64
	SHA256      evidence.BufferID
	MD5, SHA1   []byte
	TLSH        string
	Size        int64
	Format      string
	Arch        string
	Bits        int
	FirstSeen   int64 // unix seconds; 0 = unknown
	IngestedGen int64
}

func nullStr(s string) any {
	if s == "" {
		return nil
	}
	return s
}

func nullInt(v int64) any {
	if v == 0 {
		return nil
	}
	return v
}

func nullBytes(b []byte) any {
	if len(b) == 0 {
		return nil
	}
	return b
}

// InsertSample registers a sample by sha256. If the sha256 is already known
// the row is left untouched and its id is returned with inserted=false.
func (t *Tx) InsertSample(ctx context.Context, s Sample) (id int64, inserted bool, err error) {
	row, err := t.queryRow(ctx, `INSERT INTO sample (sha256, md5, sha1, tlsh, size, format, arch, bits, first_seen, ingested_gen)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT (sha256) DO NOTHING RETURNING id`,
		s.SHA256[:], nullBytes(s.MD5), nullBytes(s.SHA1), nullStr(s.TLSH), s.Size,
		nullStr(s.Format), nullStr(s.Arch), nullInt(int64(s.Bits)), nullInt(s.FirstSeen), s.IngestedGen)
	if err != nil {
		return 0, false, err
	}
	err = row.Scan(&id)
	if err == nil {
		return id, true, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return 0, false, err
	}
	row, err = t.queryRow(ctx, `SELECT id FROM sample WHERE sha256 = ?`, s.SHA256[:])
	if err != nil {
		return 0, false, err
	}
	return id, false, row.Scan(&id)
}

// SampleBySHA256 looks a sample up by its sha256.
func (db *DB) SampleBySHA256(ctx context.Context, sha evidence.BufferID) (Sample, error) {
	var s Sample
	var shaCol []byte
	var tlsh, format, arch sql.NullString
	var bits, firstSeen sql.NullInt64
	err := db.r.QueryRowContext(ctx, `SELECT id, sha256, md5, sha1, tlsh, size, format, arch, bits, first_seen, ingested_gen
		FROM sample WHERE sha256 = ?`, sha[:]).Scan(&s.ID, &shaCol, &s.MD5, &s.SHA1, &tlsh, &s.Size, &format, &arch, &bits, &firstSeen, &s.IngestedGen)
	if errors.Is(err, sql.ErrNoRows) {
		return s, fmt.Errorf("%w: sample %s", ErrNotFound, sha)
	}
	if err != nil {
		return s, err
	}
	copy(s.SHA256[:], shaCol)
	s.TLSH, s.Format, s.Arch = tlsh.String, format.String, arch.String
	s.Bits, s.FirstSeen = int(bits.Int64), firstSeen.Int64
	return s, nil
}

// AddMember records that a corpus holds a sample. When the same bytes sit
// at several paths in one corpus, the first path recorded is kept as source.
func (t *Tx) AddMember(ctx context.Context, corpusID, sampleID int64, source, os string) error {
	_, err := t.AddMembership(ctx, corpusID, sampleID, source, os)
	return err
}

// AddMembership is AddMember that also reports whether the membership is
// new (false: the corpus already held these bytes at another path).
func (t *Tx) AddMembership(ctx context.Context, corpusID, sampleID int64, source, os string) (added bool, err error) {
	res, err := t.exec(ctx, `INSERT INTO corpus_member (corpus_id, sample_id, source, os) VALUES (?, ?, ?, ?)
		ON CONFLICT (corpus_id, sample_id) DO NOTHING`, corpusID, sampleID, nullStr(source), nullStr(os))
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

// MemberSampleID returns the id of the sample with this sha256 if the corpus
// holds it; ok is false otherwise (unknown bytes, or another corpus's).
func (t *Tx) MemberSampleID(ctx context.Context, corpusID int64, sha evidence.BufferID) (id int64, ok bool, err error) {
	row, err := t.queryRow(ctx, `SELECT s.id FROM sample s JOIN corpus_member m ON m.sample_id = s.id
		WHERE s.sha256 = ? AND m.corpus_id = ?`, sha[:], corpusID)
	if err != nil {
		return 0, false, err
	}
	switch err := row.Scan(&id); {
	case errors.Is(err, sql.ErrNoRows):
		return 0, false, nil
	case err != nil:
		return 0, false, err
	}
	return id, true, nil
}

// SourceFile status values.
const (
	StatusOK      = "ok"
	StatusSkipped = "skipped"
	StatusError   = "error"
)

// SourceFile is one walked path in a corpus, for resumable re-walks.
type SourceFile struct {
	CorpusID int64
	Path     string // relative to the corpus root, '/' separators
	Size     int64
	MtimeNS  int64
	SampleID int64 // 0 when skipped or errored
	Status   string
	Detail   string
}

// UpsertSourceFile records the outcome of walking one path. An error keeps
// the sample the path held before, so a transient read error does not drop
// the corpus's membership in the removal pass; the path is retried next
// run.
func (t *Tx) UpsertSourceFile(ctx context.Context, f SourceFile) error {
	_, err := t.exec(ctx, `INSERT INTO source_file (corpus_id, path, size, mtime_ns, sample_id, status, detail)
		VALUES (?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT (corpus_id, path) DO UPDATE SET size = excluded.size, mtime_ns = excluded.mtime_ns,
		  sample_id = CASE WHEN excluded.status = 'error' THEN source_file.sample_id ELSE excluded.sample_id END,
		  status = excluded.status, detail = excluded.detail`,
		f.CorpusID, f.Path, f.Size, f.MtimeNS, nullInt(f.SampleID), f.Status, nullStr(f.Detail))
	return err
}

// SourceFiles returns every walked path of a corpus, keyed by path, so a
// re-walk can skip unchanged files without a query per file.
func (db *DB) SourceFiles(ctx context.Context, corpusID int64) (map[string]SourceFile, error) {
	rows, err := db.r.QueryContext(ctx, `SELECT path, size, mtime_ns, sample_id, status, detail
		FROM source_file WHERE corpus_id = ?`, corpusID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := map[string]SourceFile{}
	for rows.Next() {
		f := SourceFile{CorpusID: corpusID}
		var sid sql.NullInt64
		var detail sql.NullString
		if err := rows.Scan(&f.Path, &f.Size, &f.MtimeNS, &sid, &f.Status, &detail); err != nil {
			return nil, err
		}
		f.SampleID, f.Detail = sid.Int64, detail.String
		out[f.Path] = f
	}
	return out, rows.Err()
}

// SourceCursor reads a corpus's source_file rows in path order (byte
// order, the primary key's), one at a time, so a walk can merge them with
// what it finds without holding every row. A row's SampleID
// and Detail are not read. The cursor is one read transaction: rows
// written while it is open are not in it.
type SourceCursor struct {
	rows *sql.Rows
	row  SourceFile
	err  error
}

// SourceFileCursor opens a cursor over corpus corpusID's walked paths.
// Close it when done.
func (db *DB) SourceFileCursor(ctx context.Context, corpusID int64) (*SourceCursor, error) {
	rows, err := db.r.QueryContext(ctx, `SELECT path, size, mtime_ns, status
		FROM source_file WHERE corpus_id = ? ORDER BY path`, corpusID)
	if err != nil {
		return nil, err
	}
	return &SourceCursor{rows: rows, row: SourceFile{CorpusID: corpusID}}, nil
}

// Next moves to the next row; false at the end or on an error (Err).
func (c *SourceCursor) Next() bool {
	if c.err != nil || !c.rows.Next() {
		return false
	}
	if err := c.rows.Scan(&c.row.Path, &c.row.Size, &c.row.MtimeNS, &c.row.Status); err != nil {
		c.err = err
		return false
	}
	return true
}

// Row is the current row.
func (c *SourceCursor) Row() SourceFile { return c.row }

// Err is the error that ended Next, if any.
func (c *SourceCursor) Err() error {
	if c.err != nil {
		return c.err
	}
	return c.rows.Err()
}

// Close ends the cursor's read transaction.
func (c *SourceCursor) Close() error { return c.rows.Close() }

// BeginGeneration starts an index generation. An unfinished generation with
// the same reason (an interrupted run) is resumed instead.
func (t *Tx) BeginGeneration(ctx context.Context, reason string, now time.Time) (gen int64, resumed bool, err error) {
	row, err := t.queryRow(ctx, `SELECT gen FROM generation WHERE finished IS NULL AND reason = ? ORDER BY gen DESC LIMIT 1`, reason)
	if err != nil {
		return 0, false, err
	}
	switch err := row.Scan(&gen); {
	case err == nil:
		return gen, true, nil
	case !errors.Is(err, sql.ErrNoRows):
		return 0, false, err
	}
	res, err := t.exec(ctx, `INSERT INTO generation (started, reason) VALUES (?, ?)`, now.Unix(), reason)
	if err != nil {
		return 0, false, err
	}
	gen, err = res.LastInsertId()
	return gen, false, err
}

// FinishGeneration stamps a generation finished.
func (t *Tx) FinishGeneration(ctx context.Context, gen int64, now time.Time) error {
	res, err := t.exec(ctx, `UPDATE generation SET finished = ? WHERE gen = ? AND finished IS NULL`, now.Unix(), gen)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return fmt.Errorf("%w: unfinished generation %d", ErrNotFound, gen)
	}
	return nil
}

// LatestGeneration is the newest finished generation, or 0.
func (db *DB) LatestGeneration(ctx context.Context) (int64, error) {
	var g sql.NullInt64
	err := db.r.QueryRowContext(ctx, `SELECT max(gen) FROM generation WHERE finished IS NOT NULL`).Scan(&g)
	return g.Int64, err
}

// EnsureEngine returns the id of an engine name+version, adding it if new.
func (t *Tx) EnsureEngine(ctx context.Context, name, version string) (int64, error) {
	row, err := t.queryRow(ctx, `INSERT INTO engine (name, version) VALUES (?, ?)
		ON CONFLICT (name, version) DO UPDATE SET name = excluded.name RETURNING id`, name, version)
	if err != nil {
		return 0, err
	}
	var id int64
	return id, row.Scan(&id)
}

// ErrStringKey: strings are never posted.
var ErrStringKey = errors.New("index: string keys are never indexed")

// EnsureKey returns the id of an evidence key, adding it if new. engineID 0
// leaves the engine unset.
func (t *Tx) EnsureKey(ctx context.Context, k evidence.Key, source string, engineID int64) (int64, error) {
	if k.Kind == evidence.KindString {
		return 0, ErrStringKey
	}
	if err := k.Validate(); err != nil {
		return 0, err
	}
	ids, err := t.EnsureKeys(ctx, []NewKey{{Key: k.String(), Source: source, EngineID: engineID}})
	if err != nil {
		return 0, err
	}
	return ids[k.String()], nil
}

// Post records that a sample carries a key.
func (t *Tx) Post(ctx context.Context, keyID, sampleID int64) error {
	_, err := t.exec(ctx, `INSERT INTO posting (key_id, sample_id) VALUES (?, ?) ON CONFLICT DO NOTHING`, keyID, sampleID)
	return err
}

// GoodSample is a sample that some goodware corpus holds, with every OS
// directory it was found under (sorted, deduplicated; empty when it sat at
// a corpus root).
type GoodSample struct {
	SHA256 evidence.BufferID
	Size   int64
	OS     []string
}

// GoodSamples lists every sample in a goodware corpus, once each, in sample
// id order. The chaff build reads them from the store. With corpora, only
// those goodware corpora count (and only their OS directories); an empty
// list means every goodware corpus.
func (db *DB) GoodSamples(ctx context.Context, corpora ...string) ([]GoodSample, error) {
	names, err := json.Marshal(append([]string{}, corpora...))
	if err != nil {
		return nil, err
	}
	rows, err := db.r.QueryContext(ctx, `SELECT s.id, s.sha256, s.size, m.os FROM corpus_member m
		JOIN corpus c ON c.id = m.corpus_id JOIN sample s ON s.id = m.sample_id
		WHERE c.polarity = 'good'
		  AND (json_array_length(?1) = 0 OR c.name IN (SELECT value FROM json_each(?1)))
		ORDER BY s.id, m.os`, string(names))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []GoodSample
	last := int64(-1)
	for rows.Next() {
		var id, size int64
		var sha []byte
		var os sql.NullString
		if err := rows.Scan(&id, &sha, &size, &os); err != nil {
			return nil, err
		}
		if id != last {
			g := GoodSample{Size: size}
			copy(g.SHA256[:], sha)
			out = append(out, g)
			last = id
		}
		g := &out[len(out)-1]
		if os.Valid && os.String != "" && (len(g.OS) == 0 || g.OS[len(g.OS)-1] != os.String) {
			g.OS = append(g.OS, os.String)
		}
	}
	return out, rows.Err()
}

// SourceDir is a corpus directory as a completed sweep saw it
// (source_dir, migration 0007): its modification time and entry count.
type SourceDir struct {
	Path    string // relative to the corpus root, "" for the root
	MtimeNS int64
	Entries int
}

// SourceDirs reads a corpus's directory rows.
func (db *DB) SourceDirs(ctx context.Context, corpusID int64) ([]SourceDir, error) {
	rows, err := db.r.QueryContext(ctx, `SELECT path, mtime_ns, entries FROM source_dir WHERE corpus_id = ?`, corpusID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []SourceDir
	for rows.Next() {
		var d SourceDir
		if err := rows.Scan(&d.Path, &d.MtimeNS, &d.Entries); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// ReplaceSourceDirs makes dirs a corpus's directory rows.
func (t *Tx) ReplaceSourceDirs(ctx context.Context, corpusID int64, dirs []SourceDir) error {
	if _, err := t.exec(ctx, `DELETE FROM source_dir WHERE corpus_id = ?`, corpusID); err != nil {
		return err
	}
	for len(dirs) > 0 {
		n := min(len(dirs), bulkChunk)
		rows := make([][3]any, n)
		for i, d := range dirs[:n] {
			rows[i] = [3]any{d.Path, d.MtimeNS, d.Entries}
		}
		b, err := json.Marshal(rows)
		if err != nil {
			return err
		}
		if _, err := t.exec(ctx, `INSERT INTO source_dir (corpus_id, path, mtime_ns, entries)
			SELECT ?1, value->>0, value->>1, value->>2 FROM json_each(?2) WHERE true`, corpusID, string(b)); err != nil {
			return err
		}
		dirs = dirs[n:]
	}
	return nil
}
