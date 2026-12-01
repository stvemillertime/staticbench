package index

import (
	"context"
	"database/sql"
	"strings"

	"staticbench/internal/evidence"
)

// CorpusHealth is one corpus's health: what in it
// would make a count wrong or a pivot come up short. Settings draws it as
// one line under the corpus, and `staticbench corpus health` prints it.
// Every count is of the corpus's members (its distinct samples) but
// DupPaths, which is of its walked paths.
type CorpusHealth struct {
	Corpus
	Files int `json:"files"` // members: distinct samples
	Paths int `json:"paths"` // walked paths that registered a sample
	// DupPaths are the paths beyond the first that hold the same bytes
	// in this corpus: Paths minus the distinct samples they name.
	DupPaths int `json:"dup_paths"`
	// Shared are the members another corpus holds too; SharedWith is
	// how many each other corpus shares, by its name.
	Shared     int            `json:"shared"`
	SharedWith map[string]int `json:"shared_with,omitempty"`
	// NotAnalyzed are members that lack a finished run (ok or
	// unsupported) of one of the slots asked about: the next corpus
	// analyze runs them. A failed run counts here, since it is retried.
	NotAnalyzed int `json:"not_analyzed"`
	// Missing are members whose bytes are not in the store, or not at
	// the size the index has (corpus.Health stats the store; the index
	// alone leaves it 0).
	Missing int `json:"missing"`
	// Unparsed are members whose format no parser of staticbench reads
	// (sniffed as unknown): they have YARA-X's byte-level evidence only.
	Unparsed int `json:"unparsed"`
}

// HealthPart is one count of a health line, as Settings and the CLI
// both word it.
type HealthPart struct {
	N    int
	Word string
	// Bad: a nonzero count here is something to fix (a sample missing
	// from the store, one not analyzed), not only something to know.
	Bad bool
}

// Health words, as drawn. The glossary explains each of them.
const (
	HealthDup         = "duplicate paths"
	HealthShared      = "in other corpora"
	HealthNotAnalyzed = "not analyzed"
	HealthMissing     = "missing from store"
	HealthUnparsed    = "unparsed"
)

// Parts are the line's counts in the order they are drawn.
func (h CorpusHealth) Parts() []HealthPart {
	return []HealthPart{
		{h.DupPaths, HealthDup, false},
		{h.Shared, HealthShared, false},
		{h.NotAnalyzed, HealthNotAnalyzed, true},
		{h.Missing, HealthMissing, true},
		{h.Unparsed, HealthUnparsed, false},
	}
}

// CorpusHealth counts every corpus's health from the index, by name
// order; Missing is left 0 (it needs the store). slots are the engine
// slots a sample must have a finished run of to count as analyzed (the
// pass's own, analyze.EngineNames; none: any run at all). It reads every
// membership a few times over, so on a large index it takes seconds: call
// it off the UI goroutine.
func (db *DB) CorpusHealth(ctx context.Context, slots []string) ([]CorpusHealth, error) {
	cs, err := db.Corpora(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]CorpusHealth, len(cs))
	at := make(map[int64]*CorpusHealth, len(cs))
	names := make(map[int64]string, len(cs))
	for i, c := range cs {
		out[i].Corpus = c
		at[c.ID] = &out[i]
		names[c.ID] = c.Name
	}
	count := func(q string, set func(h *CorpusHealth, n int), args ...any) error {
		return db.eachCount(ctx, q, func(id int64, n int) {
			if h := at[id]; h != nil {
				set(h, n)
			}
		}, args...)
	}
	if err := count(`SELECT corpus_id, count(*) FROM corpus_member GROUP BY corpus_id`,
		func(h *CorpusHealth, n int) { h.Files = n }); err != nil {
		return nil, err
	}
	// The paths and the distinct samples they name, in one pass.
	rows, err := db.r.QueryContext(ctx, `SELECT corpus_id, count(*), count(DISTINCT sample_id) FROM source_file
		WHERE status = 'ok' AND sample_id IS NOT NULL GROUP BY corpus_id`)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var id int64
		var paths, distinct int
		if err := rows.Scan(&id, &paths, &distinct); err != nil {
			_ = rows.Close()
			return nil, err
		}
		if h := at[id]; h != nil {
			h.Paths, h.DupPaths = paths, paths-distinct
		}
	}
	if err := closeRows(rows); err != nil {
		return nil, err
	}
	if err := count(`SELECT a.corpus_id, count(*) FROM corpus_member a WHERE EXISTS
		(SELECT 1 FROM corpus_member b WHERE b.sample_id = a.sample_id AND b.corpus_id <> a.corpus_id) GROUP BY a.corpus_id`,
		func(h *CorpusHealth, n int) { h.Shared = n }); err != nil {
		return nil, err
	}
	pairs, err := db.r.QueryContext(ctx, `SELECT a.corpus_id, b.corpus_id, count(*) FROM corpus_member a
		JOIN corpus_member b ON b.sample_id = a.sample_id AND b.corpus_id <> a.corpus_id GROUP BY a.corpus_id, b.corpus_id`)
	if err != nil {
		return nil, err
	}
	for pairs.Next() {
		var id, other int64
		var n int
		if err := pairs.Scan(&id, &other, &n); err != nil {
			_ = pairs.Close()
			return nil, err
		}
		if h := at[id]; h != nil {
			if h.SharedWith == nil {
				h.SharedWith = map[string]int{}
			}
			h.SharedWith[names[other]] = n
		}
	}
	if err := closeRows(pairs); err != nil {
		return nil, err
	}
	notRun := `NOT EXISTS (SELECT 1 FROM sample_engine se WHERE se.sample_id = cm.sample_id)`
	var args []any
	if len(slots) > 0 {
		var ors []string
		for _, s := range slots {
			ors = append(ors, `NOT EXISTS (SELECT 1 FROM sample_engine se JOIN engine e ON e.id = se.engine_id
				WHERE se.sample_id = cm.sample_id AND e.slot = ? AND se.status NOT IN ('error', 'crashed', 'timeout'))`)
			args = append(args, s)
		}
		notRun = "(" + strings.Join(ors, " OR ") + ")"
	}
	if err := count(`SELECT cm.corpus_id, count(*) FROM corpus_member cm WHERE `+notRun+` GROUP BY cm.corpus_id`,
		func(h *CorpusHealth, n int) { h.NotAnalyzed = n }, args...); err != nil {
		return nil, err
	}
	if err := count(`SELECT cm.corpus_id, count(*) FROM corpus_member cm JOIN sample s ON s.id = cm.sample_id
		WHERE coalesce(s.format, '') IN ('', 'unknown') GROUP BY cm.corpus_id`,
		func(h *CorpusHealth, n int) { h.Unparsed = n }); err != nil {
		return nil, err
	}
	return out, nil
}

// MultiCorpus counts the samples that more than one corpus holds.
func (db *DB) MultiCorpus(ctx context.Context) (int, error) {
	var n int
	err := db.r.QueryRowContext(ctx, `SELECT count(*) FROM (SELECT sample_id FROM corpus_member
		GROUP BY sample_id HAVING count(*) > 1)`).Scan(&n)
	return n, err
}

// SampleBlob is a sample as the store should hold it.
type SampleBlob struct {
	ID     int64
	SHA256 evidence.BufferID
	Size   int64
}

// SampleBlobs lists every sample that a corpus holds, by id.
func (db *DB) SampleBlobs(ctx context.Context) ([]SampleBlob, error) {
	rows, err := db.r.QueryContext(ctx, `SELECT s.id, s.sha256, s.size FROM sample s
		WHERE EXISTS (SELECT 1 FROM corpus_member cm WHERE cm.sample_id = s.id) ORDER BY s.id`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []SampleBlob
	for rows.Next() {
		var b SampleBlob
		var sha []byte
		if err := rows.Scan(&b.ID, &sha, &b.Size); err != nil {
			return nil, err
		}
		copy(b.SHA256[:], sha)
		out = append(out, b)
	}
	return out, rows.Err()
}

// CorporaOf counts, for each corpus, how many of samples it holds.
func (db *DB) CorporaOf(ctx context.Context, samples map[int64]bool) (map[int64]int, error) {
	out := map[int64]int{}
	if len(samples) == 0 {
		return out, nil
	}
	rows, err := db.r.QueryContext(ctx, `SELECT corpus_id, sample_id FROM corpus_member`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var c, s int64
		if err := rows.Scan(&c, &s); err != nil {
			return nil, err
		}
		if samples[s] {
			out[c]++
		}
	}
	return out, rows.Err()
}

func (db *DB) eachCount(ctx context.Context, q string, fn func(id int64, n int), args ...any) error {
	rows, err := db.r.QueryContext(ctx, q, args...)
	if err != nil {
		return err
	}
	for rows.Next() {
		var id int64
		var n int
		if err := rows.Scan(&id, &n); err != nil {
			_ = rows.Close()
			return err
		}
		fn(id, n)
	}
	return closeRows(rows)
}

func closeRows(rows *sql.Rows) error {
	err := rows.Err()
	if cerr := rows.Close(); err == nil {
		err = cerr
	}
	return err
}
