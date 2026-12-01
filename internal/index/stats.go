package index

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// CorpusStat is a corpus as the Settings screen lists it:
// where it is, how many files it holds and how large they are, how many
// of them no engine has read yet, and when files were last added and last
// indexed.
type CorpusStat struct {
	Corpus
	Files     int
	Bytes     int64
	Unindexed int       // members with no engine run at all
	Ingested  time.Time // the newest generation that added one of its files; zero: none
	Indexed   time.Time // the newest generation an engine ran one of its files in
}

const corpusStatsSQL = `
SELECT c.id, c.name, c.polarity, c.root, c.created,
  (SELECT count(*) FROM corpus_member cm WHERE cm.corpus_id = c.id),
  (SELECT coalesce(sum(s.size), 0) FROM corpus_member cm JOIN sample s ON s.id = cm.sample_id WHERE cm.corpus_id = c.id),
  (SELECT count(*) FROM corpus_member cm WHERE cm.corpus_id = c.id
     AND NOT EXISTS (SELECT 1 FROM sample_engine se WHERE se.sample_id = cm.sample_id)),
  coalesce((SELECT coalesce(g.finished, g.started) FROM generation g WHERE g.gen =
     (SELECT max(s.ingested_gen) FROM corpus_member cm JOIN sample s ON s.id = cm.sample_id WHERE cm.corpus_id = c.id)), 0),
  coalesce((SELECT coalesce(g.finished, g.started) FROM generation g WHERE g.gen =
     (SELECT max(se.gen) FROM corpus_member cm JOIN sample_engine se ON se.sample_id = cm.sample_id WHERE cm.corpus_id = c.id)), 0)
FROM corpus c ORDER BY c.name`

// CorpusStats lists every corpus with its counts. It reads each corpus's
// memberships, so on a large index it takes a moment: call it off the UI
// goroutine.
func (db *DB) CorpusStats(ctx context.Context) ([]CorpusStat, error) {
	rows, err := db.r.QueryContext(ctx, corpusStatsSQL)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []CorpusStat
	for rows.Next() {
		var s CorpusStat
		var created, ingested, indexed int64
		if err := rows.Scan(&s.ID, &s.Name, &s.Polarity, &s.Root, &created, &s.Files, &s.Bytes, &s.Unindexed, &ingested, &indexed); err != nil {
			return nil, err
		}
		s.Created = time.Unix(created, 0)
		if ingested > 0 {
			s.Ingested = time.Unix(ingested, 0)
		}
		if indexed > 0 {
			s.Indexed = time.Unix(indexed, 0)
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

// Unindexed counts the members of a corpus no engine has read.
func (db *DB) Unindexed(ctx context.Context, corpusID int64) (int, error) {
	var n int
	err := db.r.QueryRowContext(ctx, `SELECT count(*) FROM corpus_member cm WHERE cm.corpus_id = ?
		AND NOT EXISTS (SELECT 1 FROM sample_engine se WHERE se.sample_id = cm.sample_id)`, corpusID).Scan(&n)
	return n, err
}

// EnsureCorpus returns the id of the corpus named c.Name, adding it as c
// when there is none (the corpus of opened files, which no command adds).
func (t *Tx) EnsureCorpus(ctx context.Context, c Corpus) (int64, error) {
	row, err := t.queryRow(ctx, `SELECT id FROM corpus WHERE name = ?`, c.Name)
	if err != nil {
		return 0, err
	}
	var id int64
	switch err := row.Scan(&id); {
	case err == nil:
		return id, nil
	case !errors.Is(err, sql.ErrNoRows):
		return 0, err
	}
	return t.AddCorpus(ctx, c)
}

// SetRulesetIndexed records that a pass indexing ruleset's matches
// finished at t (ruleset.indexed_at). The set's row is the rule-set
// sync's; a set never synced has none, and nothing is recorded.
func (t *Tx) SetRulesetIndexed(ctx context.Context, ruleset string, at time.Time) error {
	_, err := t.exec(ctx, `UPDATE ruleset SET indexed_at = ? WHERE name = ?`, at.Unix(), ruleset)
	return err
}

// RulesetsIndexed is when each rule set's matches were last indexed, by
// name; a set never indexed is missing.
func (db *DB) RulesetsIndexed(ctx context.Context) (map[string]time.Time, error) {
	rows, err := db.r.QueryContext(ctx, `SELECT name, indexed_at FROM ruleset WHERE indexed_at IS NOT NULL`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := map[string]time.Time{}
	for rows.Next() {
		var name string
		var at int64
		if err := rows.Scan(&name, &at); err != nil {
			return nil, err
		}
		out[name] = time.Unix(at, 0)
	}
	return out, rows.Err()
}
