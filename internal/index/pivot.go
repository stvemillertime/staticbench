package index

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"staticbench/internal/index/pivotrow"
	"strings"
)

// The rows of a pivot live in the leaf pivotrow (ADR 0003).

// BuiltText draws a sample's build time (pivotrow.BuiltText).
func BuiltText(unix int64) string { return pivotrow.BuiltText(unix) }

// PivotRow is one corpus sample that carries a pivoted key.
type PivotRow = pivotrow.Row

// PivotResult is a pivot: its rows and how many samples share the key.
type PivotResult = pivotrow.Result

// PivotOptions narrow a pivot.
type PivotOptions struct {
	Corpus string // only samples in this corpus; "" = every corpus
	Limit  int    // most rows returned; 0 = DefaultPivotLimit
}

// DefaultPivotLimit caps a pivot list. A 500-sample list is budgeted
// at 100 ms; a common feature can sit on most of a corpus, so the list is
// cut and Total says how many samples share the key.
const DefaultPivotLimit = 1000

// pivotSQL joins the key's postings to the sample table with each
// sample's polarity, corpora and one source path. Every
// correlated lookup goes through the sample_id indexes (migration 0002),
// so the cost is per returned row, not per corpus.
const pivotSQL = `
SELECT s.id, s.sha256, s.size, coalesce(s.format, ''), coalesce(s.tlsh, ''), coalesce(s.first_seen, 0), coalesce(s.built, 0),
  coalesce((SELECT max(c.polarity = 'mal') FROM corpus_member cm JOIN corpus c ON c.id = cm.corpus_id WHERE cm.sample_id = s.id), 0),
  coalesce((SELECT max(c.polarity = 'good') FROM corpus_member cm JOIN corpus c ON c.id = cm.corpus_id WHERE cm.sample_id = s.id), 0),
  coalesce((SELECT group_concat(name, ',') FROM (SELECT c.name FROM corpus_member cm JOIN corpus c ON c.id = cm.corpus_id
    WHERE cm.sample_id = s.id ORDER BY c.name)), ''),
  coalesce((SELECT c.root || char(31) || cm.source FROM corpus_member cm JOIN corpus c ON c.id = cm.corpus_id WHERE cm.sample_id = s.id
    AND (?2 = 0 OR cm.corpus_id = ?2) ORDER BY cm.corpus_id LIMIT 1), '')
FROM posting p JOIN sample s ON s.id = p.sample_id
WHERE p.key_id = ?1
  AND (?2 = 0 OR EXISTS (SELECT 1 FROM corpus_member cm WHERE cm.sample_id = p.sample_id AND cm.corpus_id = ?2))
ORDER BY p.sample_id
LIMIT ?3`

const pivotCountSQL = `
SELECT count(*) FROM posting p WHERE p.key_id = ?1
  AND (?2 = 0 OR EXISTS (SELECT 1 FROM corpus_member cm WHERE cm.sample_id = p.sample_id AND cm.corpus_id = ?2))`

// Pivot lists the corpus samples carrying key
// (postings ⋈ sample). A key the index does not hold has no
// rows; an unknown corpus name is ErrNotFound. A common key has no rows
// and Common set. Strings are never indexed,
// so they never pivot.
func (db *DB) Pivot(ctx context.Context, key string, opts PivotOptions) (PivotResult, error) {
	res := PivotResult{Key: key, Rows: []PivotRow{}}
	limit := opts.Limit
	if limit <= 0 {
		limit = DefaultPivotLimit
	}
	var corpusID int64
	if opts.Corpus != "" {
		c, err := db.Corpus(ctx, opts.Corpus)
		if err != nil {
			return res, err
		}
		corpusID = c.ID
	}
	// One read transaction, so the count and the rows see one snapshot.
	tx, err := db.r.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return res, err
	}
	defer func() { _ = tx.Rollback() }()
	keyID, ok, err := keyID(ctx, tx, key)
	if err != nil {
		return res, err
	}
	if !ok {
		// A key one sample carries pivots to that sample (keys.go).
		sid, lone, err := loneSample(ctx, tx, key)
		if err != nil || !lone {
			return res, err
		}
		if corpusID != 0 {
			var in bool
			if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM corpus_member WHERE sample_id = ? AND corpus_id = ?)`, sid, corpusID).Scan(&in); err != nil || !in {
				return res, err
			}
		}
		r, err := scanPivotRow(tx.QueryRowContext(ctx, pivotSamplesSQL, sid))
		if errors.Is(err, sql.ErrNoRows) {
			return res, nil
		}
		if err != nil {
			return res, fmt.Errorf("index: pivot: %w", err)
		}
		res.Total, res.Rows = 1, append(res.Rows, r)
		return res, nil
	}
	if res.Common, err = keyIsCommon(ctx, tx, keyID); err != nil || res.Common {
		return res, err // a common key's samples are not listed
	}
	if err := tx.QueryRowContext(ctx, pivotCountSQL, keyID, corpusID).Scan(&res.Total); err != nil {
		return res, fmt.Errorf("index: pivot count: %w", err)
	}
	rows, err := tx.QueryContext(ctx, pivotSQL, keyID, corpusID, limit)
	if err != nil {
		return res, fmt.Errorf("index: pivot: %w", err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		r, err := scanPivotRow(rows)
		if err != nil {
			return res, err
		}
		res.Rows = append(res.Rows, r)
	}
	return res, rows.Err()
}

// scanPivotRow reads one row of pivotSQL's columns, and any columns
// after them into more.
func scanPivotRow(row interface{ Scan(...any) error }, more ...any) (PivotRow, error) {
	var r PivotRow
	var sha []byte
	var corpora string
	dst := append([]any{&r.ID, &sha, &r.Size, &r.Format, &r.TLSH, &r.FirstSeen, &r.Built, &r.Mal, &r.Good, &corpora, &r.Source}, more...)
	if err := row.Scan(dst...); err != nil {
		return r, err
	}
	// The source comes with its corpus's root (root, 0x1f, path).
	if root, src, ok := strings.Cut(r.Source, "\x1f"); ok {
		r.Root, r.Source = root, src
	}
	copy(r.SHA256[:], sha)
	r.Corpora = splitList(corpora)
	if r.Corpora == nil {
		r.Corpora = []string{}
	}
	return r, nil
}

func splitList(s string) []string {
	if s == "" {
		return nil
	}
	return strings.Split(s, ",")
}

// pivotSamplesSQL is pivotSQL's row for one sample by id.
const pivotSamplesSQL = `
SELECT s.id, s.sha256, s.size, coalesce(s.format, ''), coalesce(s.tlsh, ''), coalesce(s.first_seen, 0), coalesce(s.built, 0),
  coalesce((SELECT max(c.polarity = 'mal') FROM corpus_member cm JOIN corpus c ON c.id = cm.corpus_id WHERE cm.sample_id = s.id), 0),
  coalesce((SELECT max(c.polarity = 'good') FROM corpus_member cm JOIN corpus c ON c.id = cm.corpus_id WHERE cm.sample_id = s.id), 0),
  coalesce((SELECT group_concat(name, ',') FROM (SELECT c.name FROM corpus_member cm JOIN corpus c ON c.id = cm.corpus_id
    WHERE cm.sample_id = s.id ORDER BY c.name)), ''),
  coalesce((SELECT c.root || char(31) || cm.source FROM corpus_member cm JOIN corpus c ON c.id = cm.corpus_id WHERE cm.sample_id = s.id ORDER BY cm.corpus_id LIMIT 1), '')
FROM sample s WHERE s.id = ?`

// PivotSamples lists samples by id as pivot rows, in the order given: the
// code-reuse pivot lists the samples an on-demand
// scan matched, not a key's postings. An id the index no longer holds is
// skipped. At most DefaultPivotLimit ids are read.
func (db *DB) PivotSamples(ctx context.Context, ids []int64) ([]PivotRow, error) {
	ids = ids[:min(len(ids), DefaultPivotLimit)]
	out := make([]PivotRow, 0, len(ids))
	tx, err := db.r.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()
	st, err := tx.PrepareContext(ctx, pivotSamplesSQL)
	if err != nil {
		return nil, fmt.Errorf("index: pivot samples: %w", err)
	}
	defer func() { _ = st.Close() }()
	for _, id := range ids {
		r, err := scanPivotRow(st.QueryRowContext(ctx, id))
		if errors.Is(err, sql.ErrNoRows) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("index: pivot samples: %w", err)
		}
		out = append(out, r)
	}
	return out, nil
}
