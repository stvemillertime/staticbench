package index

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"

	"staticbench/internal/evidence"
	"staticbench/internal/index/pivotrow"
)

// Time pivots: the stamp table (migration 0011) holds
// every exact time a sample carries, by field, and PivotTime lists the
// samples with a time at, or near, one second.

// Stamp is one exact time of a sample: unix seconds and the field's id
// (evidence.StampPath).
type Stamp struct {
	T    int64
	Path int
}

// CommonTime is the most samples one exact second may be on and still be
// listed (pivotrow.CommonTime).
const CommonTime = pivotrow.CommonTime

// ErrJunkTime: the time asked for is one that says nothing about when a
// file was made (evidence.JunkTime), so it is never pivoted on.
var ErrJunkTime = errors.New("not a time to pivot on")

// ErrCommonTime: a composed pivot names an exact second on more than
// CommonTime samples.
var ErrCommonTime = errors.New("too common to combine (a second on more than 1,000 samples); drop it")

// MaxTimeWindow is the widest window a time pivot takes: ten years
// either side. Past it the pivot is the whole stamp table, and a window
// near the end of int64 would wrap.
const MaxTimeWindow = 10 * 366 * DayWindow

// ErrTimeWindow: a time pivot's window is wider than MaxTimeWindow.
var ErrTimeWindow = errors.New("a time pivot's window is at most 10 years")

// TimeTerm writes a time pivot's term (pivotrow.TimeTerm).
func TimeTerm(t, window int64) string { return pivotrow.TimeTerm(t, window) }

// ParseTimeTerm reads one (pivotrow.ParseTimeTerm).
func ParseTimeTerm(s string) (t, window int64, ok bool) { return pivotrow.ParseTimeTerm(s) }

// SetStamps replaces a sample's exact times with stamps. Junk times and
// fields this binary does not know are left out; the features slot of an
// analyze pass calls it in the sample's transaction.
func (t *Tx) SetStamps(ctx context.Context, sampleID int64, stamps []Stamp) error {
	want := make([]Stamp, 0, len(stamps))
	for _, s := range stamps {
		if junk, _ := evidence.JunkTime(s.T); junk || evidence.StampPath(s.Path) == "" || slices.Contains(want, s) {
			continue
		}
		want = append(want, s)
	}
	rows, err := t.tx.QueryContext(ctx, `SELECT t, path FROM stamp WHERE sample_id = ?`, sampleID)
	if err != nil {
		return err
	}
	var have []Stamp
	for rows.Next() {
		var s Stamp
		if err := rows.Scan(&s.T, &s.Path); err != nil {
			_ = rows.Close()
			return err
		}
		have = append(have, s)
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return err
	}
	// Most samples are analyzed again with the times they had: write
	// only what changed.
	for _, s := range have {
		if !slices.Contains(want, s) {
			if _, err := t.tx.ExecContext(ctx, `DELETE FROM stamp WHERE t = ? AND sample_id = ? AND path = ?`, s.T, sampleID, s.Path); err != nil {
				return err
			}
		}
	}
	for _, s := range want {
		if !slices.Contains(have, s) {
			if _, err := t.tx.ExecContext(ctx, `INSERT INTO stamp (t, sample_id, path) VALUES (?, ?, ?)`, s.T, sampleID, s.Path); err != nil {
				return err
			}
		}
	}
	return nil
}

// SampleStamps lists a sample's exact times, by time then field.
func (db *DB) SampleStamps(ctx context.Context, sampleID int64) ([]Stamp, error) {
	rows, err := db.r.QueryContext(ctx, `SELECT t, path FROM stamp WHERE sample_id = ? ORDER BY t, path`, sampleID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []Stamp
	for rows.Next() {
		var s Stamp
		if err := rows.Scan(&s.T, &s.Path); err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

// busyTimesSQL is the seconds in [?1, ?2] on more samples than
// CommonTime: a compiler's or packer's constant, not a build time.
const busyTimesSQL = `SELECT t FROM stamp WHERE t BETWEEN ?1 AND ?2 GROUP BY t HAVING count(DISTINCT sample_id) > 1000`

// timePivotSQL lists the samples with a time in [?1, ?2] that is not a
// busy second, each once with its time nearest ?3 (then the lowest
// field id), nearest first. ?4 is the corpus (0: any), ?5 the limit.
// The columns are pivotSQL's, then the time, its field and its distance.
const timePivotSQL = `
WITH busy(t) AS (` + busyTimesSQL + `),
best AS (
  SELECT sample_id, t, path, row_number() OVER (PARTITION BY sample_id ORDER BY abs(t - ?3), t, path) AS rn
  FROM stamp WHERE t BETWEEN ?1 AND ?2 AND t NOT IN (SELECT t FROM busy))
SELECT s.id, s.sha256, s.size, coalesce(s.format, ''), coalesce(s.tlsh, ''), coalesce(s.first_seen, 0), coalesce(s.built, 0),
  coalesce((SELECT max(c.polarity = 'mal') FROM corpus_member cm JOIN corpus c ON c.id = cm.corpus_id WHERE cm.sample_id = s.id), 0),
  coalesce((SELECT max(c.polarity = 'good') FROM corpus_member cm JOIN corpus c ON c.id = cm.corpus_id WHERE cm.sample_id = s.id), 0),
  coalesce((SELECT group_concat(name, ',') FROM (SELECT c.name FROM corpus_member cm JOIN corpus c ON c.id = cm.corpus_id
    WHERE cm.sample_id = s.id ORDER BY c.name)), ''),
  coalesce((SELECT c.root || char(31) || cm.source FROM corpus_member cm JOIN corpus c ON c.id = cm.corpus_id WHERE cm.sample_id = s.id
    AND (?4 = 0 OR cm.corpus_id = ?4) ORDER BY cm.corpus_id LIMIT 1), ''),
  b.t, b.path
FROM best b JOIN sample s ON s.id = b.sample_id
WHERE b.rn = 1
  AND (?4 = 0 OR EXISTS (SELECT 1 FROM corpus_member cm WHERE cm.sample_id = b.sample_id AND cm.corpus_id = ?4))
ORDER BY abs(b.t - ?3), s.id
LIMIT ?5`

const timePivotCountSQL = `
WITH busy(t) AS (` + busyTimesSQL + `)
SELECT count(DISTINCT st.sample_id) FROM stamp st
WHERE st.t BETWEEN ?1 AND ?2 AND st.t NOT IN (SELECT t FROM busy)
  AND (?3 = 0 OR EXISTS (SELECT 1 FROM corpus_member cm WHERE cm.sample_id = st.sample_id AND cm.corpus_id = ?3))`

// timeCount is how many samples carry the exact second at.
func timeCount(ctx context.Context, tx *sql.Tx, at int64) (int, error) {
	var n int
	err := tx.QueryRowContext(ctx, `SELECT count(DISTINCT sample_id) FROM stamp WHERE t = ?`, at).Scan(&n)
	return n, err
}

// PivotTime lists the samples with a time in any field at the exact
// second at (window 0), or within window seconds either side of it,
// nearest first: each row says which field matched and how far off it
// is. A junk time is ErrJunkTime. A second on more than CommonTime
// samples is not a build time: when it is the one asked for exactly, the
// result has no rows, Common set and Total how many samples have it; in
// a window such seconds are left out and counted in Skipped.
func (db *DB) PivotTime(ctx context.Context, at, window int64, opts PivotOptions) (PivotResult, error) {
	res := PivotResult{Key: TimeTerm(at, window), Rows: []PivotRow{}, Time: true}
	if junk, why := evidence.JunkTime(at); junk {
		return res, fmt.Errorf("%w: %s", ErrJunkTime, why)
	}
	if window < 0 {
		window = 0
	}
	if window > MaxTimeWindow {
		return res, ErrTimeWindow
	}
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
	tx, err := db.r.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return res, err
	}
	defer func() { _ = tx.Rollback() }()
	lo, hi := at-window, at+window
	if window == 0 {
		n, err := timeCount(ctx, tx, at)
		if err != nil {
			return res, fmt.Errorf("index: time pivot: %w", err)
		}
		if n > CommonTime {
			res.Common, res.Total = true, n
			return res, nil
		}
	} else if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM (`+busyTimesSQL+`)`, lo, hi).Scan(&res.Skipped); err != nil {
		return res, fmt.Errorf("index: time pivot: %w", err)
	}
	if err := tx.QueryRowContext(ctx, timePivotCountSQL, lo, hi, corpusID).Scan(&res.Total); err != nil {
		return res, fmt.Errorf("index: time pivot count: %w", err)
	}
	rows, err := tx.QueryContext(ctx, timePivotSQL, lo, hi, at, corpusID, limit)
	if err != nil {
		return res, fmt.Errorf("index: time pivot: %w", err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var t int64
		var path int
		r, err := scanPivotRow(rows, &t, &path)
		if err != nil {
			return res, err
		}
		r.At, r.Field, r.Delta = t, evidence.StampPath(path), t-at
		res.Rows = append(res.Rows, r)
	}
	return res, rows.Err()
}

// TimeCounts is the Inspector's three numbers for one time: the samples
// with that exact second in any field, and those with a time within a
// day of it. Junk says why the time is never pivoted on (the counts are
// then 0); Common that the exact second is on more than CommonTime
// samples.
type TimeCounts struct {
	Exact  int    `json:"exact"`
	Day    int    `json:"day"`
	Common bool   `json:"common,omitempty"`
	Junk   string `json:"junk,omitempty"`
}

// DayWindow is the ±24h pivot's window, in seconds.
const DayWindow = 86400

// TimeCounts counts at's exact and ±24h pivots without listing them.
func (db *DB) TimeCounts(ctx context.Context, at int64) (TimeCounts, error) {
	var c TimeCounts
	if junk, why := evidence.JunkTime(at); junk {
		c.Junk = why
		return c, nil
	}
	tx, err := db.r.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return c, err
	}
	defer func() { _ = tx.Rollback() }()
	if c.Exact, err = timeCount(ctx, tx, at); err != nil {
		return c, fmt.Errorf("index: time counts: %w", err)
	}
	c.Common = c.Exact > CommonTime
	if err := tx.QueryRowContext(ctx, timePivotCountSQL, at-DayWindow, at+DayWindow, 0).Scan(&c.Day); err != nil {
		return c, fmt.Errorf("index: time counts: %w", err)
	}
	return c, nil
}

// timeTermSQL is the compound-select arm of a time term in a composed
// pivot (PivotSet): the samples with a time in the term's range, busy
// seconds left out. An exact term on a busy second is ErrCommonKey, as a
// common key is. Only integers are written into the statement.
func timeTermSQL(ctx context.Context, tx *sql.Tx, key string, at, window int64) (string, error) {
	if junk, why := evidence.JunkTime(at); junk {
		return "", fmt.Errorf("%w: %s: %s", ErrJunkTime, key, why)
	}
	if window > MaxTimeWindow {
		return "", fmt.Errorf("%w: %s", ErrTimeWindow, key)
	}
	if window <= 0 {
		n, err := timeCount(ctx, tx, at)
		if err != nil {
			return "", err
		}
		if n > CommonTime {
			return "", fmt.Errorf("%w: %s", ErrCommonTime, key)
		}
		return fmt.Sprintf("SELECT sample_id FROM stamp WHERE t = %d", at), nil
	}
	lo, hi := at-window, at+window
	return fmt.Sprintf(`SELECT sample_id FROM stamp WHERE t BETWEEN %d AND %d AND t NOT IN
		(SELECT t FROM stamp WHERE t BETWEEN %d AND %d GROUP BY t HAVING count(DISTINCT sample_id) > %d)`, lo, hi, lo, hi, CommonTime), nil
}
