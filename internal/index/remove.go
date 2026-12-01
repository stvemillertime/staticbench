package index

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"

	"staticbench/internal/evidence"
)

// RemoveStats counts what RemoveCorpus deleted (or, rolled back, would
// delete).
type RemoveStats struct {
	Members     int   `json:"members"`      // corpus_member rows
	SourceFiles int   `json:"source_files"` // source_file rows
	Orphans     int   `json:"orphans"`      // samples held by no other corpus, deleted
	Shared      int   `json:"shared"`       // samples kept because another corpus holds them
	OrphanBytes int64 `json:"orphan_bytes"` // total size of the orphans
	Postings    int   `json:"postings"`     // posting rows deleted
	Lone        int   `json:"lone"`         // lone keys deleted (keys only an orphan carried)
	Keys        int   `json:"keys"`         // evidence keys whose prevalence was recomputed
}

// RemoveCorpus deletes a corpus and everything only it explains, in this
// transaction:
//
//   - its corpus_member and source_file rows, and the corpus row;
//   - orphans (samples no other corpus holds) with their postings, engine
//     runs;
//   - any unfinished "ingest <name>" generation is closed, so re-adding the
//     name later starts a fresh one.
//
// Prevalence is recomputed for every key the corpus's samples carried, and
// the totals are refreshed, under gen. The orphans' sha256s are returned so
// the caller can delete their store files after commit.
func (t *Tx) RemoveCorpus(ctx context.Context, c Corpus, gen int64) (RemoveStats, []evidence.BufferID, error) {
	var st RemoveStats
	if err := t.rmTables(ctx); err != nil {
		return st, nil, err
	}
	if _, err := t.tx.ExecContext(ctx, `INSERT INTO rm_member SELECT sample_id FROM corpus_member WHERE corpus_id = ?`, c.ID); err != nil {
		return st, nil, err
	}
	orphans, err := t.removeMembers(ctx, c, &st)
	if err != nil {
		return st, nil, err
	}
	for _, op := range []struct {
		n    *int
		q    string
		args []any
	}{
		{&st.SourceFiles, `DELETE FROM source_file WHERE corpus_id = ?`, []any{c.ID}},
		{nil, `DELETE FROM source_dir WHERE corpus_id = ?`, []any{c.ID}},
		{nil, `UPDATE generation SET finished = started WHERE finished IS NULL AND reason = ?`, []any{"ingest " + c.Name}},
		{nil, `DELETE FROM corpus WHERE id = ?`, []any{c.ID}},
	} {
		if err := t.rmExec(ctx, op.n, op.q, op.args...); err != nil {
			return st, nil, err
		}
	}
	// A key no sample carries any more keeps a zeroed prevalence row; that
	// is what the recompute writes for an empty posting list.
	if _, err := t.RecomputeDirty(ctx, gen); err != nil {
		return st, nil, err
	}
	return st, orphans, nil
}

// PruneStats counts what the removal pass of an ingest (PruneCorpus)
// removed.
type PruneStats struct {
	Paths   int `json:"paths"` // source_file rows of deleted files
	Members int `json:"members"`
	Orphans int `json:"orphans"`
	Keys    int `json:"keys"` // keys queued for recompute
}

// PruneCorpus is the removal pass for files deleted or changed inside a
// corpus (M0 step 6 note, built in M1): it deletes the source_file rows of
// deletedPaths, then every membership of c that no remaining source_file
// row of c points at (the file is gone, or now holds other bytes), with
// RemoveCorpus's rules for orphans. Members whose
// recorded source path no longer holds them get another path that does.
// The keys their postings carry are queued for RecomputeDirty, which the
// caller runs. The orphans' sha256s are returned for store cleanup after
// commit.
func (t *Tx) PruneCorpus(ctx context.Context, c Corpus, deletedPaths []string) (PruneStats, []evidence.BufferID, error) {
	var ps PruneStats
	if len(deletedPaths) > 0 {
		b, err := json.Marshal(deletedPaths)
		if err != nil {
			return ps, nil, err
		}
		if err := t.rmExec(ctx, &ps.Paths, `DELETE FROM source_file WHERE corpus_id = ? AND path IN (SELECT value FROM json_each(?))`, c.ID, string(b)); err != nil {
			return ps, nil, err
		}
	}
	if err := t.rmTables(ctx); err != nil {
		return ps, nil, err
	}
	if _, err := t.tx.ExecContext(ctx, `INSERT INTO rm_member SELECT m.sample_id FROM corpus_member m
		WHERE m.corpus_id = ?1 AND NOT EXISTS (SELECT 1 FROM source_file f WHERE f.sample_id = m.sample_id AND f.corpus_id = ?1)`, c.ID); err != nil {
		return ps, nil, err
	}
	var st RemoveStats
	orphans, err := t.removeMembers(ctx, c, &st)
	if err != nil {
		return ps, nil, err
	}
	ps.Members, ps.Orphans, ps.Keys = st.Members, st.Orphans, st.Keys
	// Repoint members whose source path was deleted or now holds other
	// bytes; for goodware the OS tag follows the path's top directory.
	osExpr := `os`
	if c.Polarity == Good {
		osExpr = `CASE WHEN instr(src, '/') > 0 THEN substr(src, 1, instr(src, '/') - 1) END`
	}
	if err := t.rmExec(ctx, nil, `UPDATE corpus_member SET (source, os) = (
		  SELECT src, `+osExpr+` FROM (SELECT min(f.path) AS src FROM source_file f
		    WHERE f.corpus_id = ?1 AND f.sample_id = corpus_member.sample_id))
		WHERE corpus_id = ?1 AND NOT EXISTS (SELECT 1 FROM source_file f
		  WHERE f.corpus_id = ?1 AND f.path = corpus_member.source AND f.sample_id = corpus_member.sample_id)`, c.ID); err != nil {
		return ps, nil, err
	}
	return ps, orphans, nil
}

func (t *Tx) rmExec(ctx context.Context, n *int, q string, args ...any) error {
	res, err := t.tx.ExecContext(ctx, q, args...)
	if err != nil {
		return fmt.Errorf("index: remove members: %w", err)
	}
	if n != nil {
		a, _ := res.RowsAffected()
		*n += int(a)
	}
	return nil
}

// rmTables (re)creates the temp tables removeMembers works from.
func (t *Tx) rmTables(ctx context.Context) error {
	for _, q := range []string{
		`DROP TABLE IF EXISTS temp.rm_member`,
		`DROP TABLE IF EXISTS temp.rm_orphan`,
		`DROP TABLE IF EXISTS temp.rm_probe`,
		`CREATE TEMP TABLE rm_member (sample_id INTEGER PRIMARY KEY)`,
		`CREATE TEMP TABLE rm_orphan (sample_id INTEGER PRIMARY KEY)`,
		`CREATE TEMP TABLE rm_probe (probe_id INTEGER PRIMARY KEY)`,
	} {
		if _, err := t.tx.ExecContext(ctx, q); err != nil {
			return fmt.Errorf("index: remove members: %w", err)
		}
	}
	return nil
}

// removeMembers deletes c's memberships of the samples in temp.rm_member.
// Orphans (samples no other corpus holds) go with their postings, engine
// runs. Every key the removed samples were posted under is queued for
// recompute. The temp tables are dropped at the end. Temp-table statements
// bypass the Tx statement cache, which would hold a stale schema.
func (t *Tx) removeMembers(ctx context.Context, c Corpus, st *RemoveStats) ([]evidence.BufferID, error) {
	if _, err := t.tx.ExecContext(ctx, `INSERT INTO rm_orphan SELECT m.sample_id FROM rm_member m
		WHERE NOT EXISTS (SELECT 1 FROM corpus_member o WHERE o.sample_id = m.sample_id AND o.corpus_id <> ?)`, c.ID); err != nil {
		return nil, err
	}
	// Keys to recompute: everything the removed samples were posted under.
	if err := t.rmExec(ctx, nil, `INSERT INTO dirty_key (key_id) SELECT DISTINCT p.key_id FROM posting p
		JOIN rm_member m ON m.sample_id = p.sample_id WHERE true ON CONFLICT DO NOTHING`); err != nil {
		return nil, err
	}
	var keys int
	if err := t.tx.QueryRowContext(ctx, `SELECT count(DISTINCT p.key_id) FROM posting p JOIN rm_member m ON m.sample_id = p.sample_id`).Scan(&keys); err != nil {
		return nil, err
	}
	st.Keys = keys

	var orphans []evidence.BufferID
	rows, err := t.tx.QueryContext(ctx, `SELECT s.sha256, s.size FROM sample s JOIN rm_orphan o ON o.sample_id = s.id ORDER BY s.id`)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var sha []byte
		var size int64
		if err := rows.Scan(&sha, &size); err != nil {
			_ = rows.Close()
			return nil, err
		}
		var id evidence.BufferID
		copy(id[:], sha)
		orphans = append(orphans, id)
		st.OrphanBytes += size
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	st.Orphans = len(orphans)
	var members int
	if err := t.tx.QueryRowContext(ctx, `SELECT count(*) FROM rm_member`).Scan(&members); err != nil {
		return nil, err
	}
	st.Shared = members - st.Orphans
	// Stored probes that hit a removed sample get their counts recomputed
	// once the memberships are gone; an orphan's hits go with it.
	if err := t.rmExec(ctx, nil, `INSERT INTO rm_probe SELECT DISTINCT probe_id FROM probe_hit
		WHERE sample_id IN (SELECT sample_id FROM rm_member)`); err != nil {
		return nil, err
	}

	ops := []struct {
		n    *int
		q    string
		args []any
	}{
		{&st.Postings, `DELETE FROM posting WHERE sample_id IN (SELECT sample_id FROM rm_orphan)`, nil},
		{&st.Lone, `DELETE FROM lone WHERE sample_id IN (SELECT sample_id FROM rm_orphan)`, nil},
		{nil, `DELETE FROM stamp WHERE sample_id IN (SELECT sample_id FROM rm_orphan)`, nil},
		{nil, `DELETE FROM probe_hit WHERE sample_id IN (SELECT sample_id FROM rm_orphan)`, nil},
		{nil, `DELETE FROM sample_engine WHERE sample_id IN (SELECT sample_id FROM rm_orphan)`, nil},
		// A skipped or errored path may still point at an orphan; keep the
		// row, drop the reference.
		{nil, `UPDATE source_file SET sample_id = NULL WHERE sample_id IN (SELECT sample_id FROM rm_orphan)`, nil},
		{&st.Members, `DELETE FROM corpus_member WHERE corpus_id = ? AND sample_id IN (SELECT sample_id FROM rm_member)`, []any{c.ID}},
		{nil, `DELETE FROM sample WHERE id IN (SELECT sample_id FROM rm_orphan)`, nil},
	}
	for _, op := range ops {
		if err := t.rmExec(ctx, op.n, op.q, op.args...); err != nil {
			return nil, err
		}
	}
	if _, err := t.tx.ExecContext(ctx, recountRemoved); err != nil {
		return nil, fmt.Errorf("index: remove members: %w", err)
	}
	for _, q := range []string{`DROP TABLE temp.rm_member`, `DROP TABLE temp.rm_orphan`, `DROP TABLE temp.rm_probe`} {
		if err := t.rmExec(ctx, nil, q); err != nil {
			return nil, err
		}
	}
	return orphans, nil
}

// CorpusByName looks a corpus up inside the transaction.
func (t *Tx) CorpusByName(ctx context.Context, name string) (Corpus, error) {
	row, err := t.queryRow(ctx, `SELECT `+corpusCols+` FROM corpus WHERE name = ?`, name)
	if err != nil {
		return Corpus{}, err
	}
	c, err := scanCorpus(row)
	if errors.Is(err, sql.ErrNoRows) {
		return c, fmt.Errorf("%w: corpus %q", ErrNotFound, name)
	}
	return c, err
}
