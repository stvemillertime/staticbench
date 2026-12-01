package index

import (
	"context"
	"database/sql"
	"encoding/json"
	"staticbench/internal/scan/plan"
)

// ScanTarget is a stored sample the corpus test scanner may read (the
// leaf scan/plan's, ADR 0003).
type ScanTarget = plan.ScanTarget

// ScanTargets lists the members of the named corpora (every corpus whose
// polarity is mal or good when names is empty, so a references or
// unknown-polarity corpus is scanned only when named), in sample id order,
// with their polarity.
func (db *DB) ScanTargets(ctx context.Context, names []string) ([]ScanTarget, error) {
	var ids []int64
	if len(names) == 0 {
		cs, err := db.Corpora(ctx)
		if err != nil {
			return nil, err
		}
		for _, c := range cs {
			if c.Polarity == Mal || c.Polarity == Good {
				ids = append(ids, c.ID)
			}
		}
	} else {
		for _, n := range names {
			c, err := db.Corpus(ctx, n)
			if err != nil {
				return nil, err
			}
			ids = append(ids, c.ID)
		}
	}
	if len(ids) == 0 {
		return nil, nil
	}
	idsJSON, err := json.Marshal(ids)
	if err != nil {
		return nil, err
	}
	var out []ScanTarget
	tx, err := db.r.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()
	err = func() error {
		rows, err := tx.QueryContext(ctx, `SELECT s.id, s.sha256, s.size, coalesce(s.format, ''), s.ingested_gen,
			  coalesce((SELECT max(c.polarity = 'mal') FROM corpus_member m JOIN corpus c ON c.id = m.corpus_id WHERE m.sample_id = s.id), 0),
			  coalesce((SELECT max(c.polarity = 'good') FROM corpus_member m JOIN corpus c ON c.id = m.corpus_id WHERE m.sample_id = s.id), 0)
			FROM sample s
			WHERE s.id IN (SELECT cm.sample_id FROM corpus_member cm WHERE cm.corpus_id IN (SELECT value FROM json_each(?)))
			ORDER BY s.id`, string(idsJSON))
		if err != nil {
			return err
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var t ScanTarget
			var sha []byte
			if err := rows.Scan(&t.ID, &sha, &t.Size, &t.Format, &t.Gen, &t.Mal, &t.Good); err != nil {
				return err
			}
			copy(t.SHA256[:], sha)
			out = append(out, t)
		}
		return rows.Err()
	}()
	return out, err
}
