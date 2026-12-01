package index

import (
	"context"
	"encoding/json"
	"fmt"
)

// SharedEvidence counts, for each sample in ids, how many of keys it
// carries: the "shared evidence" between the open sample (whose indexed
// keys these are) and a row of its pivot list. Keys the index does not hold count
// for nothing, and a sample that shares none is absent from the result.
func (db *DB) SharedEvidence(ctx context.Context, keys []string, ids []int64) (map[int64]int, error) {
	out := make(map[int64]int, len(ids))
	if len(keys) == 0 || len(ids) == 0 {
		return out, nil
	}
	karg, err := lookupJSON(keys)
	if err != nil {
		return nil, err
	}
	iarg, err := json.Marshal(ids)
	if err != nil {
		return nil, err
	}
	// The open sample's keys are resolved to IDs once; each sample's
	// postings are then read through posting_by_sample.
	rows, err := db.r.QueryContext(ctx, `
		WITH `+lookupCTE+`,
		  mine AS MATERIALIZED (SELECT ek.id FROM j `+keyJoin+`),
		  mylone AS MATERIALIZED (SELECT l.h, l.sample_id FROM j JOIN lone l ON l.h = j.h2)
		SELECT s.value, (SELECT count(*) FROM posting p WHERE p.sample_id = s.value AND p.key_id IN (SELECT id FROM mine))
		  + (SELECT count(*) FROM mylone WHERE mylone.sample_id = s.value)
		FROM json_each(?2) s`, karg, string(iarg))
	if err != nil {
		return nil, fmt.Errorf("index: shared evidence: %w", err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var id int64
		var n int
		if err := rows.Scan(&id, &n); err != nil {
			return nil, err
		}
		if n > 0 {
			out[id] = n
		}
	}
	return out, rows.Err()
}
