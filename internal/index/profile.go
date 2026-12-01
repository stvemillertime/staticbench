package index

import (
	"context"

	"staticbench/internal/evidence"
)

// SliceSample is one sample of a rule profile's slice.
type SliceSample struct {
	SHA256 evidence.BufferID
	Size   int64
	Format string
	Mal    bool // in a malware corpus (else goodware only)
}

// ProfileSlice lists the slice `rule profile` times rules over: the first
// n malware samples and the first n goodware samples in sha256 order, of
// 1 to maxSize bytes, that keep(sha) accepts (the store holds them). A
// sample in both a malware and a goodware corpus is malware, as a corpus
// scan phases it. sha256 order is reproducible and independent of ingest
// order, and a sha256 is a uniform draw, so the slice is a fair sample of
// each corpus that only changes when its first members do. Rows are read
// in order along sample's sha256 index until n are kept.
func (db *DB) ProfileSlice(ctx context.Context, n int, maxSize int64, keep func(evidence.BufferID) bool) (mal, good []SliceSample, err error) {
	pick := func(where string, mal bool) ([]SliceSample, error) {
		if n <= 0 {
			return nil, nil
		}
		//nolint:gosec // where is one of the two constants below
		rows, err := db.r.QueryContext(ctx, `SELECT s.sha256, s.size, coalesce(s.format, '') FROM sample s
			WHERE s.size > 0 AND s.size <= ? AND `+where+` ORDER BY s.sha256`, maxSize)
		if err != nil {
			return nil, err
		}
		defer func() { _ = rows.Close() }()
		var out []SliceSample
		for rows.Next() {
			var s SliceSample
			var sha []byte
			if err := rows.Scan(&sha, &s.Size, &s.Format); err != nil {
				return nil, err
			}
			copy(s.SHA256[:], sha)
			s.Mal = mal
			if keep != nil && !keep(s.SHA256) {
				continue
			}
			out = append(out, s)
			if len(out) == n {
				break
			}
		}
		return out, rows.Err()
	}
	const inMal = `EXISTS (SELECT 1 FROM corpus_member m JOIN corpus c ON c.id = m.corpus_id WHERE m.sample_id = s.id AND c.polarity = 'mal')`
	const inGood = `EXISTS (SELECT 1 FROM corpus_member m JOIN corpus c ON c.id = m.corpus_id WHERE m.sample_id = s.id AND c.polarity = 'good')`
	if mal, err = pick(inMal, true); err != nil {
		return nil, nil, err
	}
	if good, err = pick(inGood+` AND NOT `+inMal, false); err != nil {
		return nil, nil, err
	}
	return mal, good, nil
}
