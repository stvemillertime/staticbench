package index

import (
	"context"
	"slices"
	"strings"

	"staticbench/internal/evidence"
)

// KnownSample is what the index knows of a file by its sha256 (the Queue
// page's "known" column): the corpora that hold it, by name,
// and whether any of them is a malware or a goodware corpus. A sample in
// no corpus (a reference binary only) has neither.
type KnownSample struct {
	Mal, Good bool
	Corpora   []string // sorted
}

// Polarity is the sample's side as a word: "mal", "good", "mal+good",
// or the first corpus's name when it is in neither kind (the "opened"
// corpus of files opened from outside any corpus), "indexed" with none.
func (k KnownSample) Polarity() string {
	switch {
	case k.Mal && k.Good:
		return "mal+good"
	case k.Mal:
		return "mal"
	case k.Good:
		return "good"
	case len(k.Corpora) > 0:
		return k.Corpora[0]
	}
	return "indexed"
}

const knownSQL = `SELECT s.sha256, coalesce(c.name, ''), coalesce(c.polarity, '')
	FROM sample s LEFT JOIN corpus_member cm ON cm.sample_id = s.id LEFT JOIN corpus c ON c.id = cm.corpus_id
	WHERE s.sha256 IN (?`

// knownChunk caps the hashes of one query (SQLite's variable limit is
// 32,766; a short IN list keeps the plan on the sha256 index).
const knownChunk = 500

// KnownSamples looks the hashes up in the sample table. A hash the index
// does not hold is absent from the map. It only reads.
func (db *DB) KnownSamples(ctx context.Context, shas []evidence.BufferID) (map[evidence.BufferID]KnownSample, error) {
	out := make(map[evidence.BufferID]KnownSample, len(shas))
	for len(shas) > 0 {
		part := shas[:min(len(shas), knownChunk)]
		shas = shas[len(part):]
		args := make([]any, len(part))
		for i := range part {
			args[i] = part[i][:]
		}
		q := knownSQL + strings.Repeat(",?", len(part)-1) + ")" //nolint:gosec // placeholders only; the hashes are bound
		rows, err := db.r.QueryContext(ctx, q, args...)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var sha []byte
			var name, pol string
			if err := rows.Scan(&sha, &name, &pol); err != nil {
				_ = rows.Close()
				return nil, err
			}
			var id evidence.BufferID
			copy(id[:], sha)
			k := out[id]
			switch Polarity(pol) {
			case Mal:
				k.Mal = true
			case Good:
				k.Good = true
			}
			if name != "" && !slices.Contains(k.Corpora, name) {
				k.Corpora = append(k.Corpora, name)
				slices.Sort(k.Corpora)
			}
			out[id] = k
		}
		err = rows.Err()
		_ = rows.Close()
		if err != nil {
			return nil, err
		}
	}
	return out, nil
}
