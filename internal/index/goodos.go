package index

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"

	"staticbench/internal/evidence"
)

// Goodware by folder. The split is by the folders right
// under a goodware corpus's root, whatever they stand for. The layout it
// was made for has one folder per OS (the analyst's: w11-vm, windows,
// ie11-win7, msedge-win10, edge, linux, ubuntu-1804, embedded-linux),
// but nothing reads a folder's name as an OS, and a corpus with one
// folder or none has no split (GoodSplits). A
// sample's folders are read from its paths (source_file, relative to the
// corpus root, '/' separators), not from corpus_member.os: that column
// keeps only the folder a sample was first ingested from, and on the
// real index 15,815 goodware samples sit in more than one folder (the
// same DLL in ie11-win7 and msedge-win10). A sample counts once in each
// folder it is in, so the folders' counts can add up to more than the
// key's good_files.
//
// Nothing is stored: the split is counted from the key's postings when
// it is asked for. Measured on the real index (589k samples, 907k
// goodware paths), read-only: a key at the posting cap (10,000 samples)
// takes 50-90 ms cold and 15-27 ms warm; the folder totals, one scan of
// source_file, 0.74 s. Both run off the UI goroutine, the totals once per
// index generation. A common key (on more samples than CommonCap) has no
// postings, so it has no split: ErrCommonFolders.

// ErrCommonFolders is GoodByOS's answer for a common key: its postings
// were dropped when it passed CommonCap, so its files are not known.
var ErrCommonFolders = errors.New("on more than 10,000 samples: the index keeps no files for it, so no split by folder")

// osDir is the top-level folder of a source_file path (sf.path), "" for
// a file at the corpus root.
const osDir = `CASE WHEN instr(sf.path, '/') > 0 THEN substr(sf.path, 1, instr(sf.path, '/') - 1) ELSE '' END`

// goodByOSSQL counts the goodware folders of the samples in %s (a
// subquery of sample_id), per corpus and folder; ng is the number of
// goodware corpora.
const goodByOSSQL = `
SELECT c.name, x.d, x.n, (SELECT count(*) FROM corpus WHERE polarity = 'good') AS ng FROM (
  SELECT sf.corpus_id, ` + osDir + ` AS d, count(DISTINCT sf.sample_id) AS n
  FROM %s s
  JOIN source_file sf ON sf.sample_id = s.sample_id AND sf.status = 'ok'
  JOIN corpus c ON c.id = sf.corpus_id AND c.polarity = 'good'
  GROUP BY sf.corpus_id, d) x
JOIN corpus c ON c.id = x.corpus_id`

// GoodByOS is how many goodware files carry key in each folder, most
// files first, ties by name. Folders with none are left out. A key that
// is not indexed has none; a common key is ErrCommonFolders.
func (db *DB) GoodByOS(ctx context.Context, key string) ([]evidence.OSCount, error) {
	id, ok, err := keyID(ctx, db.r, key)
	switch {
	case err != nil:
		return nil, err
	case ok:
		var common bool
		if err := db.r.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM common_key WHERE key_id = ?)`, id).Scan(&common); err != nil {
			return nil, err
		}
		if common {
			return nil, ErrCommonFolders
		}
		return db.goodByOS(ctx, fmt.Sprintf(goodByOSSQL, `(SELECT sample_id FROM posting WHERE key_id = ?1)`), id)
	}
	s, lone, err := loneSample(ctx, db.r, key)
	if err != nil || !lone {
		return nil, err
	}
	return db.goodByOS(ctx, fmt.Sprintf(goodByOSSQL, `(SELECT ?1 AS sample_id)`), s)
}

// GoodOSTotals is how many goodware files each folder holds, most
// first: the denominators of GoodByOS.
func (db *DB) GoodOSTotals(ctx context.Context) ([]evidence.OSCount, error) {
	return db.goodByOS(ctx, fmt.Sprintf(goodByOSSQL, `(SELECT DISTINCT sample_id FROM source_file WHERE status = 'ok' AND sample_id IS NOT NULL AND corpus_id IN (SELECT id FROM corpus WHERE polarity = 'good'))`))
}

// GoodSplits reports whether the goodware is in more than one folder:
// whether a split by folder says anything. It stops at the second
// folder it finds.
func (db *DB) GoodSplits(ctx context.Context) (bool, error) {
	var n int
	err := db.r.QueryRowContext(ctx, `SELECT count(*) FROM (SELECT DISTINCT sf.corpus_id, `+osDir+`
		FROM source_file sf JOIN corpus c ON c.id = sf.corpus_id AND c.polarity = 'good'
		WHERE sf.status = 'ok' AND sf.sample_id IS NOT NULL LIMIT 2)`).Scan(&n)
	if err != nil {
		return false, fmt.Errorf("index: goodware folders: %w", err)
	}
	return n > 1, nil
}

// GoodFolders is the goodware folders each sample is in, sorted;
// samples in no goodware corpus are left out. The rule test groups its
// FP files by them.
func (db *DB) GoodFolders(ctx context.Context, ids []int64) (map[int64][]string, error) {
	out := map[int64][]string{}
	if len(ids) == 0 {
		return out, nil
	}
	js, err := json.Marshal(ids)
	if err != nil {
		return nil, err
	}
	rows, err := db.r.QueryContext(ctx, `SELECT DISTINCT sf.sample_id, c.name, `+osDir+`,
		(SELECT count(*) FROM corpus WHERE polarity = 'good')
		FROM source_file sf JOIN corpus c ON c.id = sf.corpus_id AND c.polarity = 'good'
		WHERE sf.status = 'ok' AND sf.sample_id IN (SELECT value FROM json_each(?))`, string(js))
	if err != nil {
		return nil, fmt.Errorf("index: goodware folders: %w", err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var id int64
		var corpus, dir string
		var ng int
		if err := rows.Scan(&id, &corpus, &dir, &ng); err != nil {
			return nil, err
		}
		out[id] = append(out[id], osName(corpus, dir, ng))
	}
	for id, f := range out {
		slices.Sort(f)
		out[id] = slices.Compact(f)
	}
	return out, rows.Err()
}

// osName is a folder's name: the folder, after its corpus's name when
// there is more than one goodware corpus.
func osName(corpus, dir string, goodCorpora int) string {
	if goodCorpora > 1 {
		if dir == "" {
			return corpus
		}
		return corpus + "/" + dir
	}
	return dir
}

func (db *DB) goodByOS(ctx context.Context, q string, args ...any) ([]evidence.OSCount, error) {
	rows, err := db.r.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, fmt.Errorf("index: goodware by folder: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []evidence.OSCount
	for rows.Next() {
		var corpus, dir string
		var n, ng int
		if err := rows.Scan(&corpus, &dir, &n, &ng); err != nil {
			return nil, err
		}
		out = append(out, evidence.OSCount{OS: osName(corpus, dir, ng), Files: n})
	}
	SortOS(out)
	return out, rows.Err()
}

// SortOS sorts folder counts most files first, ties by name.
func SortOS(s []evidence.OSCount) {
	slices.SortFunc(s, func(a, b evidence.OSCount) int {
		return cmp.Or(cmp.Compare(b.Files, a.Files), cmp.Compare(a.OS, b.OS))
	})
}
