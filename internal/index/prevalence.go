package index

import (
	"context"
	"encoding/json"
	"fmt"
	"runtime"
	"slices"
	"sync"

	"golang.org/x/sync/errgroup"

	"staticbench/internal/evidence"
)

// Corpus totals live in meta (mal_total, good_total) so a badge lookup never
// counts samples. Every Recompute refreshes them, and every ingest run ends
// with one.

// keysJSON encodes keys as one JSON array parameter for json_each, so any
// number of keys is one statement with one bound value.
func keysJSON(keys []string) (string, error) {
	if keys == nil {
		keys = []string{}
	}
	b, err := json.Marshal(keys)
	return string(b), err
}

// prevalenceChunkMin is the smallest key list Prevalence splits. Below
// it one query is as fast as several: the keys' pages are few and the
// chunks' own overhead (a connection each, one JSON array each) is what
// shows.
const prevalenceChunkMin = 256

// prevalenceChunkKeys is the fewest keys a chunk is given.
const prevalenceChunkKeys = 64

// prevalenceChunks is how many concurrent queries Prevalence makes for n
// keys: one per connection of the read pool (GOMAXPROCS), and fewer when
// a chunk would have under prevalenceChunkKeys keys. On the R2 copy of
// the real index, cold, 2,000 keys take p95 46 ms in 15 chunks of 128 and
// 40 ms in 16 of 64 or more.
func prevalenceChunks(n, procs int) int {
	if n < prevalenceChunkMin || procs < 2 {
		return 1
	}
	return max(1, min(procs, n/prevalenceChunkKeys))
}

// Prevalence looks up precomputed prevalence for keys. Keys that are not
// indexed, or have no prevalence row yet, are absent from the result,
// except stale YARA-X keys (Prevalence.Stale), which are present with
// whatever counts they have.
//
// A list of prevalenceChunkMin keys or more is split into chunks, about
// one per CPU, queried concurrently on the read pool. Each
// key costs about three random page reads, and one SQL query issues them
// one at a time: on the real index with its pages out of memory, a
// sample's 2,000 keys took p95 270 ms as one query and take 40 ms in 16
// chunks, since the SSD then serves them at a queue depth of 16. Each
// chunk is its own read transaction, so a write committed between them
// (an ingest's recompute) can show some keys at the new generation and
// some at the old; the badge reads each key's own Gen and the next open
// sees one generation again.
func (db *DB) Prevalence(ctx context.Context, keys []string) (map[string]evidence.Prevalence, error) {
	out := make(map[string]evidence.Prevalence, len(keys))
	if len(keys) == 0 {
		return out, nil
	}
	n := prevalenceChunks(len(keys), runtime.GOMAXPROCS(0))
	if n == 1 {
		return out, db.prevalenceInto(ctx, keys, func(k string, p evidence.Prevalence) { out[k] = p })
	}
	var mu sync.Mutex
	g, gctx := errgroup.WithContext(ctx)
	size := (len(keys) + n - 1) / n
	for chunk := range slices.Chunk(keys, size) {
		g.Go(func() error {
			return db.prevalenceInto(gctx, chunk, func(k string, p evidence.Prevalence) {
				mu.Lock()
				out[k] = p
				mu.Unlock()
			})
		})
	}
	if err := g.Wait(); err != nil {
		return nil, err
	}
	return out, nil
}

// prevalenceSQL answers a lookupJSON list: a key found through key_hash
// (its text compared) has its prevalence row; a lone key is answered from
// its one sample: its polarity, at the current generation.
// A YARA-X key is stale unless a rule row has it indexed at its current
// source; a stale key with no prevalence row yet (a rule added since the
// last reindex) is returned with zero counts so the badge can say so.
const prevalenceSQL = `
WITH ` + lookupCTE + `,
  tot AS (SELECT coalesce((SELECT CAST(v AS INTEGER) FROM meta WHERE k = 'mal_total'), 0) AS mt,
                 coalesce((SELECT CAST(v AS INTEGER) FROM meta WHERE k = 'good_total'), 0) AS gt)
SELECT key, mal_files, good_files, gen, stale, tot.mt, tot.gt, common FROM (
  SELECT j.key, p.key_id AS has, EXISTS (SELECT 1 FROM common_key ck WHERE ck.key_id = ek.id) AS common, coalesce(p.mal_files, 0) AS mal_files,
    coalesce(p.good_files, 0) AS good_files, coalesce(p.gen, 0) AS gen,
    ek.kind = ?2 AND NOT EXISTS (SELECT 1 FROM rule r WHERE r.key_id = ek.id AND r.indexed_hash = r.source_hash) AS stale
  FROM j ` + keyJoin + `
  LEFT JOIN prevalence p ON p.key_id = ek.id
  UNION ALL
  SELECT x.key, 1, 0, x.mal, x.good,
    coalesce((SELECT max(gen) FROM generation), 0), 0
  FROM (SELECT j.key,
      coalesce((SELECT max(c.polarity = 'mal') FROM corpus_member cm JOIN corpus c ON c.id = cm.corpus_id WHERE cm.sample_id = lo.sample_id), 0) AS mal,
      coalesce((SELECT max(c.polarity = 'good') FROM corpus_member cm JOIN corpus c ON c.id = cm.corpus_id WHERE cm.sample_id = lo.sample_id), 0) AS good
    FROM j JOIN lone lo ON lo.h = j.h2
    WHERE substr(j.key, 1, 8) = 'feature:' AND substr(j.key, 1, 15) <> 'feature:plugin.') x)
, tot
WHERE has IS NOT NULL OR stale`

// prevalenceInto is one query of Prevalence over keys; put gets each row.
func (db *DB) prevalenceInto(ctx context.Context, keys []string, put func(string, evidence.Prevalence)) error {
	arg, err := lookupJSON(keys)
	if err != nil {
		return err
	}
	rows, err := db.r.QueryContext(ctx, prevalenceSQL, arg, int(evidence.KindYaraRule))
	if err != nil {
		return err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var k string
		var p evidence.Prevalence
		if err := rows.Scan(&k, &p.MalFiles, &p.GoodFiles, &p.Gen, &p.Stale, &p.MalTotal, &p.GoodTotal, &p.Common); err != nil {
			return err
		}
		put(k, p)
	}
	return rows.Err()
}

// recomputeSQL rewrites prevalence for the keys in the JSON array parameter,
// or for every key when it is NULL. Each sample's polarity is computed once
// (pol), then every key's postings are joined and counted. A sample in both
// a mal and a good corpus counts on both sides; 'unknown' corpora count on
// neither.
//
// An earlier form used a correlated "sample_id IN mal" subquery per count;
// SQLite ran it as one posting probe per malware sample per key, and a
// 20,000-key recompute over 10,000 samples took 45 s. This form takes well
// under a second.
var recomputeSQL = `
WITH
  ` + lookupCTE + `,
  t AS (
    SELECT key_id FROM (
      SELECT ek.id AS key_id FROM j ` + keyJoin + ` WHERE ?1 IS NOT NULL
      UNION
      SELECT id FROM evidence_key WHERE ?1 IS NULL) u
    WHERE NOT EXISTS (SELECT 1 FROM common_key ck WHERE ck.key_id = u.key_id)),
  pol AS MATERIALIZED (
    SELECT cm.sample_id, max(c.polarity = 'mal') AS mal, max(c.polarity = 'good') AS good
    FROM corpus_member cm JOIN corpus c ON c.id = cm.corpus_id GROUP BY cm.sample_id)
INSERT INTO prevalence (key_id, mal_files, good_files, gen)
SELECT t.key_id,
  count(DISTINCT CASE WHEN pol.mal THEN p.sample_id END),
  count(DISTINCT CASE WHEN pol.good THEN p.sample_id END),
  ?2
FROM t
LEFT JOIN posting p ON p.key_id = t.key_id
LEFT JOIN pol ON pol.sample_id = p.sample_id
WHERE true
GROUP BY t.key_id
ON CONFLICT (key_id) DO UPDATE SET
  mal_files = excluded.mal_files, good_files = excluded.good_files, gen = excluded.gen`

const totalsSQL = `
INSERT INTO meta (k, v)
SELECT 'mal_total', count(DISTINCT cm.sample_id) FROM corpus_member cm JOIN corpus c ON c.id = cm.corpus_id WHERE c.polarity = 'mal'
UNION ALL
SELECT 'good_total', count(DISTINCT cm.sample_id) FROM corpus_member cm JOIN corpus c ON c.id = cm.corpus_id WHERE c.polarity = 'good'
ON CONFLICT (k) DO UPDATE SET v = excluded.v`

// Recompute refreshes the corpus totals and the prevalence rows of the
// touched keys, stamping them with gen. A touched
// feature key that one sample or none carries is made lone or dropped
// first (demote). Keys that
// are not indexed are ignored. With no touched keys only the totals change,
// which is all an M0 ingest needs.
func (t *Tx) Recompute(ctx context.Context, gen int64, touched []string) error {
	if _, err := t.exec(ctx, totalsSQL); err != nil {
		return fmt.Errorf("index: recompute totals: %w", err)
	}
	if len(touched) == 0 {
		return nil
	}
	arg, err := lookupJSON(touched)
	if err != nil {
		return err
	}
	if err := t.demote(ctx, `(WITH `+lookupCTE+` SELECT ek.id AS key_id FROM j `+keyJoin+`)`, arg); err != nil {
		return err
	}
	if _, err := t.exec(ctx, recomputeSQL, arg, gen); err != nil {
		return fmt.Errorf("index: recompute: %w", err)
	}
	err = t.commonize(ctx, `(WITH `+lookupCTE+` SELECT ek.id AS key_id FROM j `+keyJoin+`)`, arg)
	return err
}

// RecomputeAll refreshes every key, for changes that touch every key a
// sample carries. A common key keeps
// its frozen counts.
func (t *Tx) RecomputeAll(ctx context.Context, gen int64) error {
	if _, err := t.exec(ctx, totalsSQL); err != nil {
		return fmt.Errorf("index: recompute totals: %w", err)
	}
	if _, err := t.exec(ctx, recomputeSQL, nil, gen); err != nil {
		return fmt.Errorf("index: recompute: %w", err)
	}
	return nil
}
