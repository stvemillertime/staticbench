package index

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	sqlite3 "github.com/mattn/go-sqlite3"

	"staticbench/internal/engine/yarax/modschema"
	"staticbench/internal/evidence"
)

// The lean schema (migration 0007):
//
//   - evidence_key holds each key's text once. It has no UNIQUE(key)
//     index: key_hash(h, id) finds a key by H64 of its text, and every
//     lookup checks the text, so a collision costs one more row compared.
//   - A feature key that exactly one sample carries (60 % of the real
//     index's keys) is not a key at all: it is a row of lone(h, sample_id),
//     h being H128 of its text. It answers prevalence as that one sample
//     and pivots to it. When a second sample carries it, it becomes a key
//     with both postings (promotion, in EnsureKeys); a key whose postings
//     drop to one becomes lone again at recompute (demotion). Only the
//     features slot's keys are lone: rule keys and an engine plugin's
//     ("feature:plugin.") are always keys.
//
// Hashes are computed in Go and passed to SQL in the JSON argument: a Go
// function called back from SQLite per key would wait for a P while an
// analyze pass keeps every P busy (the M1 gate's 220 µs a cgo call). The
// migration and recompute's demotion, which run alone, use the same
// hashes registered as SQL functions (sb_h64, sb_h128).

// driverName is the SQLite driver index.db is opened with: mattn's, with
// the key hashes registered on every connection.
const driverName = "sqlite3_staticbench"

func init() {
	sql.Register(driverName, &sqlite3.SQLiteDriver{ConnectHook: func(c *sqlite3.SQLiteConn) error {
		if err := c.RegisterFunc("sb_h64", H64, true); err != nil {
			return err
		}
		if err := c.RegisterFunc("sb_bytes_legacy", BytesLegacy, true); err != nil {
			return err
		}
		return c.RegisterFunc("sb_h128", H128, true)
	}})
}

// BytesLegacy reports whether key is a feature key of a module bytes
// field that features/5 reads as UTF-16 or as hex (modschema.BytesClass)
// whose value is still in the form features/4 wrote, the raw bytes:
// reading that value as raw bytes gives a different one. A value whose
// two readings agree is not reported, so the key is kept. Migration 0009
// calls it as sb_bytes_legacy, before any features/5 run has written a
// key: a features/5 value read as raw bytes would differ too.
func BytesLegacy(key string) bool {
	k, err := evidence.ParseKey(key)
	if err != nil || k.Kind != evidence.KindFeature {
		return false
	}
	switch modschema.ClassOf(k.Path) {
	case modschema.BytesUTF16, modschema.BytesBinary:
		return evidence.NormalizeFeatureValue(k.Path, modschema.BytesValue(k.Path, []byte(k.Value))) != k.Value
	}
	return false
}

// H64 is key_hash's hash of a key's text: the first 8 bytes of its
// sha256, as SQLite's signed integer.
func H64(key string) int64 {
	s := sha256.Sum256([]byte(key))
	return int64(binary.BigEndian.Uint64(s[:8])) //nolint:gosec // the bits as SQLite's signed integer
}

// H128 is lone's hash of a key's text: the first 16 bytes of its sha256.
func H128(key string) []byte {
	s := sha256.Sum256([]byte(key))
	return s[:16]
}

// LoneExcludedPrefix: an engine plugin's feature keys are always keys.
const LoneExcludedPrefix = "feature:plugin."

// Loneable reports whether a key one sample carries is kept as a lone
// row: a feature key of the features slot.
func Loneable(key string) bool {
	return strings.HasPrefix(key, "feature:") && !strings.HasPrefix(key, LoneExcludedPrefix)
}

// LoneScope reports whether a posting scope owns lone rows: the features
// slot's (FeatureScope in internal/analyze).
func LoneScope(s PostingScope) bool {
	return len(s.Kinds) == 1 && s.Kinds[0] == evidence.KindFeature && s.KeyPrefix == "" && len(s.Sources) == 0 &&
		s.NotKeyPrefix == LoneExcludedPrefix
}

// CommonCap is how many samples a feature key of the features slot may
// carry before it is common (migration 0008): past it
// the key's prevalence row is frozen at the counts it had, its postings
// are deleted, and it is never posted, queued or recomputed again. It
// still resolves, so its badge shows the frozen counts as lower bounds.
const CommonCap = 10_000

// commonCap is CommonCap, set lower by tests.
var commonCap = CommonCap

// lookupJSON is the JSON argument a key lookup joins on: [key, H64,
// hex H128] per key. lookupCTE reads it as j(key, h, h2).
func lookupJSON(keys []string) (string, error) {
	b := make([]byte, 0, len(keys)*120)
	b = append(b, '[')
	for i, k := range keys {
		if i > 0 {
			b = append(b, ',')
		}
		kb, err := json.Marshal(k)
		if err != nil {
			return "", err
		}
		b = append(b, '[')
		b = append(b, kb...)
		b = append(b, ',')
		b = strconv.AppendInt(b, H64(k), 10)
		b = append(b, ",\""...)
		b = hex.AppendEncode(b, H128(k))
		b = append(b, "\"]"...)
	}
	b = append(b, ']')
	return string(b), nil
}

// lookupCTE names the keys of a lookupJSON argument (?1) as j.
const lookupCTE = `j AS MATERIALIZED (SELECT DISTINCT value->>0 AS key, value->>1 AS h, unhex(value->>2) AS h2 FROM json_each(?1))`

// keyJoin finds j's keys among evidence_key, as ek.
const keyJoin = `JOIN key_hash kh ON kh.h = j.h JOIN evidence_key ek ON ek.id = kh.id AND ek.key = j.key`

type querier interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

// keyID finds one key's id; ok is false when it is not a key.
func keyID(ctx context.Context, q querier, key string) (id int64, ok bool, err error) {
	err = q.QueryRowContext(ctx, `SELECT ek.id FROM key_hash kh JOIN evidence_key ek ON ek.id = kh.id
		WHERE kh.h = ? AND ek.key = ?`, H64(key), key).Scan(&id)
	if err == sql.ErrNoRows { //nolint:errorlint // Scan returns it as is
		return 0, false, nil
	}
	return id, err == nil, err
}

// loneSample finds the sample a lone key is on; ok is false when it is
// not lone.
func loneSample(ctx context.Context, q querier, key string) (sample int64, ok bool, err error) {
	if !Loneable(key) {
		return 0, false, nil
	}
	err = q.QueryRowContext(ctx, `SELECT sample_id FROM lone WHERE h = ?`, H128(key)).Scan(&sample)
	if err == sql.ErrNoRows { //nolint:errorlint // Scan returns it as is
		return 0, false, nil
	}
	return sample, err == nil, err
}

// resolve finds keys: the ids of those that are keys, and the sample of
// those that are lone.
func resolve(ctx context.Context, q querier, keys []string) (ids, lone map[string]int64, err error) {
	ids, lone = map[string]int64{}, map[string]int64{}
	for len(keys) > 0 {
		n := min(len(keys), bulkChunk)
		arg, err := lookupJSON(keys[:n])
		if err != nil {
			return nil, nil, err
		}
		rows, err := q.QueryContext(ctx, `WITH `+lookupCTE+`
			SELECT j.key, ek.id, 0 FROM j `+keyJoin+`
			UNION ALL
			SELECT j.key, l.sample_id, 1 FROM j JOIN lone l ON l.h = j.h2`, arg)
		if err != nil {
			return nil, nil, err
		}
		for rows.Next() {
			var k string
			var v int64
			var isLone bool
			if err := rows.Scan(&k, &v, &isLone); err != nil {
				_ = rows.Close()
				return nil, nil, err
			}
			if isLone {
				if Loneable(k) {
					lone[k] = v
				}
			} else {
				ids[k] = v
			}
		}
		if err := rows.Close(); err != nil {
			return nil, nil, err
		}
		keys = keys[n:]
	}
	return ids, lone, nil
}

// ResolveKeys is resolve in the transaction: the analyze writer's view
// of which of a batch's keys are keys and which are lone.
func (t *Tx) ResolveKeys(ctx context.Context, keys []string) (ids, lone map[string]int64, err error) {
	return resolve(ctx, t.tx, keys)
}

// LoneRow is a lone key for AddLone.
type LoneRow struct {
	Key    string
	Sample int64
}

// AddLone records keys one sample carries as lone rows. A key that is
// already lone on another sample is not changed: the writer promotes
// those through EnsureKeys.
func (t *Tx) AddLone(ctx context.Context, rows []LoneRow) error {
	var b []byte
	for len(rows) > 0 {
		n := min(len(rows), bulkChunk)
		b = append(b[:0], '[')
		for i, r := range rows[:n] {
			if i > 0 {
				b = append(b, ',')
			}
			b = append(b, "[\""...)
			b = hex.AppendEncode(b, H128(r.Key))
			b = append(b, "\","...)
			b = strconv.AppendInt(b, r.Sample, 10)
			b = append(b, ']')
		}
		b = append(b, ']')
		if _, err := t.exec(ctx, `INSERT INTO lone (h, sample_id) SELECT unhex(value->>0), value->>1 FROM json_each(?) WHERE true
			ON CONFLICT DO NOTHING`, string(b)); err != nil {
			return err
		}
		rows = rows[n:]
	}
	return nil
}

// SampleLone is the H128 of every lone key on a sample, as hex.
func (t *Tx) SampleLone(ctx context.Context, sampleID int64) (map[string]bool, error) {
	s, err := t.stmt(ctx, `SELECT hex(h) FROM lone WHERE sample_id = ?`)
	if err != nil {
		return nil, err
	}
	rows, err := s.QueryContext(ctx, sampleID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := map[string]bool{}
	for rows.Next() {
		var h string
		if err := rows.Scan(&h); err != nil {
			return nil, err
		}
		out[strings.ToLower(h)] = true
	}
	return out, rows.Err()
}

// DropLone removes a sample's lone rows by their hex H128.
func (t *Tx) DropLone(ctx context.Context, sampleID int64, hexes []string) error {
	for len(hexes) > 0 {
		n := min(len(hexes), bulkChunk)
		b, err := json.Marshal(hexes[:n])
		if err != nil {
			return err
		}
		if _, err := t.exec(ctx, `DELETE FROM lone WHERE sample_id = ?1 AND h IN (SELECT unhex(value) FROM json_each(?2))`, sampleID, string(b)); err != nil {
			return err
		}
		hexes = hexes[n:]
	}
	return nil
}

// LoneHex is H128 of key as SampleLone gives it.
func LoneHex(key string) string { return hex.EncodeToString(H128(key)) }

// demoteSQL turns the queued feature keys of the features slot that one
// sample (or none) still carries into lone rows (or nothing), before the
// queue is recomputed: the demotion half of the lean schema.
var demoteSQL = []string{
	`CREATE TEMP TABLE IF NOT EXISTS demote (key_id INTEGER PRIMARY KEY, n INTEGER NOT NULL)`,
	`DELETE FROM temp.demote`,
	`INSERT INTO temp.demote SELECT d.key_id, (SELECT count(*) FROM (SELECT 1 FROM posting p WHERE p.key_id = d.key_id LIMIT 2))
	   FROM %s d JOIN evidence_key ek ON ek.id = d.key_id
	   WHERE ek.kind = 2 AND substr(ek.key, 1, 15) <> 'feature:plugin.'
	     AND NOT EXISTS (SELECT 1 FROM rule r WHERE r.key_id = ek.id)
	     AND NOT EXISTS (SELECT 1 FROM common_key ck WHERE ck.key_id = d.key_id)`,
	`DELETE FROM temp.demote WHERE n > 1`,
	`INSERT INTO lone (h, sample_id) SELECT sb_h128(ek.key), p.sample_id FROM temp.demote dm
	   JOIN evidence_key ek ON ek.id = dm.key_id JOIN posting p ON p.key_id = dm.key_id WHERE dm.n = 1
	   ON CONFLICT DO NOTHING`,
	`DELETE FROM posting WHERE key_id IN (SELECT key_id FROM temp.demote)`,
	`DELETE FROM prevalence WHERE key_id IN (SELECT key_id FROM temp.demote)`,
	`DELETE FROM dirty_key WHERE key_id IN (SELECT key_id FROM temp.demote)`,
	`DELETE FROM key_hash WHERE (h, id) IN (SELECT sb_h64(ek.key), ek.id FROM temp.demote dm JOIN evidence_key ek ON ek.id = dm.key_id)`,
	`DELETE FROM evidence_key WHERE id IN (SELECT key_id FROM temp.demote)`,
}

// commonizeSQL makes the queued feature keys of the features slot that
// more than commonCap samples carry common, after their prevalence is
// recomputed: their counts stay, their postings go.
var commonizeSQL = []string{
	`CREATE TEMP TABLE IF NOT EXISTS commonize (key_id INTEGER PRIMARY KEY)`,
	`DELETE FROM temp.commonize`,
	`INSERT INTO temp.commonize SELECT d.key_id FROM %s d JOIN evidence_key ek ON ek.id = d.key_id
	   WHERE ek.kind = 2 AND substr(ek.key, 1, 15) <> 'feature:plugin.'
	     AND NOT EXISTS (SELECT 1 FROM rule r WHERE r.key_id = ek.id)
	     AND NOT EXISTS (SELECT 1 FROM common_key ck WHERE ck.key_id = d.key_id)
	     AND (SELECT count(*) FROM (SELECT 1 FROM posting p WHERE p.key_id = d.key_id LIMIT ?%d)) > ?%d
	   ON CONFLICT DO NOTHING`,
	`INSERT INTO common_key (key_id) SELECT key_id FROM temp.commonize WHERE true ON CONFLICT DO NOTHING`,
	`DELETE FROM posting WHERE key_id IN (SELECT key_id FROM temp.commonize)`,
	`DELETE FROM dirty_key WHERE key_id IN (SELECT key_id FROM temp.commonize)`,
}

// commonize runs commonizeSQL over the key ids from (as demote).
func (t *Tx) commonize(ctx context.Context, from string, args ...any) error {
	for i, q := range commonizeSQL {
		var a []any
		if i == 2 {
			// The cap's two parameters follow from's own.
			k := len(args)
			q = fmt.Sprintf(q, from, k+1, k+2)
			a = append(append(a, args...), commonCap+1, commonCap)
		}
		if _, err := t.tx.ExecContext(ctx, q, a...); err != nil {
			return fmt.Errorf("index: commonize: %w", err)
		}
	}
	return nil
}

// CommonKeys counts the common keys.
func (db *DB) CommonKeys(ctx context.Context) (int, error) {
	var n int
	err := db.r.QueryRowContext(ctx, `SELECT count(*) FROM common_key`).Scan(&n)
	return n, err
}

// IsCommon reports whether key is a common key.
func (db *DB) IsCommon(ctx context.Context, key string) (bool, error) {
	return isCommon(ctx, db.r, key)
}

func isCommon(ctx context.Context, q querier, key string) (bool, error) {
	id, ok, err := keyID(ctx, q, key)
	if err != nil || !ok {
		return false, err
	}
	return keyIsCommon(ctx, q, id)
}

func keyIsCommon(ctx context.Context, q querier, id int64) (bool, error) {
	var one int
	err := q.QueryRowContext(ctx, `SELECT 1 FROM common_key WHERE key_id = ?`, id).Scan(&one)
	if err == sql.ErrNoRows { //nolint:errorlint // Scan returns it as is
		return false, nil
	}
	return err == nil, err
}

// demote runs demoteSQL over the key ids from (a table or subquery with
// a key_id column, given args). Temp-table statements bypass the
// statement cache.
func (t *Tx) demote(ctx context.Context, from string, args ...any) error {
	for i, q := range demoteSQL {
		var a []any
		if i == 2 {
			q, a = fmt.Sprintf(q, from), args
		}
		if _, err := t.tx.ExecContext(ctx, q, a...); err != nil {
			return fmt.Errorf("index: demote: %w", err)
		}
	}
	return nil
}
