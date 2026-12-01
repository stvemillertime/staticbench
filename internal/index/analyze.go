package index

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"staticbench/internal/evidence"
)

// Engine run statuses (sample_engine.status).
const (
	RunOK          = "ok"
	RunError       = "error"
	RunUnsupported = "unsupported"
	// RunCrashed is a run whose sample the process died on (a fault no
	// recover catches): an in-flight marker the next pass found.
	// It counts as an error run everywhere.
	RunCrashed = "crashed"
	// RunTimeout is a run the scan worker was killed on for taking
	// longer than the sample's deadline. It counts as
	// an error run everywhere.
	RunTimeout = "timeout"
)

// EnsureSlotEngine is EnsureEngine for an adapter that fills slot: the row
// records the slot, so a sample's run under a newer version of the slot's
// adapter replaces the older run (SetSampleEngine).
func (t *Tx) EnsureSlotEngine(ctx context.Context, slot, name, version string) (int64, error) {
	row, err := t.queryRow(ctx, `INSERT INTO engine (name, version, slot) VALUES (?, ?, ?)
		ON CONFLICT (name, version) DO UPDATE SET slot = excluded.slot RETURNING id`, name, version, slot)
	if err != nil {
		return 0, err
	}
	var id int64
	return id, row.Scan(&id)
}

// AnalyzeTarget is a sample an analyze pass may run engines over.
type AnalyzeTarget struct {
	ID     int64
	SHA256 evidence.BufferID
	Size   int64
	Format evidence.FormatInfo
}

// AnalyzeTargets lists samples in sample id order: the members of corpus
// (every corpus when corpusID is 0), and with onlySlot set only those that
// already have a run of an engine in that slot (a reindex rescans what was
// analyzed and leaves the rest to analyze).
func (db *DB) AnalyzeTargets(ctx context.Context, corpusID int64, onlySlot string) ([]AnalyzeTarget, error) {
	rows, err := db.r.QueryContext(ctx, `SELECT s.id, s.sha256, s.size, s.format, s.arch, s.bits FROM sample s
		WHERE EXISTS (SELECT 1 FROM corpus_member cm WHERE cm.sample_id = s.id AND (?1 = 0 OR cm.corpus_id = ?1))
		  AND (?2 = '' OR EXISTS (SELECT 1 FROM sample_engine se JOIN engine e ON e.id = se.engine_id
		    WHERE se.sample_id = s.id AND e.slot = ?2))
		ORDER BY s.id`, corpusID, onlySlot)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []AnalyzeTarget
	for rows.Next() {
		var a AnalyzeTarget
		var sha []byte
		var format, arch sql.NullString
		var bits sql.NullInt64
		if err := rows.Scan(&a.ID, &sha, &a.Size, &format, &arch, &bits); err != nil {
			return nil, err
		}
		copy(a.SHA256[:], sha)
		a.Format = evidence.FormatInfo{Format: format.String, Arch: arch.String, Bits: int(bits.Int64)}
		out = append(out, a)
	}
	return out, rows.Err()
}

// AnalyzedSamples returns the samples that have a run of engineID under
// config. Error runs (and crashed and timed-out ones) count only when withErrors is set; a sample whose run
// failed is retried by the next pass otherwise.
func (db *DB) AnalyzedSamples(ctx context.Context, engineID int64, config string, withErrors bool) (map[int64]bool, error) {
	rows, err := db.r.QueryContext(ctx, `SELECT sample_id FROM sample_engine
		WHERE engine_id = ? AND config = ? AND (? OR status NOT IN ('error', 'crashed', 'timeout'))`, engineID, config, withErrors)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := map[int64]bool{}
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out[id] = true
	}
	return out, rows.Err()
}

// SetSampleEngine records a run of engineID over a sample, replacing any
// run of another engine in the same slot.
func (t *Tx) SetSampleEngine(ctx context.Context, sampleID, engineID int64, gen int64, status, config string) error {
	if _, err := t.exec(ctx, `DELETE FROM sample_engine WHERE sample_id = ? AND engine_id <> ?
		AND engine_id IN (SELECT o.id FROM engine o JOIN engine e ON e.slot = o.slot WHERE e.id = ?)`,
		sampleID, engineID, engineID); err != nil {
		return err
	}
	_, err := t.exec(ctx, `INSERT INTO sample_engine (sample_id, engine_id, gen, status, config) VALUES (?, ?, ?, ?, ?)
		ON CONFLICT (sample_id, engine_id) DO UPDATE SET gen = excluded.gen, status = excluded.status, config = excluded.config`,
		sampleID, engineID, gen, status, config)
	return err
}

// PostingScope selects the postings one engine slot owns: keys of these
// kinds, and when Sources is non-empty only with these sources (the YARA-X
// rule sets it scans). KeyPrefix narrows it to the keys that start with it
// (an engine plugin's own, "feature:plugin.<name>.") and NotKeyPrefix
// leaves out the keys that start with it (the features slot does not own
// the plugins' "feature:plugin." keys, so a features pass never drops
// them).
type PostingScope struct {
	Kinds        []evidence.Kind
	Sources      []string
	KeyPrefix    string
	NotKeyPrefix string
}

// Holds reports whether a key of kind and source is in the scope.
func (s PostingScope) Holds(kind evidence.Kind, source, key string) bool {
	switch {
	case !slices.Contains(s.Kinds, kind):
		return false
	case len(s.Sources) > 0 && !slices.Contains(s.Sources, source):
		return false
	case s.KeyPrefix != "" && !strings.HasPrefix(key, s.KeyPrefix):
		return false
	case s.NotKeyPrefix != "" && strings.HasPrefix(key, s.NotKeyPrefix):
		return false
	}
	return true
}

func (s PostingScope) args() (string, string, error) {
	kinds := make([]int, len(s.Kinds))
	for i, k := range s.Kinds {
		kinds[i] = int(k)
	}
	kb, err := json.Marshal(kinds)
	if err != nil {
		return "", "", err
	}
	srcs, err := keysJSON(s.Sources)
	return string(kb), srcs, err
}

// SamplePostings returns the key ids a sample is posted under within scope.
func (t *Tx) SamplePostings(ctx context.Context, sampleID int64, scope PostingScope) (map[int64]bool, error) {
	kinds, srcs, err := scope.args()
	if err != nil {
		return nil, err
	}
	s, err := t.stmt(ctx, `SELECT p.key_id FROM posting p JOIN evidence_key k ON k.id = p.key_id
		WHERE p.sample_id = ?1 AND k.kind IN (SELECT value FROM json_each(?2))
		  AND (json_array_length(?3) = 0 OR k.source IN (SELECT value FROM json_each(?3)))
		  AND (?4 = '' OR substr(k.key, 1, length(?4)) = ?4)
		  AND (?5 = '' OR substr(k.key, 1, length(?5)) <> ?5)`)
	if err != nil {
		return nil, err
	}
	rows, err := s.QueryContext(ctx, sampleID, kinds, srcs, scope.KeyPrefix, scope.NotKeyPrefix)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := map[int64]bool{}
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out[id] = true
	}
	return out, rows.Err()
}

// Unpost removes one posting.
func (t *Tx) Unpost(ctx context.Context, keyID, sampleID int64) error {
	_, err := t.exec(ctx, `DELETE FROM posting WHERE key_id = ? AND sample_id = ?`, keyID, sampleID)
	return err
}

// MarkDirty queues keys for the next RecomputeDirty. The queue is a table,
// so keys posted by a transaction that committed are recomputed even when
// the run that posted them is interrupted. A common key is never queued.
func (t *Tx) MarkDirty(ctx context.Context, keyIDs []int64) error {
	if len(keyIDs) == 0 {
		return nil
	}
	b, err := json.Marshal(keyIDs)
	if err != nil {
		return err
	}
	_, err = t.exec(ctx, `INSERT INTO dirty_key (key_id) SELECT value FROM json_each(?)
		WHERE NOT EXISTS (SELECT 1 FROM common_key ck WHERE ck.key_id = value) ON CONFLICT DO NOTHING`, string(b))
	return err
}

// recomputeDirtySQL is recomputeSQL over the dirty_key queue.
const recomputeDirtySQL = `
WITH
  t AS (SELECT d.key_id FROM dirty_key d JOIN evidence_key ek ON ek.id = d.key_id
    WHERE NOT EXISTS (SELECT 1 FROM common_key ck WHERE ck.key_id = d.key_id)),
  pol AS MATERIALIZED (
    SELECT cm.sample_id, max(c.polarity = 'mal') AS mal, max(c.polarity = 'good') AS good
    FROM corpus_member cm JOIN corpus c ON c.id = cm.corpus_id GROUP BY cm.sample_id)
INSERT INTO prevalence (key_id, mal_files, good_files, gen)
SELECT t.key_id,
  count(DISTINCT CASE WHEN pol.mal THEN p.sample_id END),
  count(DISTINCT CASE WHEN pol.good THEN p.sample_id END),
  ?1
FROM t
LEFT JOIN posting p ON p.key_id = t.key_id
LEFT JOIN pol ON pol.sample_id = p.sample_id
WHERE true
GROUP BY t.key_id
ON CONFLICT (key_id) DO UPDATE SET
  mal_files = excluded.mal_files, good_files = excluded.good_files, gen = excluded.gen`

// RecomputeDirty refreshes the totals and the prevalence of every queued
// key under gen, then empties the queue. A queued feature key that one
// sample or none still carries is made lone or dropped first (demote). It returns how many keys it
// recomputed. A queued key that more than CommonCap samples now carry is
// made common after its recompute (commonize).
func (t *Tx) RecomputeDirty(ctx context.Context, gen int64) (int, error) {
	if err := t.demote(ctx, "dirty_key"); err != nil {
		return 0, err
	}
	if _, err := t.exec(ctx, totalsSQL); err != nil {
		return 0, fmt.Errorf("index: recompute totals: %w", err)
	}
	res, err := t.exec(ctx, recomputeDirtySQL, gen)
	if err != nil {
		return 0, fmt.Errorf("index: recompute: %w", err)
	}
	n, _ := res.RowsAffected()
	if err := t.commonize(ctx, "dirty_key"); err != nil {
		return 0, err
	}
	if _, err := t.exec(ctx, `DELETE FROM dirty_key`); err != nil {
		return 0, err
	}
	return int(n), nil
}

// DirtyKeys counts the queued keys.
func (db *DB) DirtyKeys(ctx context.Context) (int, error) {
	var n int
	err := db.r.QueryRowContext(ctx, `SELECT count(*) FROM dirty_key`).Scan(&n)
	return n, err
}

// DropOrphanRuleKeys deletes a rule set's YARA-X keys that no rule row
// explains (rules deleted from the files), with their postings, prevalence
// rows and queue entries (a deleted rule's
// postings and prevalence row go). It returns the keys and postings
// removed.
func (t *Tx) DropOrphanRuleKeys(ctx context.Context, ruleset string) (keys, postings int, err error) {
	sel := `SELECT k.id FROM evidence_key k WHERE k.kind = ? AND k.source = ?
		AND NOT EXISTS (SELECT 1 FROM rule r WHERE r.key_id = k.id)`
	kind := int(evidence.KindYaraRule)
	res, err := t.exec(ctx, `DELETE FROM posting WHERE key_id IN (`+sel+`)`, kind, ruleset)
	if err != nil {
		return 0, 0, err
	}
	n, _ := res.RowsAffected()
	postings = int(n)
	for _, q := range []string{
		`DELETE FROM prevalence WHERE key_id IN (` + sel + `)`,
		`DELETE FROM dirty_key WHERE key_id IN (` + sel + `)`,
		`DELETE FROM key_hash WHERE (h, id) IN (SELECT sb_h64(k.key), k.id FROM evidence_key k WHERE k.id IN (` + sel + `))`,
	} {
		if _, err := t.exec(ctx, q, kind, ruleset); err != nil {
			return 0, 0, err
		}
	}
	res, err = t.exec(ctx, `DELETE FROM evidence_key WHERE id IN (`+sel+`)`, kind, ruleset)
	if err != nil {
		return 0, 0, err
	}
	n, _ = res.RowsAffected()
	return int(n), postings, nil
}

// ChangedRules counts a rule set's rules whose postings were not built
// from their current source: added or edited since the last complete
// index (indexed_hash IS NOT source_hash).
func (t *Tx) ChangedRules(ctx context.Context, ruleset string) (int, error) {
	row, err := t.queryRow(ctx, `SELECT count(*) FROM rule r JOIN ruleset s ON s.id = r.ruleset_id
		WHERE s.name = ? AND r.indexed_hash IS NOT r.source_hash`, ruleset)
	if err != nil {
		return 0, err
	}
	var n int
	return n, row.Scan(&n)
}

// MarkRulesIndexed records that every rule of the set has postings built
// from its current source.
func (t *Tx) MarkRulesIndexed(ctx context.Context, ruleset string) error {
	_, err := t.exec(ctx, `UPDATE rule SET indexed_hash = source_hash
		WHERE ruleset_id = (SELECT id FROM ruleset WHERE name = ?) AND indexed_hash IS NOT source_hash`, ruleset)
	return err
}

// RelabelRuns moves an engine's runs from one config to another without
// rerunning them, for a rule-set change that cannot change any posting
// (only deleted rules, or edits that leave every source_hash alone).
func (t *Tx) RelabelRuns(ctx context.Context, engineID int64, from, to string) (int, error) {
	res, err := t.exec(ctx, `UPDATE sample_engine SET config = ? WHERE engine_id = ? AND config = ?`, to, engineID, from)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return int(n), nil
}

// OutdatedRuns counts the runs in slot that are not of engineID under
// config: samples a complete pass still has to rescan.
func (t *Tx) OutdatedRuns(ctx context.Context, slot string, engineID int64, config string) (int, error) {
	row, err := t.queryRow(ctx, `SELECT count(*) FROM sample_engine se JOIN engine e ON e.id = se.engine_id
		WHERE e.slot = ? AND (se.engine_id <> ? OR se.config <> ?)`, slot, engineID, config)
	if err != nil {
		return 0, err
	}
	var n int
	return n, row.Scan(&n)
}

// TxMeta reads a meta value inside the transaction ("" when unset).
func (t *Tx) TxMeta(ctx context.Context, k string) (string, error) {
	row, err := t.queryRow(ctx, `SELECT v FROM meta WHERE k = ?`, k)
	if err != nil {
		return "", err
	}
	var v string
	if err := row.Scan(&v); err != nil && !errors.Is(err, sql.ErrNoRows) {
		return "", err
	}
	return v, nil
}

// EnsureKeyString is EnsureKey for a key in its string form.
func (t *Tx) EnsureKeyString(ctx context.Context, key, source string, engineID int64) (int64, error) {
	k, err := evidence.ParseKey(key)
	if err != nil {
		return 0, err
	}
	return t.EnsureKey(ctx, k, source, engineID)
}

// NewKey is a key for EnsureKeys: added under Source and EngineID (0 for
// none) when index.db does not hold it yet.
type NewKey struct {
	Key      string
	Source   string
	EngineID int64
}

// bulkChunk bounds the rows one bulk statement carries as its JSON
// argument.
const bulkChunk = 8192

// EnsureKeys is EnsureKeyString for many keys at once: it adds the missing
// ones, in the order given, and returns every key's id by its string as
// given. A key that exists keeps its source and engine. A key that is
// lone on a sample becomes a key with that sample's posting (promotion:
// the lean schema, keys.go); the key is queued for recompute. The bulk
// form matters to the analyze writer: one statement per chunk instead of
// several cgo calls per key, each of which waits for a P while the
// engine workers keep every P busy (M1 gate: 13 µs a key alone, 220 µs
// during a goodware pass).
func (t *Tx) EnsureKeys(ctx context.Context, keys []NewKey) (map[string]int64, error) {
	out := make(map[string]int64, len(keys))
	canon := make(map[string][]string, len(keys)) // stored form -> given forms
	var todo []NewKey                             // stored form, first of each
	for _, nk := range keys {
		k, err := evidence.ParseKey(nk.Key)
		if err != nil {
			return nil, fmt.Errorf("index: key %q: %w", nk.Key, err)
		}
		if k.Kind == evidence.KindString {
			return nil, ErrStringKey
		}
		if err := k.Validate(); err != nil {
			return nil, fmt.Errorf("index: key %q: %w", nk.Key, err)
		}
		s := k.String()
		if _, seen := canon[s]; !seen {
			todo = append(todo, NewKey{Key: s, Source: nk.Source, EngineID: nk.EngineID})
		}
		canon[s] = append(canon[s], nk.Key)
	}
	for len(todo) > 0 {
		n := min(len(todo), bulkChunk)
		chunk := todo[:n]
		todo = todo[n:]
		names := make([]string, len(chunk))
		for i, nk := range chunk {
			names[i] = nk.Key
		}
		ids, lone, err := resolve(ctx, t.tx, names)
		if err != nil {
			return nil, err
		}
		var rows [][4]any
		for _, nk := range chunk {
			if _, ok := ids[nk.Key]; !ok {
				k, _ := evidence.ParseKey(nk.Key)
				rows = append(rows, [4]any{nk.Key, int(k.Kind), nk.Source, nk.EngineID})
			}
		}
		if len(rows) > 0 {
			rb, err := json.Marshal(rows)
			if err != nil {
				return nil, err
			}
			res, err := t.tx.QueryContext(ctx, `INSERT INTO evidence_key (key, kind, source, engine_id)
				SELECT value->>0, value->>1, value->>2, nullif(value->>3, 0) FROM json_each(?) WHERE true
				RETURNING key, id`, string(rb))
			if err != nil {
				return nil, err
			}
			var hb []byte
			hb = append(hb, '[')
			var promote []KeySample
			var drop []string
			for res.Next() {
				var key string
				var id int64
				if err := res.Scan(&key, &id); err != nil {
					_ = res.Close()
					return nil, err
				}
				ids[key] = id
				if len(hb) > 1 {
					hb = append(hb, ',')
				}
				hb = append(hb, '[')
				hb = strconv.AppendInt(hb, H64(key), 10)
				hb = append(hb, ',')
				hb = strconv.AppendInt(hb, id, 10)
				hb = append(hb, ']')
				if s, ok := lone[key]; ok {
					promote = append(promote, KeySample{Key: id, Sample: s})
					drop = append(drop, LoneHex(key))
				}
			}
			if err := res.Close(); err != nil {
				return nil, err
			}
			hb = append(hb, ']')
			if _, err := t.exec(ctx, `INSERT INTO key_hash (h, id) SELECT value->>0, value->>1 FROM json_each(?) WHERE true`, string(hb)); err != nil {
				return nil, err
			}
			if len(promote) > 0 {
				db, err := json.Marshal(drop)
				if err != nil {
					return nil, err
				}
				if _, err := t.exec(ctx, `DELETE FROM lone WHERE h IN (SELECT unhex(value) FROM json_each(?))`, string(db)); err != nil {
					return nil, err
				}
				if err := t.PostMany(ctx, promote); err != nil {
					return nil, err
				}
				pids := make([]int64, len(promote))
				for i, p := range promote {
					pids[i] = p.Key
				}
				if err := t.MarkDirty(ctx, pids); err != nil {
					return nil, err
				}
			}
		}
		for s, id := range ids {
			for _, given := range canon[s] {
				out[given] = id
			}
		}
	}
	return out, nil
}

// KeySample is one posting.
type KeySample struct{ Key, Sample int64 }

// PostMany adds postings, and UnpostMany removes them, in the order given:
// sorted by key, each B-tree leaf is visited once per call. A common
// key's postings are not added.
func (t *Tx) PostMany(ctx context.Context, ps []KeySample) error {
	return t.bulkPostings(ctx, `INSERT INTO posting (key_id, sample_id)
		SELECT value->>0, value->>1 FROM json_each(?)
		WHERE NOT EXISTS (SELECT 1 FROM common_key ck WHERE ck.key_id = value->>0) ON CONFLICT DO NOTHING`, ps)
}

// UnpostMany removes postings; see PostMany.
func (t *Tx) UnpostMany(ctx context.Context, ps []KeySample) error {
	return t.bulkPostings(ctx, `DELETE FROM posting WHERE (key_id, sample_id) IN
		(SELECT value->>0, value->>1 FROM json_each(?))`, ps)
}

func (t *Tx) bulkPostings(ctx context.Context, q string, ps []KeySample) error {
	var b []byte
	for len(ps) > 0 {
		n := min(len(ps), bulkChunk)
		b = append(b[:0], '[')
		for i, p := range ps[:n] {
			if i > 0 {
				b = append(b, ',')
			}
			b = append(b, '[')
			b = strconv.AppendInt(b, p.Key, 10)
			b = append(b, ',')
			b = strconv.AppendInt(b, p.Sample, 10)
			b = append(b, ']')
		}
		b = append(b, ']')
		if _, err := t.exec(ctx, q, string(b)); err != nil {
			return err
		}
		ps = ps[n:]
	}
	return nil
}

// BuiltKeyPrefix is the feature key that carries a PE's build month.
const BuiltKeyPrefix = "feature:pe.timestamp="

// SetBuilt records when a sample says it was built from its
// feature:pe.timestamp=YYYY-MM key (sample.built, migration 0005). A value
// that is not a month from 1980 to 2099 clears it.
func (t *Tx) SetBuilt(ctx context.Context, sampleID int64, month string) error {
	var v any
	if ts, ok := evidence.ParseMonth(month); ok && ts.Year() >= 1980 && ts.Year() < 2100 {
		v = ts.Unix()
	}
	_, err := t.tx.ExecContext(ctx, `UPDATE sample SET built = ?1 WHERE id = ?2 AND built IS NOT ?1`, v, sampleID)
	return err
}

// MonthBuilt is a sample whose build time is still the first of a month
// at midnight UTC: the month an older index
// holds, which BuiltText draws as YYYY-MM.
type MonthBuilt struct {
	ID     int64
	SHA256 evidence.BufferID
	Built  int64
}

// MonthOnlyBuilt lists the samples of corpus (every corpus when corpusID
// is 0) whose built is a bucketed month, in sample id order.
func (db *DB) MonthOnlyBuilt(ctx context.Context, corpusID int64) ([]MonthBuilt, error) {
	rows, err := db.r.QueryContext(ctx, `SELECT s.id, s.sha256, s.built FROM sample s
		WHERE s.built > 0 AND s.built % 86400 = 0 AND strftime('%d', s.built, 'unixepoch') = '01'
		  AND EXISTS (SELECT 1 FROM corpus_member cm WHERE cm.sample_id = s.id AND (?1 = 0 OR cm.corpus_id = ?1))
		ORDER BY s.id`, corpusID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []MonthBuilt
	for rows.Next() {
		var m MonthBuilt
		var sha []byte
		if err := rows.Scan(&m.ID, &sha, &m.Built); err != nil {
			return nil, err
		}
		copy(m.SHA256[:], sha)
		out = append(out, m)
	}
	return out, rows.Err()
}

// SetBuiltAt records the exact build time, unix seconds, from the raw
// PE TimeDateStamp behind the feature:pe.timestamp key. A time outside
// 1980 to 2099 clears it, as SetBuilt does.
func (t *Tx) SetBuiltAt(ctx context.Context, sampleID, unix int64) error {
	var v any
	if y := time.Unix(unix, 0).UTC().Year(); y >= 1980 && y < 2100 {
		v = unix
	}
	_, err := t.tx.ExecContext(ctx, `UPDATE sample SET built = ?1 WHERE id = ?2 AND built IS NOT ?1`, v, sampleID)
	return err
}
