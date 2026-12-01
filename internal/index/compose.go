package index

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"staticbench/internal/evidence"
)

// Pivot composition and the commonality finder's reads
// (pivots compose, ∩ and ∪; the finder reads a
// sample's evidence keys).

// SetOp joins a pivot term to the terms before it.
type SetOp uint8

const (
	// And keeps the samples that also carry the term's key (∩).
	And SetOp = iota + 1
	// Or adds the samples that carry it (∪).
	Or
)

// PivotTerm is one key of a composed pivot. The first term's Op is
// ignored; the others apply left to right, with no precedence:
// a ∩ b ∪ c is (a ∩ b) ∪ c. Key is an evidence key or a time term
// (TimeTerm), which no sample carries as a key.
type PivotTerm struct {
	Op  SetOp
	Key string
}

// MaxPivotTerms bounds a composed pivot.
const MaxPivotTerms = 16

// pivotSetSQL lists the samples of a compound select over postings, with
// pivotSQL's columns. %s is the compound select; ?1 is the corpus (0:
// any) and ?2 the limit.
const pivotSetSQL = `
WITH hit(id) AS (%s)
SELECT s.id, s.sha256, s.size, coalesce(s.format, ''), coalesce(s.tlsh, ''), coalesce(s.first_seen, 0), coalesce(s.built, 0),
  coalesce((SELECT max(c.polarity = 'mal') FROM corpus_member cm JOIN corpus c ON c.id = cm.corpus_id WHERE cm.sample_id = s.id), 0),
  coalesce((SELECT max(c.polarity = 'good') FROM corpus_member cm JOIN corpus c ON c.id = cm.corpus_id WHERE cm.sample_id = s.id), 0),
  coalesce((SELECT group_concat(name, ',') FROM (SELECT c.name FROM corpus_member cm JOIN corpus c ON c.id = cm.corpus_id
    WHERE cm.sample_id = s.id ORDER BY c.name)), ''),
  coalesce((SELECT c.root || char(31) || cm.source FROM corpus_member cm JOIN corpus c ON c.id = cm.corpus_id WHERE cm.sample_id = s.id
    AND (?1 = 0 OR cm.corpus_id = ?1) ORDER BY cm.corpus_id LIMIT 1), '')
FROM hit JOIN sample s ON s.id = hit.id
WHERE (?1 = 0 OR EXISTS (SELECT 1 FROM corpus_member cm WHERE cm.sample_id = hit.id AND cm.corpus_id = ?1))
ORDER BY s.id
LIMIT ?2`

const pivotSetCountSQL = `
WITH hit(id) AS (%s)
SELECT count(*) FROM hit
WHERE (?1 = 0 OR EXISTS (SELECT 1 FROM corpus_member cm WHERE cm.sample_id = hit.id AND cm.corpus_id = ?1))`

// ErrCommonKey: a composed pivot names a key on more samples than the
// index lists (CommonCap).
var ErrCommonKey = errors.New("too common to combine (on more than 10,000 samples); drop it")

// PivotSet is a composed pivot: the samples carrying the first term's
// key, intersected or united with each later term's in order. One term is
// Pivot. A key the index does not hold has no samples, so intersecting
// with it leaves none and uniting with it changes nothing. The result's
// Key is the expression as PivotExpr writes it. A common key is
// ErrCommonKey: its samples are not listed, so no set can be made of them.
func (db *DB) PivotSet(ctx context.Context, terms []PivotTerm, opts PivotOptions) (PivotResult, error) {
	res := PivotResult{Key: PivotExpr(terms), Rows: []PivotRow{}}
	switch {
	case len(terms) == 0:
		return res, nil
	case len(terms) > MaxPivotTerms:
		return res, fmt.Errorf("index: a pivot takes at most %d keys", MaxPivotTerms)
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
	// The key IDs are integers read from this database, so they are
	// written into the statement; nothing of the keys' text is.
	var b strings.Builder
	for i, t := range terms {
		kid := int64(-1) // a key the index does not hold: no postings
		// A time term (time:<unix>, time:<unix>±<secs>) is the samples
		// with a time in its range, from the stamp table.
		timeSQL := ""
		if at, window, isTime := ParseTimeTerm(t.Key); isTime {
			var err error
			if timeSQL, err = timeTermSQL(ctx, tx, t.Key, at, window); err != nil {
				return res, err
			}
		}
		var id int64
		var ok bool
		if timeSQL == "" {
			var err error
			if id, ok, err = keyID(ctx, tx, t.Key); err != nil {
				return res, err
			}
		}
		lone := int64(0)
		if ok {
			common, err := keyIsCommon(ctx, tx, id)
			if err != nil {
				return res, err
			}
			if common {
				return res, fmt.Errorf("%w: %s", ErrCommonKey, t.Key)
			}
			kid = id
		} else if timeSQL == "" {
			var err error
			if lone, _, err = loneSample(ctx, tx, t.Key); err != nil {
				return res, err
			}
		}
		if i > 0 {
			switch t.Op {
			case And:
				b.WriteString(" INTERSECT ")
			case Or:
				b.WriteString(" UNION ")
			default:
				return res, fmt.Errorf("index: pivot term %d has no set operation", i)
			}
		}
		switch {
		case timeSQL != "":
			b.WriteString(timeSQL)
		case lone > 0:
			fmt.Fprintf(&b, "SELECT %d AS sample_id", lone) // a key one sample carries
		default:
			fmt.Fprintf(&b, "SELECT sample_id FROM posting WHERE key_id = %d", kid)
		}
	}
	if err := tx.QueryRowContext(ctx, fmt.Sprintf(pivotSetCountSQL, b.String()), corpusID).Scan(&res.Total); err != nil {
		return res, fmt.Errorf("index: pivot set count: %w", err)
	}
	rows, err := tx.QueryContext(ctx, fmt.Sprintf(pivotSetSQL, b.String()), corpusID, limit)
	if err != nil {
		return res, fmt.Errorf("index: pivot set: %w", err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		r, err := scanPivotRow(rows)
		if err != nil {
			return res, err
		}
		res.Rows = append(res.Rows, r)
	}
	return res, rows.Err()
}

// The operators of a pivot expression, with the spaces around them.
const (
	exprAnd = " ∩ "
	exprOr  = " ∪ "
)

// PivotExpr writes terms as one line: "yara:prod/A ∩ feature:pe.imphash=…".
func PivotExpr(terms []PivotTerm) string {
	var b strings.Builder
	for i, t := range terms {
		if i > 0 {
			if t.Op == Or {
				b.WriteString(exprOr)
			} else {
				b.WriteString(exprAnd)
			}
		}
		b.WriteString(t.Key)
	}
	return b.String()
}

// ParsePivotExpr reads what PivotExpr wrote. A plain key is one term. An
// evidence key that itself holds " ∩ " or " ∪ " cannot be told from two
// keys; none of the key grammar's values are written that way.
func ParsePivotExpr(s string) []PivotTerm {
	var out []PivotTerm
	op := SetOp(0)
	for s != "" {
		i, j := strings.Index(s, exprAnd), strings.Index(s, exprOr)
		cut, n, next := len(s), 0, SetOp(0)
		if i >= 0 && (j < 0 || i < j) {
			cut, n, next = i, len(exprAnd), And
		} else if j >= 0 {
			cut, n, next = j, len(exprOr), Or
		}
		if k := s[:cut]; k != "" {
			out = append(out, PivotTerm{Op: op, Key: k})
		}
		s = s[min(cut+n, len(s)):]
		op = next
	}
	if len(out) > 0 {
		out[0].Op = 0
	}
	return out
}

// SampleEvidence is what the commonality finder reads of one corpus
// sample.
type SampleEvidence struct {
	Row  PivotRow
	Keys []string // every evidence key posted for it, sorted
	// Lone counts its keys no other sample carries that are not in Keys:
	// the index keeps only their hashes.
	Lone int
}

// SamplesEvidence reads the pivot row and the evidence keys of each
// sample in shas that the index holds (a sample it does not hold is
// absent from the result). At most DefaultPivotLimit samples are read.
//
// A key only one sample carries is a lone row (keys.go), whose text the
// index does not keep: such a key is listed only when it is among also
// (the open tabs' keys, which the finder and the diff compare with), and
// a sample's other lone keys are counted in Lone.
func (db *DB) SamplesEvidence(ctx context.Context, shas []evidence.BufferID, also []string) (map[evidence.BufferID]SampleEvidence, error) {
	shas = shas[:min(len(shas), DefaultPivotLimit)]
	out := make(map[evidence.BufferID]SampleEvidence, len(shas))
	if len(shas) == 0 {
		return out, nil
	}
	tx, err := db.r.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()
	byID := make(map[int64]evidence.BufferID, len(shas))
	var ids []int64
	st, err := tx.PrepareContext(ctx, strings.Replace(pivotSamplesSQL, "WHERE s.id = ?", "WHERE s.sha256 = ?", 1))
	if err != nil {
		return nil, fmt.Errorf("index: samples evidence: %w", err)
	}
	defer func() { _ = st.Close() }()
	for _, sha := range shas {
		r, err := scanPivotRow(st.QueryRowContext(ctx, sha[:]))
		if errors.Is(err, sql.ErrNoRows) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("index: samples evidence: %w", err)
		}
		if _, dup := byID[r.ID]; dup {
			continue
		}
		byID[r.ID] = sha
		ids = append(ids, r.ID)
		out[sha] = SampleEvidence{Row: r}
	}
	iarg, err := json.Marshal(ids)
	if err != nil {
		return nil, err
	}
	rows, err := tx.QueryContext(ctx, `
		SELECT p.sample_id, ek.key FROM json_each(?1) j
		JOIN posting p ON p.sample_id = j.value JOIN evidence_key ek ON ek.id = p.key_id
		ORDER BY p.sample_id, ek.key`, string(iarg))
	if err != nil {
		return nil, fmt.Errorf("index: samples evidence: %w", err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var id int64
		var key string
		if err := rows.Scan(&id, &key); err != nil {
			return nil, err
		}
		sha := byID[id]
		se := out[sha]
		se.Keys = append(se.Keys, key)
		out[sha] = se
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	// Each sample's lone keys: those among also by name, the rest counted.
	named := map[int64]int{}
	if len(also) > 0 {
		var cand []string
		for _, k := range also {
			if Loneable(k) {
				cand = append(cand, k)
			}
		}
		_, lone, err := resolve(ctx, tx, cand)
		if err != nil {
			return nil, err
		}
		for k, sid := range lone {
			if sha, ok := byID[sid]; ok {
				se := out[sha]
				se.Keys = append(se.Keys, k)
				out[sha] = se
				named[sid]++
			}
		}
	}
	cnt, err := tx.QueryContext(ctx, `SELECT j.value, (SELECT count(*) FROM lone l WHERE l.sample_id = j.value) FROM json_each(?1) j`, string(iarg))
	if err != nil {
		return nil, fmt.Errorf("index: samples evidence: %w", err)
	}
	defer func() { _ = cnt.Close() }()
	for cnt.Next() {
		var id int64
		var n int
		if err := cnt.Scan(&id, &n); err != nil {
			return nil, err
		}
		sha := byID[id]
		se := out[sha]
		se.Lone = n - named[id]
		slices.Sort(se.Keys)
		out[sha] = se
	}
	return out, cnt.Err()
}
