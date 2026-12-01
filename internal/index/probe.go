package index

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// Probe states. Only finished
// probes are stored: done covered every corpus sample of ScannedGen,
// common stopped at the goodware threshold with lower-bound counts.
const (
	ProbeDone   = "done"
	ProbeCommon = "common"
)

// Probe is a stored prevalence probe, keyed by its pattern hash. Its
// counts come from probe_hit and the current corpus memberships, the way
// prevalence counts a key: a sample in both corpora counts on both sides.
type Probe struct {
	ID         int64
	Hash       [32]byte // sha256 of the normalized pattern
	Pattern    string
	FirstFlag  string
	State      string
	Mal        int
	Good       int
	ScannedGen int64
	Updated    time.Time
}

const probeCols = `id, pattern_hash, pattern, coalesce(first_flag, ''), state, mal_files,
	good_files, scanned_gen, updated`

func scanProbe(s interface{ Scan(...any) error }) (Probe, error) {
	var p Probe
	var h []byte
	var upd int64
	err := s.Scan(&p.ID, &h, &p.Pattern, &p.FirstFlag, &p.State, &p.Mal, &p.Good, &p.ScannedGen, &upd)
	copy(p.Hash[:], h)
	p.Updated = time.Unix(upd, 0)
	return p, err
}

// ProbeByHash is the stored probe for a pattern hash, or ErrNotFound.
func (db *DB) ProbeByHash(ctx context.Context, hash [32]byte) (Probe, error) {
	p, err := scanProbe(db.r.QueryRowContext(ctx, `SELECT `+probeCols+` FROM probe WHERE pattern_hash = ?`, hash[:]))
	if errors.Is(err, sql.ErrNoRows) {
		return p, ErrNotFound
	}
	return p, err
}

// ProbeHits lists the samples a stored probe matched, in sample id order:
// a finished probe's match list makes its cart item pivotable like a rule.
func (db *DB) ProbeHits(ctx context.Context, hash [32]byte) ([]int64, error) {
	rows, err := db.r.QueryContext(ctx, `SELECT h.sample_id FROM probe_hit h JOIN probe p ON p.id = h.probe_id
		WHERE p.pattern_hash = ? ORDER BY h.sample_id`, hash[:])
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// SaveProbe stores a finished probe: its row (by pattern hash, keeping the
// first cart item that asked for it), its new hits added to any stored ones
// (hits of samples that left the index meanwhile are dropped), and its
// counts recomputed from them. It returns the stored probe.
func (t *Tx) SaveProbe(ctx context.Context, p Probe, hits []int64) (Probe, error) {
	if p.State != ProbeDone && p.State != ProbeCommon {
		return p, fmt.Errorf("index: probe state %q is not stored", p.State)
	}
	row, err := t.queryRow(ctx, `INSERT INTO probe (pattern_hash, pattern, first_flag, state, scanned_gen, updated)
		VALUES (?, ?, ?, ?, ?, ?)
		ON CONFLICT (pattern_hash) DO UPDATE SET state = excluded.state, scanned_gen = excluded.scanned_gen,
		  updated = excluded.updated, first_flag = coalesce(probe.first_flag, excluded.first_flag)
		RETURNING id`, p.Hash[:], p.Pattern, nullStr(p.FirstFlag), p.State, p.ScannedGen, p.Updated.Unix())
	if err != nil {
		return p, err
	}
	if err := row.Scan(&p.ID); err != nil {
		return p, err
	}
	if len(hits) > 0 {
		b, err := json.Marshal(hits)
		if err != nil {
			return p, err
		}
		if _, err := t.exec(ctx, `INSERT INTO probe_hit (probe_id, sample_id)
			SELECT ?, s.id FROM sample s WHERE s.id IN (SELECT value FROM json_each(?))
			ON CONFLICT DO NOTHING`, p.ID, string(b)); err != nil {
			return p, err
		}
	}
	if _, err := t.tx.ExecContext(ctx, recountProbe, p.ID); err != nil {
		return p, err
	}
	row, err = t.queryRow(ctx, `SELECT `+probeCols+` FROM probe WHERE id = ?`, p.ID)
	if err != nil {
		return p, err
	}
	return scanProbe(row)
}

// Probe count recomputation. isMal and isGood test one probe_hit row h.
const (
	isMal = `EXISTS (SELECT 1 FROM corpus_member m JOIN corpus c ON c.id = m.corpus_id
		WHERE m.sample_id = h.sample_id AND c.polarity = 'mal')`
	isGood = `EXISTS (SELECT 1 FROM corpus_member m JOIN corpus c ON c.id = m.corpus_id
		WHERE m.sample_id = h.sample_id AND c.polarity = 'good')`
	recountProbes = `UPDATE probe SET
		mal_files = (SELECT count(*) FROM probe_hit h WHERE h.probe_id = probe.id AND ` + isMal + `),
		good_files = (SELECT count(*) FROM probe_hit h WHERE h.probe_id = probe.id AND ` + isGood + `)
		WHERE `
	// recountProbe recomputes one probe's counts.
	recountProbe = recountProbes + `id = ?`
	// recountRemoved recomputes the probes a corpus removal touched
	// (temp.rm_probe, see removeMembers).
	recountRemoved = recountProbes + `id IN (SELECT probe_id FROM temp.rm_probe)`
)

// Probes counts the stored probes (tests and the CLI).
func (db *DB) Probes(ctx context.Context) (int, error) {
	var n int
	err := db.r.QueryRowContext(ctx, `SELECT count(*) FROM probe`).Scan(&n)
	return n, err
}

// ProbeMember is one malware file matched by stored probes: the wizard's
// automatic guard is chosen from these.
type ProbeMember struct {
	SampleID int64
	SHA256   [32]byte
	Format   string // sample.format ("" when never sniffed)
	Size     int64
	// Probes are the indexes, into the hashes asked for, of the probes
	// that matched the file, ascending.
	Probes []int
}

// ProbeMalwareMembers lists the malware-corpus files any of the stored
// probes matched, in sample id order, with each file's format and size.
// A probe that is not stored contributes nothing. Goodware-only files are
// left out; a file in both corpora is included.
func (db *DB) ProbeMalwareMembers(ctx context.Context, hashes [][32]byte) ([]ProbeMember, error) {
	if len(hashes) == 0 {
		return nil, nil
	}
	hs := make([]string, len(hashes))
	for i, h := range hashes {
		hs[i] = fmt.Sprintf("%x", h[:])
	}
	b, err := json.Marshal(hs)
	if err != nil {
		return nil, err
	}
	rows, err := db.r.QueryContext(ctx, `SELECT s.id, s.sha256, coalesce(s.format, ''), s.size, w.key
		FROM json_each(?) w
		JOIN probe p ON p.pattern_hash = unhex(w.value)
		JOIN probe_hit h ON h.probe_id = p.id
		JOIN sample s ON s.id = h.sample_id
		WHERE `+isMal+`
		ORDER BY s.id, w.key`, string(b))
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []ProbeMember
	for rows.Next() {
		var (
			m   ProbeMember
			sha []byte
			idx int
		)
		if err := rows.Scan(&m.SampleID, &sha, &m.Format, &m.Size, &idx); err != nil {
			return nil, err
		}
		if n := len(out); n > 0 && out[n-1].SampleID == m.SampleID {
			out[n-1].Probes = append(out[n-1].Probes, idx)
			continue
		}
		copy(m.SHA256[:], sha)
		m.Probes = []int{idx}
		out = append(out, m)
	}
	return out, rows.Err()
}
