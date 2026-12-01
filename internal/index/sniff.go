package index

import (
	"context"
	"database/sql"
	"errors"

	"staticbench/internal/evidence"
)

// Meta keys of the re-sniff (analyze.Resniff). SnifferVersionKey is the
// format.SnifferVersion every sample row was last sniffed under; absent
// on an index that predates it. ResniffNextKey is where an interrupted
// re-sniff resumes: "<version>/<id>", the version it was sniffing for and
// the lowest sample id it has not committed.
const (
	SnifferVersionKey = "sniffer_version"
	ResniffNextKey    = "resniff_next"
)

// ErrReadOnly: the index was opened with OpenReadOnly.
var ErrReadOnly = errors.New("index: opened read-only")

// FormatBlindSlot is the engine slot whose runs do not depend on a
// sample's format: YARA-X scans the bytes whatever Sniff said, and its
// Coverage is every format. Its runs are kept when a sample's format
// changes; every other slot's are dropped (SetSampleFormat).
const FormatBlindSlot = "yara-x"

// SetSampleFormat records the format, arch and bits a fresh sniff found
// for a sample. When they differ from the row it updates them and drops
// the sample's runs of every engine slot but FormatBlindSlot's, so the
// next corpus analyze reruns those engines under the format they should
// have seen (an engine's Coverage, the features slot's YARA-X module
// dump and a plugin's BufferInfo all follow the format). Its postings
// stay until that rerun diffs them, as for any engine or config change.
// Nothing else holds sample.format: the per-format counts, the Library's
// and the wizard's shapes, the rule-test guards and the scan plan read it
// live from this row. changed reports whether the row was updated.
func (t *Tx) SetSampleFormat(ctx context.Context, sampleID int64, fi evidence.FormatInfo) (changed bool, err error) {
	res, err := t.exec(ctx, `UPDATE sample SET format = ?1, arch = ?2, bits = ?3
		WHERE id = ?4 AND (format IS NOT ?1 OR arch IS NOT ?2 OR bits IS NOT ?3)`,
		nullStr(fi.Format), nullStr(fi.Arch), nullInt(int64(fi.Bits)), sampleID)
	if err != nil {
		return false, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return false, nil
	}
	_, err = t.exec(ctx, `DELETE FROM sample_engine WHERE sample_id = ?1 AND engine_id IN
		(SELECT id FROM engine WHERE slot IS NULL OR slot <> ?2)`,
		sampleID, FormatBlindSlot)
	return err == nil, err
}

// SniffTarget is a stored sample as its row describes its format.
type SniffTarget struct {
	ID     int64
	SHA256 evidence.BufferID
	Format evidence.FormatInfo
}

// SniffTargets lists up to limit samples with id at least from, in id
// order: the rows a re-sniff reads in one batch.
func (db *DB) SniffTargets(ctx context.Context, from int64, limit int) ([]SniffTarget, error) {
	rows, err := db.r.QueryContext(ctx, `SELECT id, sha256, format, arch, bits FROM sample
		WHERE id >= ? ORDER BY id LIMIT ?`, from, limit)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []SniffTarget
	for rows.Next() {
		var s SniffTarget
		var sha []byte
		var format, arch sql.NullString
		var bits sql.NullInt64
		if err := rows.Scan(&s.ID, &sha, &format, &arch, &bits); err != nil {
			return nil, err
		}
		copy(s.SHA256[:], sha)
		s.Format = evidence.FormatInfo{Format: format.String, Arch: arch.String, Bits: int(bits.Int64)}
		out = append(out, s)
	}
	return out, rows.Err()
}

// CountSamplesFrom counts the sample rows with id at least from.
func (db *DB) CountSamplesFrom(ctx context.Context, from int64) (int, error) {
	var n int
	err := db.r.QueryRowContext(ctx, `SELECT count(*) FROM sample WHERE id >= ?`, from).Scan(&n)
	return n, err
}

// DeleteMeta removes one meta value.
func (t *Tx) DeleteMeta(ctx context.Context, k string) error {
	_, err := t.exec(ctx, `DELETE FROM meta WHERE k = ?`, k)
	return err
}
