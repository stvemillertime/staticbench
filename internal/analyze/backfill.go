package analyze

import (
	"context"
	"time"

	"staticbench/internal/buffer"
	"staticbench/internal/corpus"
	"staticbench/internal/index"
	"staticbench/internal/parsers/pe"
)

// backfillBuilt gives the exact build time to the samples whose built is
// still the bucketed month an older index holds.
// Their features run is current, so the pass never reruns them; instead
// the TimeDateStamp is read from the stored file's header (the value
// pe.timestamp reports) and kept when it falls in the month the index
// already has. It returns how many samples it filled.
func backfillBuilt(ctx context.Context, db *index.DB, store *corpus.Store, corpusID int64, batch int) (int, error) {
	rows, err := db.MonthOnlyBuilt(ctx, corpusID)
	if err != nil || len(rows) == 0 {
		return 0, err
	}
	type fill struct{ id, at int64 }
	var fills []fill
	for _, r := range rows {
		if err := ctx.Err(); err != nil {
			return 0, err
		}
		data, closeFn, err := buffer.Map(store.Path(r.SHA256))
		if err != nil {
			continue // missing from the store: it keeps its month
		}
		var ts uint32
		var ok bool
		if buffer.Guard(func() { ts, ok = pe.Timestamp(data) }) != nil {
			ok = false
		}
		_ = closeFn()
		if !ok {
			continue
		}
		at := int64(ts)
		month := time.Unix(r.Built, 0).UTC()
		if t := time.Unix(at, 0).UTC(); t.Year() != month.Year() || t.Month() != month.Month() || at == r.Built {
			continue
		}
		fills = append(fills, fill{r.ID, at})
	}
	filled := len(fills)
	for len(fills) > 0 {
		n := min(len(fills), batch)
		err := db.Write(ctx, func(tx *index.Tx) error {
			for _, f := range fills[:n] {
				if err := tx.SetBuiltAt(ctx, f.id, f.at); err != nil {
					return err
				}
			}
			return nil
		})
		if err != nil {
			return 0, err
		}
		fills = fills[n:]
	}
	return filled, nil
}
