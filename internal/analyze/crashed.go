package analyze

import (
	"context"
	"errors"
	"slices"

	"staticbench/internal/evidence"
	"staticbench/internal/index"
	"staticbench/internal/inflight"
)

// inflightCmd names analyze's in-flight markers (cache/inflight/analyze-*).
const inflightCmd = "analyze"

// crashLines is what a worker's marker holds while it works on j: the
// sample's sha256, then the slots of the runs it is making.
func crashLines(specs []*spec, j job) []string {
	lines := []string{j.t.SHA256.String()}
	for _, i := range j.specs {
		lines = append(lines, specs[i].info.Slot)
	}
	return lines
}

// recordCrashed records the samples an earlier analyze was working on
// when its process died (its in-flight markers, no longer running): each
// run it was making, of an engine this pass runs, is recorded as
// index.RunCrashed in generation gen, so this pass and the next skip the
// sample (--retry-errors retries it). It returns how many samples.
func recordCrashed(ctx context.Context, db *index.DB, cache string, specs []*spec, gen int64) (int, error) {
	marks, err := inflight.Leftover(cache, inflightCmd)
	if err != nil || len(marks) == 0 {
		return 0, err
	}
	n := 0
	for _, m := range marks {
		if len(m.Lines) == 0 {
			_ = m.Remove()
			continue
		}
		sha, err := evidence.ParseBufferID(m.Lines[0])
		if err != nil {
			_ = m.Remove()
			continue
		}
		s, err := db.SampleBySHA256(ctx, sha)
		if errors.Is(err, index.ErrNotFound) { // pruned since
			_ = m.Remove()
			continue
		}
		if err != nil {
			return n, err
		}
		slots := m.Lines[1:]
		err = db.Write(ctx, func(tx *index.Tx) error {
			for _, sp := range specs {
				if !slices.Contains(slots, sp.info.Slot) {
					continue
				}
				if err := tx.SetSampleEngine(ctx, s.ID, sp.engineID, gen, index.RunCrashed, sp.config); err != nil {
					return err
				}
			}
			return nil
		})
		if err != nil {
			return n, err
		}
		if err := m.Remove(); err != nil {
			return n, err
		}
		n++
	}
	return n, nil
}
