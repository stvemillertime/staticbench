package corpus

import (
	"context"
	"strconv"

	"staticbench/internal/index"
	"staticbench/internal/inflight"
)

// inflightCmd names ingest's in-flight markers (cache/inflight/ingest-*).
const inflightCmd = "ingest"

// SkipCrashed is the skip reason of a file an earlier ingest died on: a
// fault no recover catches. The walk passes it by while
// its size and mtime stay the same.
const SkipCrashed = "crashed"

// recordCrashed records the files of corpus c an earlier ingest was
// working on when its process died (its markers: corpus, path, size,
// mtime) as skipped, SkipCrashed. Another corpus's markers are left for
// that corpus's ingest.
func recordCrashed(ctx context.Context, db *index.DB, cache string, c index.Corpus, warn func(string)) error {
	marks, err := inflight.Leftover(cache, inflightCmd)
	if err != nil || len(marks) == 0 {
		return err
	}
	for _, m := range marks {
		if len(m.Lines) != 4 {
			_ = m.Remove()
			continue
		}
		if m.Lines[0] != c.Name {
			continue
		}
		size, err1 := strconv.ParseInt(m.Lines[2], 10, 64)
		mtime, err2 := strconv.ParseInt(m.Lines[3], 10, 64)
		if err1 != nil || err2 != nil {
			_ = m.Remove()
			continue
		}
		sf := index.SourceFile{CorpusID: c.ID, Path: m.Lines[1], Size: size, MtimeNS: mtime, Status: index.StatusSkipped, Detail: SkipCrashed}
		if err := db.Write(ctx, func(tx *index.Tx) error { return tx.UpsertSourceFile(ctx, sf) }); err != nil {
			return err
		}
		if err := m.Remove(); err != nil {
			return err
		}
		warn("ingest: " + m.Lines[1] + " killed an earlier ingest: recorded as skipped (crashed); touch or replace it to try again")
	}
	return nil
}
