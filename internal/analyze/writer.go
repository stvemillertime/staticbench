package analyze

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"staticbench/internal/index"
)

// writer is the pass's single index writer. It commits results in
// transactions of opts.BatchSize samples, or whatever has arrived after
// opts.FlushEvery. Batches commit even after ctx is cancelled, so an
// interrupted pass keeps everything its workers finished.
type writer struct {
	db    *index.DB
	specs []*spec
	opts  Options
	st    *Stats
	// ids caches evidence key ids across transactions. A failed
	// transaction ends the pass, so a rolled-back id is never reused.
	ids map[string]int64
	// start is when the pass began; progress snapshots carry the elapsed
	// time so Stats.Rate is meaningful before the pass returns.
	start time.Time
}

func (w *writer) loop(ctx context.Context, results <-chan result) error {
	wctx := context.WithoutCancel(ctx)
	batch := make([]result, 0, min(w.opts.BatchSize, 1<<14))
	tick := time.NewTicker(w.opts.FlushEvery)
	defer tick.Stop()
	flush := func() error {
		if len(batch) == 0 {
			return nil
		}
		next := w.st.clone()
		f := &flushState{dirty: map[int64]bool{}, added: map[string]int64{}, pending: map[int64]bool{},
			lone: map[string]int64{}}
		err := w.db.Write(wctx, func(tx *index.Tx) error {
			if err := w.addKeys(wctx, tx, batch, f); err != nil {
				return err
			}
			for i := range batch {
				if err := w.writeOne(wctx, tx, &batch[i], &next, f); err != nil {
					return fmt.Errorf("analyze: recording sample %s: %w", batch[i].t.SHA256, err)
				}
			}
			if err := f.apply(wctx, tx); err != nil {
				return err
			}
			ids := make([]int64, 0, len(f.dirty))
			for id := range f.dirty {
				ids = append(ids, id)
			}
			slices.Sort(ids)
			return tx.MarkDirty(wctx, ids)
		})
		if err != nil {
			return err
		}
		for k, id := range f.added {
			w.ids[k] = id
		}
		*w.st = next
		batch = batch[:0]
		if w.opts.Progress != nil {
			p := w.st.clone()
			p.Elapsed = w.opts.Now().Sub(w.start)
			w.opts.Progress(p)
		}
		return nil
	}
	for {
		select {
		case r, ok := <-results:
			if !ok {
				return flush()
			}
			batch = append(batch, r)
			if len(batch) >= w.opts.BatchSize {
				if err := flush(); err != nil {
					return err
				}
			}
		case <-tick.C:
			if err := flush(); err != nil {
				return err
			}
		}
	}
}

// flushState is one transaction's pending posting changes. writeOne only
// diffs and queues; apply writes the queue sorted by (key, sample) in a
// few bulk statements (index.PostMany), so each posting B-tree page is
// visited once per batch, and the writer makes a few cgo calls per chunk
// instead of several per row. At the M1 gate a key upsert cost 13 µs alone
// and 220 µs during a 16-worker goodware pass (contention with the
// workers).
type flushState struct {
	posts, unposts []index.KeySample
	dirty          map[int64]bool
	added          map[string]int64
	// lone are the batch's keys that one sample carries and no other
	// sample does, by key: that sample. They are lone rows, not keys
	// (index keys.go); writeOne adds the rows the sample lacks.
	lone map[string]int64
	// pending holds the samples with queued changes. A sample seen again
	// in the same batch applies the queue first, so its diff reads its
	// current postings.
	pending map[int64]bool
}

func cmpPosting(a, b index.KeySample) int {
	if c := cmp.Compare(a.Key, b.Key); c != 0 {
		return c
	}
	return cmp.Compare(a.Sample, b.Sample)
}

func (f *flushState) apply(ctx context.Context, tx *index.Tx) error {
	slices.SortFunc(f.unposts, cmpPosting)
	if err := tx.UnpostMany(ctx, f.unposts); err != nil {
		return err
	}
	slices.SortFunc(f.posts, cmpPosting)
	if err := tx.PostMany(ctx, f.posts); err != nil {
		return err
	}
	f.posts, f.unposts = f.posts[:0], f.unposts[:0]
	clear(f.pending)
	return nil
}

// addKeys makes the batch's keys that index.db does not know yet. A
// feature key of the features slot that only one sample carries (in the
// batch, and as a lone row if it has one) stays a lone row of that
// sample; every other new key becomes a key, which promotes a lone row
// another sample had (index.Tx.EnsureKeys).
func (w *writer) addKeys(ctx context.Context, tx *index.Tx, batch []result, f *flushState) error {
	type cand struct {
		source   string
		engineID int64
		sample   int64 // the one sample carrying it, or -1 for several
		lone     bool  // every run carrying it is the features slot's
	}
	cands := map[string]*cand{}
	var names []string
	for i := range batch {
		for _, rn := range batch[i].runs {
			sp := w.specs[rn.spec]
			for key, source := range rn.keys {
				if _, ok := w.ids[key]; ok {
					continue
				}
				loneScope := index.LoneScope(sp.Scope)
				c, seen := cands[key]
				if !seen {
					cands[key] = &cand{source: source, engineID: sp.engineID, sample: batch[i].t.ID, lone: loneScope}
					names = append(names, key)
					continue
				}
				if c.sample != batch[i].t.ID {
					c.sample = -1
				}
				c.lone = c.lone && loneScope
			}
		}
	}
	slices.Sort(names)
	ids, lone, err := tx.ResolveKeys(ctx, names)
	if err != nil {
		return fmt.Errorf("analyze: resolving keys: %w", err)
	}
	maps.Copy(f.added, ids)
	var todo []index.NewKey
	for _, key := range names {
		if _, ok := ids[key]; ok {
			continue
		}
		c := cands[key]
		owner, isLone := lone[key]
		if c.lone && index.Loneable(key) && c.sample >= 0 && (!isLone || owner == c.sample) {
			f.lone[key] = c.sample
			continue
		}
		todo = append(todo, index.NewKey{Key: key, Source: c.source, EngineID: c.engineID})
	}
	made, err := tx.EnsureKeys(ctx, todo)
	if err != nil {
		return fmt.Errorf("analyze: adding keys: %w", err)
	}
	maps.Copy(f.added, made)
	return nil
}

func (w *writer) keyID(key string, added map[string]int64) (int64, error) {
	if id, ok := w.ids[key]; ok {
		return id, nil
	}
	if id, ok := added[key]; ok {
		return id, nil
	}
	return 0, fmt.Errorf("analyze: key %q was not added", key)
}

// writeOne records one sample: for each engine run, the sample's postings
// in the engine's scope become exactly the keys it reported (none for an
// error or unsupported run), and the run replaces the slot's previous one.
// The posting changes are queued on f; apply writes them.
func (w *writer) writeOne(ctx context.Context, tx *index.Tx, r *result, st *Stats, f *flushState) error {
	if r.missing {
		st.Missing++
	}
	if f.pending[r.t.ID] {
		if err := f.apply(ctx, tx); err != nil {
			return err
		}
	}
	if r.format != nil {
		// Before the runs: it drops the sample's runs of the other
		// slots, which the next pass redoes under the new format.
		changed, err := tx.SetSampleFormat(ctx, r.t.ID, *r.format)
		if err != nil {
			return err
		}
		if changed {
			st.Reformatted++
		}
	}
	for _, rn := range r.runs {
		sp := w.specs[rn.spec]
		rs := st.Runs[sp.info.Slot]
		switch rn.status {
		case index.RunOK:
			rs.OK++
			if rn.cached {
				rs.Cached++
			}
		case index.RunUnsupported:
			rs.Unsupported++
		case index.RunCrashed, index.RunTimeout:
			rs.Errors++
			rs.Killed++
		default:
			rs.Errors++
		}
		have, err := tx.SamplePostings(ctx, r.t.ID, sp.Scope)
		if err != nil {
			return err
		}
		var haveLone map[string]bool // nil: the run owns no lone rows
		var addLone []index.LoneRow
		if index.LoneScope(sp.Scope) {
			if haveLone, err = tx.SampleLone(ctx, r.t.ID); err != nil {
				return err
			}
		}
		for key := range rn.keys {
			if month, ok := strings.CutPrefix(key, index.BuiltKeyPrefix); ok {
				// The exact seconds when the run carried them; the month
				// otherwise (a value the key holds but no number).
				set := tx.SetBuilt(ctx, r.t.ID, month)
				if rn.built > 0 {
					set = tx.SetBuiltAt(ctx, r.t.ID, rn.built)
				}
				if err := set; err != nil {
					return err
				}
			}
			if sid, ok := f.lone[key]; ok && sid == r.t.ID && haveLone != nil {
				h := index.LoneHex(key)
				if haveLone[h] {
					delete(haveLone, h)
				} else {
					addLone = append(addLone, index.LoneRow{Key: key, Sample: r.t.ID})
					rs.Posted++
				}
				continue
			}
			id, err := w.keyID(key, f.added)
			if err != nil {
				return err
			}
			if have[id] {
				delete(have, id)
				continue
			}
			f.posts = append(f.posts, index.KeySample{Key: id, Sample: r.t.ID})
			f.dirty[id] = true
			rs.Posted++
		}
		for id := range have {
			f.unposts = append(f.unposts, index.KeySample{Key: id, Sample: r.t.ID})
			f.dirty[id] = true
			rs.Unposted++
		}
		if index.LoneScope(sp.Scope) && (rn.status == index.RunOK || rn.status == index.RunUnsupported) {
			// The features slot owns the sample's exact times too. A run
			// that failed says nothing of them: they stay, as
			// sample.built does.
			if err := tx.SetStamps(ctx, r.t.ID, rn.stamps); err != nil {
				return err
			}
		}
		if err := tx.AddLone(ctx, addLone); err != nil {
			return err
		}
		if len(haveLone) > 0 {
			// Lone keys the sample no longer carries.
			gone := slices.Collect(maps.Keys(haveLone))
			if err := tx.DropLone(ctx, r.t.ID, gone); err != nil {
				return err
			}
			rs.Unposted += len(gone)
		}
		if err := tx.SetSampleEngine(ctx, r.t.ID, sp.engineID, st.Gen, rn.status, sp.config); err != nil {
			return err
		}
	}
	f.pending[r.t.ID] = true
	st.Analyzed++
	st.Bytes += r.t.Size
	return nil
}
