package analyze

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"time"

	tea "charm.land/bubbletea/v2"

	"staticbench/internal/corpus"
	"staticbench/internal/engine"
	"staticbench/internal/engine/yarax"
	"staticbench/internal/evidence"
	"staticbench/internal/index"
	"staticbench/internal/rulesets"
	"staticbench/internal/scan"
)

// Indexing one rule (publishing and unpublishing).
// A full `corpus reindex` rescans every sample with every
// rule of the set, because adding a rule changes the set's compiled hash
// and so every yara-x run's config. Publishing adds or replaces exactly
// one rule, so IndexRule posts that rule's matches and then moves the
// runs made under the set's last complete index to the new config without
// a rescan (RelabelRuns), the way a deletion-only change already does:
// every other rule's postings are unchanged by construction.
//
// The rule's matches come from the gating test when the caller vouches
// for them (Hits over Covered: the test's corpus pass, which is valid
// only when the prelude, YARA-X version and corpus contents match);
// every other sample with a yara-x run under that config
// is scanned now with the rule's closure alone.

// RuleIndexOptions configure IndexRule.
type RuleIndexOptions struct {
	RuleSets *engine.RuleSets
	Store    *corpus.Store
	Rule     string
	// Covered are the samples a scan of the rule's current text already
	// covered, and Hits those of them it matched. Nil Covered: nothing
	// is reused and every target is scanned.
	Covered map[int64]bool
	Hits    []int64
	Workers int
	Timeout time.Duration
	Now     func() time.Time
	// Publish gets the top-up scan's scan.Progress and scan.Done.
	Publish func(tea.Msg)
}

// RuleIndexStats report IndexRule and UnindexRule.
type RuleIndexStats struct {
	Set  string `json:"set"`
	Rule string `json:"rule"`
	Key  string `json:"key"`
	Gen  int64  `json:"gen"`
	// Reused samples took the gating test's result; Scanned were scanned
	// now (Errors of them failed to read or scan).
	Reused  int `json:"reused"`
	Scanned int `json:"scanned"`
	Errors  int `json:"errors"`
	Matched int `json:"matched"` // samples the rule is posted on afterwards
	Posted  int `json:"posted"`
	Removed int `json:"removed"` // postings removed (a republish's lost matches, an unpublish)
	// Relabeled runs moved to the set's new config without a rescan.
	Relabeled int `json:"relabeled"`
	// Indexed: every yara-x run is now under the set's current config,
	// so no badge is stale.
	Indexed  bool                `json:"indexed"`
	Prev     evidence.Prevalence `json:"prevalence"`
	Notes    []string            `json:"notes,omitempty"`
	Elapsed  time.Duration       `json:"elapsed_ns"`
	ScanTime time.Duration       `json:"scan_ns"`
}

func (o *RuleIndexOptions) defaults() {
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Publish == nil {
		o.Publish = func(tea.Msg) {}
	}
}

// refreshed reloads the set, syncs its rule rows and returns the yara-x
// engine id, the set's current run config and the config of its last
// complete index ("" when it was never completely indexed).
//
//nolint:unparam // set is prod at every call today; the argument says which set
func refreshed(ctx context.Context, db *index.DB, rs *engine.RuleSets, set string) (*engine.LoadedSet, int64, string, string, error) {
	ls, _, err := rs.Refresh(ctx, set)
	if err != nil {
		return nil, 0, "", "", fmt.Errorf("analyze: rule set %s: %w", set, err)
	}
	if _, err := rulesets.Sync(ctx, db, ls.Compiled); err != nil {
		return nil, 0, "", "", err
	}
	eng := RulesEngine(rs)
	info := eng.Info()
	var engineID int64
	err = db.Write(ctx, func(tx *index.Tx) error {
		var err error
		engineID, err = tx.EnsureSlotEngine(ctx, info.Slot, info.Name, info.Version)
		return err
	})
	if err != nil {
		return nil, 0, "", "", err
	}
	prev, err := db.Meta(ctx, indexedConfigKey(set))
	return ls, engineID, eng.Config(), prev, err
}

// IndexRule posts one rule of the set (just written to disk) across every
// analyzed sample and brings the set's runs to its new config.
func IndexRule(ctx context.Context, db *index.DB, opts RuleIndexOptions) (RuleIndexStats, error) {
	opts.defaults()
	start := opts.Now()
	st := RuleIndexStats{Set: rulesets.ProdName, Rule: opts.Rule}
	defer func() { st.Elapsed = opts.Now().Sub(start) }()
	if opts.RuleSets == nil {
		return st, errors.New("analyze: IndexRule needs the rule sets")
	}
	ls, engineID, cfg, prev, err := refreshed(ctx, db, opts.RuleSets, rulesets.ProdName)
	if err != nil {
		return st, err
	}
	i := slices.IndexFunc(ls.Rules, func(r rulesets.Rule) bool { return r.Name == opts.Rule })
	if i < 0 || ls.Rules[i].Private {
		return st, fmt.Errorf("%w: %s/%s is not a public rule of the set", rulesets.ErrNoRule, rulesets.ProdName, opts.Rule)
	}
	k, err := evidence.YaraKey(rulesets.ProdName, opts.Rule)
	if err != nil {
		return st, err
	}
	st.Key = k.String()

	// The samples whose runs the relabel moves: those analyzed under the
	// last complete index. Without one, only the covered samples are
	// posted and a reindex finishes the job.
	var targets map[int64]bool
	if prev != "" {
		if targets, err = db.AnalyzedSamples(ctx, engineID, prev, false); err != nil {
			return st, err
		}
	} else {
		st.Notes = append(st.Notes, "the set was never completely indexed: `corpus reindex` indexes the rest")
	}
	hits := map[int64]bool{}
	scope := map[int64]bool{} // samples whose result for the rule is known now
	for id := range opts.Covered {
		scope[id] = true
	}
	for _, id := range opts.Hits {
		hits[id] = true
	}
	var todo []int64
	for id := range targets {
		if opts.Covered[id] {
			st.Reused++
		} else {
			todo = append(todo, id)
		}
	}
	if opts.Covered == nil {
		st.Notes = append(st.Notes, "no gating test results to reuse: every analyzed sample was scanned")
	}
	if len(todo) > 0 {
		slices.Sort(todo)
		found, scanned, errs, scanTime, err := scanRule(ctx, db, ls.Source, opts, todo)
		st.Scanned, st.Errors, st.ScanTime = scanned, errs, scanTime
		if err != nil {
			return st, err
		}
		for _, id := range todo {
			scope[id] = true
		}
		for _, id := range found {
			hits[id] = true
		}
	}

	err = db.Write(ctx, func(tx *index.Tx) error {
		gen, _, err := tx.BeginGeneration(ctx, "publish "+rulesets.ProdName+"/"+opts.Rule, opts.Now())
		if err != nil {
			return err
		}
		st.Gen = gen
		keyID, err := tx.EnsureKey(ctx, k, rulesets.ProdName, engineID)
		if err != nil {
			return err
		}
		have, err := tx.KeySamples(ctx, keyID)
		if err != nil {
			return err
		}
		var add, del []index.KeySample
		for id := range hits {
			if !have[id] {
				add = append(add, index.KeySample{Key: keyID, Sample: id})
			}
		}
		for id := range have {
			if scope[id] && !hits[id] {
				del = append(del, index.KeySample{Key: keyID, Sample: id})
			}
		}
		slices.SortFunc(add, cmpPosting)
		slices.SortFunc(del, cmpPosting)
		if err := tx.PostMany(ctx, add); err != nil {
			return err
		}
		if err := tx.UnpostMany(ctx, del); err != nil {
			return err
		}
		st.Posted, st.Removed = len(add), len(del)
		st.Matched = len(have) + len(add) - len(del)
		if err := tx.MarkDirty(ctx, []int64{keyID}); err != nil {
			return err
		}
		if _, _, err := tx.DropOrphanRuleKeys(ctx, rulesets.ProdName); err != nil {
			return err
		}
		if st.Errors == 0 {
			if err := tx.MarkRuleIndexed(ctx, rulesets.ProdName, opts.Rule); err != nil {
				return err
			}
		} else {
			st.Notes = append(st.Notes, fmt.Sprintf("%d samples could not be scanned: their runs stay outdated until `corpus reindex`", st.Errors))
		}
		if err := relabel(ctx, tx, rulesets.ProdName, engineID, prev, cfg, &st); err != nil {
			return err
		}
		if _, err := tx.RecomputeDirty(ctx, gen); err != nil {
			return err
		}
		return tx.FinishGeneration(ctx, gen, opts.Now())
	})
	if err != nil {
		return st, err
	}
	if p, err := db.Prevalence(ctx, []string{st.Key}); err == nil {
		st.Prev = p[st.Key]
	}
	return st, nil
}

// relabel moves the runs of the last complete index to the set's current
// config when every rule's postings are built from its current source,
// and records the new config as indexed.
func relabel(ctx context.Context, tx *index.Tx, set string, engineID int64, prev, cfg string, st *RuleIndexStats) error {
	changed, err := tx.ChangedRules(ctx, set)
	if err != nil {
		return err
	}
	switch {
	case changed > 0:
		st.Notes = append(st.Notes, fmt.Sprintf("%d other rules of %s changed since the last index: `corpus reindex` indexes them", changed, set))
		return nil
	case prev == "":
		return nil
	case prev != cfg:
		if st.Relabeled, err = tx.RelabelRuns(ctx, engineID, prev, cfg); err != nil {
			return err
		}
	}
	n, err := tx.OutdatedRuns(ctx, SlotYara, engineID, cfg)
	if err != nil {
		return err
	}
	st.Indexed = n == 0
	if !st.Indexed {
		st.Notes = append(st.Notes, fmt.Sprintf("%d runs predate the set's last complete index: `corpus reindex` rescans them", n))
	}
	return tx.SetMeta(ctx, indexedConfigKey(set), cfg)
}

// scanRule scans the samples with the rule's closure (the rule and the
// helpers it uses, compiled against the set's prelude) and returns the
// samples it matched.
func scanRule(ctx context.Context, db *index.DB, src *rulesets.Source, opts RuleIndexOptions, ids []int64) (found []int64, scanned, errs int, scanTime time.Duration, err error) {
	if opts.Store == nil {
		return nil, 0, len(ids), 0, nil
	}
	b, err := src.Closure([]string{opts.Rule})
	if err != nil {
		return nil, 0, 0, 0, err
	}
	c, err := rulesets.CompileText(rulesets.ProdName, src.Prelude.Raw, b.Body(false))
	if err != nil {
		return nil, 0, 0, 0, fmt.Errorf("analyze: compiling %s alone: %w", opts.Rule, err)
	}
	rs := scan.FromCompiled(c, rulesets.PoolOptions{Size: opts.Workers, Timeout: opts.Timeout})
	defer rs.Pool.Close()
	ts, err := db.ScanTargetsByID(ctx, ids)
	if err != nil {
		return nil, 0, 0, 0, err
	}
	res, err := scan.Run(ctx, rs, scan.NewPlan(ts, rs.Guard), scan.Options{Store: opts.Store, Workers: opts.Workers}, opts.Publish)
	if res == nil {
		return nil, 0, 0, 0, err
	}
	for _, ph := range res.Phases {
		scanned += ph.Done
		errs += ph.Errors + ph.Timeouts + ph.Missing
		scanTime += ph.ScanTime
	}
	errs += len(ids) - len(ts) // gone from the index since
	if rr := res.Rule(opts.Rule); rr != nil {
		found = append(append(append(found, rr.Mal...), rr.Good...), rr.Other...)
	}
	return found, scanned, errs, scanTime, err
}

// UnindexRule drops a rule that left the set (unpublished): its rule row,
// key, postings and prevalence go, and the
// set's runs move to its new config without a rescan.
func UnindexRule(ctx context.Context, db *index.DB, rs *engine.RuleSets, rule string, now func() time.Time) (RuleIndexStats, error) {
	const set = rulesets.ProdName
	if now == nil {
		now = time.Now
	}
	start := now()
	st := RuleIndexStats{Set: set, Rule: rule}
	defer func() { st.Elapsed = now().Sub(start) }()
	k, err := evidence.YaraKey(set, rule)
	if err != nil {
		return st, err
	}
	st.Key = k.String()
	_, engineID, cfg, prev, err := refreshed(ctx, db, rs, set)
	if err != nil {
		return st, err
	}
	err = db.Write(ctx, func(tx *index.Tx) error {
		gen, _, err := tx.BeginGeneration(ctx, "unpublish "+set+"/"+rule, now())
		if err != nil {
			return err
		}
		st.Gen = gen
		if _, st.Removed, err = tx.DropOrphanRuleKeys(ctx, set); err != nil {
			return err
		}
		if err := relabel(ctx, tx, set, engineID, prev, cfg, &st); err != nil {
			return err
		}
		if _, err := tx.RecomputeDirty(ctx, gen); err != nil {
			return err
		}
		return tx.FinishGeneration(ctx, gen, now())
	})
	return st, err
}

// PreludeOf reads a rule set home's prelude (prod/_global/prelude.yar).
func PreludeOf(rulesetsDir string) (string, error) {
	b, err := os.ReadFile(filepath.Join(rulesetsDir, rulesets.ProdName, filepath.FromSlash(rulesets.PreludeRel))) //nolint:gosec // the home's prelude
	return string(b), err
}

// YaraVersion is the YARA-X version rules are compiled and scanned with.
func YaraVersion() string { return yarax.Version }

// SyncRules brings the index's rule rows in step with prod as it is on
// disk. A details edit calls it before it writes: rows an older build
// hashed over the whole rule text take the hash of what the rule matches
// while the text is still the one they were hashed from (rulesets.Sync).
func SyncRules(ctx context.Context, db *index.DB, rs *engine.RuleSets) error {
	_, _, _, _, err := refreshed(ctx, db, rs, rulesets.ProdName)
	return err
}

// RetitleRule follows a details edit of a published rule: its text
// changed on disk but not what it matches (its name when was differs from
// name, its tags, its meta section, its comments). Nothing is scanned.
// A renamed rule's key takes the new name and keeps its postings, and the
// set's runs move to its new config, so no badge goes stale.
func RetitleRule(ctx context.Context, db *index.DB, rs *engine.RuleSets, was, name string, now func() time.Time) (RuleIndexStats, error) {
	const set = rulesets.ProdName
	if now == nil {
		now = time.Now
	}
	start := now()
	st := RuleIndexStats{Set: set, Rule: name}
	defer func() { st.Elapsed = now().Sub(start) }()
	k, err := evidence.YaraKey(set, name)
	if err != nil {
		return st, err
	}
	st.Key = k.String()
	if was != name {
		err := db.Write(ctx, func(tx *index.Tx) error {
			// A key a deleted rule left under the new name would be in
			// the way; a reindex would drop it anyway.
			if _, _, err := tx.DropOrphanRuleKeys(ctx, set); err != nil {
				return err
			}
			_, err := tx.RenameRuleKey(ctx, set, was, name)
			return err
		})
		if err != nil {
			return st, err
		}
	}
	_, engineID, cfg, prev, err := refreshed(ctx, db, rs, set)
	if err != nil {
		return st, err
	}
	err = db.Write(ctx, func(tx *index.Tx) error {
		return relabel(ctx, tx, set, engineID, prev, cfg, &st)
	})
	return st, err
}
