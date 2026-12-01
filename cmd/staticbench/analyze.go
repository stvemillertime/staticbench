package main

import (
	"errors"
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"staticbench/internal/analyze"
	"staticbench/internal/config"
	"staticbench/internal/engine"
	"staticbench/internal/engine/yarax"
	"staticbench/internal/plugin"
	"staticbench/internal/plugin/engines"
	"staticbench/internal/usererr"
)

type analyzeFlags struct {
	corpus      string
	engines     string
	workers     int
	retryErrors bool
	cache       bool
	asJSON      bool
}

func newCorpusAnalyzeCmd() *cobra.Command {
	var f analyzeFlags
	c := &cobra.Command{
		Use:   "analyze",
		Short: "Run YARA-X rules and features over stored corpus samples and post their keys (resumable)",
		Long: `Analyze runs the engines over every registered sample that has not been
analyzed by the current engine version and configuration (ingest steps 3
and 4), reading each sample read-only from the store. Postings are written
in transactions of 5,000 samples, prevalence is recomputed for every key
whose postings changed, and the pass ends a new index generation.

It is resumable: an interrupted pass (Ctrl-C) keeps every committed batch
and the next run continues. A pass does not read or write the per-sample
result cache unless --cache is given: only an open reads it, and the
analyst opens few corpus samples. Strings are never indexed and
capa is not run yet; FLOSS is never run here.

An engine plugin's evidence is indexed only when the plugin is named:
--engine plugin.<name>, for a plugin that is switched on in Settings. Its
program is started and handed each sample's bytes, one sample at a time,
so its pass is as fast as the plugin is. Until then its evidence has
rows and no prevalence.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runAnalyze(cmd, f, false)
		},
	}
	c.Flags().StringVar(&f.corpus, "corpus", "", "only this corpus's samples (default: every corpus)")
	c.Flags().StringVar(&f.engines, "engine", strings.Join(analyze.EngineNames, ","), "engines to run: yara-x, features, and plugin.<name> for an engine plugin that is switched on (never run unless named)")
	c.Flags().IntVar(&f.workers, "workers", 0, "analysis workers (default: "+strconv.Itoa(analyzeWorkers())+", one per performance core, 12 at most)")
	c.Flags().BoolVar(&f.retryErrors, "retry-errors", false, "rerun samples whose last run failed")
	c.Flags().BoolVar(&f.cache, "cache", false, "read and write the per-sample result cache (an open reads it; a corpus pass does not need it)")
	c.Flags().BoolVar(&f.asJSON, "json", false, "print the summary as JSON")
	return c
}

func newCorpusReindexCmd() *cobra.Command {
	var f analyzeFlags
	c := &cobra.Command{
		Use:   "reindex",
		Short: "Repost a rule set's changed rules over the analyzed samples; deleted rules drop their postings",
		Long: `Reindex brings the index in step with the rule set on disk. Deleted rules lose their postings and prevalence
rows at once. When no rule's source changed (only deletions, comments or
layout), the analyzed samples are relabeled without a rescan. Otherwise
every analyzed sample is rescanned, and only postings that changed are
written and recomputed. Samples never analyzed are left to analyze.

The rule set is prod: its matches are posted as yara:prod/<rule>, so their
prevalence shows in Evidence.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			f.engines = analyze.SlotYara
			return runAnalyze(cmd, f, true)
		},
	}
	c.Flags().IntVar(&f.workers, "workers", 0, "analysis workers (default: "+strconv.Itoa(analyzeWorkers())+", one per performance core, 12 at most)")
	c.Flags().BoolVar(&f.retryErrors, "retry-errors", false, "rerun samples whose last run failed")
	c.Flags().BoolVar(&f.cache, "cache", false, "read and write the per-sample result cache (an open reads it; a corpus pass does not need it)")
	c.Flags().BoolVar(&f.asJSON, "json", false, "print the summary as JSON")
	return c
}

// analyzeWorkers is how many scan workers a pass has when --workers does
// not say. The command's tests make it 4: each of their passes starts
// that many copies of the test binary, and twelve of them under the race
// detector took the package past go test's ten minutes.
var analyzeWorkers = analyze.DefaultWorkers

func runAnalyze(cmd *cobra.Command, f analyzeFlags, reindex bool) error {
	ctx := cmd.Context()
	paths, db, err := openHome(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = db.Close() }()
	errOut := cmd.ErrOrStderr()
	// An engine plugin is run only when it is named, and only if it is
	// switched on.
	var names, plugNames []string
	for _, n := range strings.Split(f.engines, ",") {
		if n = strings.TrimSpace(n); n == "" {
			continue
		}
		if name, ok := strings.CutPrefix(n, "plugin."); ok {
			plugNames = append(plugNames, name)
		} else {
			names = append(names, n)
		}
	}
	if len(names)+len(plugNames) == 0 {
		return errors.New("analyze: --engine names no engine")
	}
	var mo yarax.ModuleOutput
	for _, n := range names {
		if n == "features" {
			if mo, err = yarax.New(); err != nil {
				fmt.Fprintln(errOut, "warning: YARA-X module features unavailable, using native parsers only:", usererr.Text(err))
				mo = nil
			} else if c, ok := mo.(interface{ Close() error }); ok {
				defer func() { _ = c.Close() }()
			}
		}
	}
	rs := engine.NewRuleSets(paths.Rulesets, paths.Compiled, 0, rulesTimeout)
	defer rs.Close()
	var specs []analyze.Spec
	if len(names) > 0 {
		if specs, err = analyze.Engines(names, rs, mo, featureOptions(paths)); err != nil {
			return err
		}
	}
	if len(plugNames) > 0 {
		plugs, pspecs, err := pluginSpecs(cmd, paths, plugNames)
		if err != nil {
			return err
		}
		defer plugs.Close()
		specs = append(specs, pspecs...)
	}
	opts := analyze.Options{
		Corpus: f.corpus, Engines: specs, RuleSets: rs, Reindex: reindex,
		RetryErrors: f.retryErrors, Workers: f.workers,
		Warn: func(s string) { fmt.Fprintln(errOut, "warning:", s) },
	}
	// The samples are sniffed and scanned in sandboxed scan workers, one
	// per analysis worker: a sample that crashes or hangs one is recorded
	// crashed or timeout, and the pass goes on.
	if wp := batchPool(cmd, readUI(paths), poolSize(f.workers, analyzeWorkers())); wp != nil {
		defer wp.Close()
		opts.Pool = wp
	}
	if f.cache {
		opts.Cache = engine.NewResultCache(paths.Cache)
		if ui, err := config.ReadUI(paths.UIPath()); err == nil {
			opts.Cache.SetCap(ui.CacheCap()) // ui.toml's cache_cap_mb (Settings → Storage)
		}
	}
	if !f.asJSON {
		opts.Progress = func(s analyze.Stats) {
			fmt.Fprintf(errOut, "… %d analyzed (%.0f/s)\n", s.Analyzed, s.Rate())
		}
		opts.ResniffProgress = func(s analyze.ResniffStats) {
			fmt.Fprintf(errOut, "… re-sniffing formats: %d of %d read, %d changed\n", s.Read, s.Samples, s.Changed)
		}
	}
	st, err := analyze.Run(ctx, db, paths, opts)
	if err != nil && !errors.Is(err, analyze.ErrInterrupted) {
		return err
	}
	if f.asJSON {
		if jerr := writeJSON(cmd.OutOrStdout(), st); jerr != nil {
			return jerr
		}
	} else {
		printAnalyze(cmd, st)
	}
	return err
}

func printAnalyze(cmd *cobra.Command, st analyze.Stats) {
	w := cmd.OutOrStdout()
	what := "analyze"
	if st.Reindex {
		what = "reindex"
	}
	if st.Corpus != "" {
		what += " " + st.Corpus
	}
	state := "finished"
	if !st.Finished {
		state = "interrupted, rerun to resume"
	}
	fmt.Fprintf(w, "%s gen %d %s: %d samples, %d up to date, %d analyzed (%.1f MB) in %v (%.0f samples/s)\n",
		what, st.Gen, state, st.Samples, st.UpToDate, st.Analyzed, float64(st.Bytes)/1e6,
		st.Elapsed.Round(time.Millisecond), st.Rate())
	if r := st.Resniff; r != nil {
		fmt.Fprint(w, "  ")
		printResniff(w, *r)
	}
	if st.Reformatted > 0 {
		fmt.Fprintf(w, "  %d samples sniffed as another format than their row said: recorded, and their other engines rerun next pass\n", st.Reformatted)
	}
	slots := make([]string, 0, len(st.Runs))
	for s := range st.Runs {
		slots = append(slots, s)
	}
	sort.Strings(slots)
	for _, s := range slots {
		r := st.Runs[s]
		fmt.Fprintf(w, "  %-9s %-22s %d ok (%d cached), %d unsupported, %d errors; postings +%d -%d\n",
			s, r.Engine, r.OK, r.Cached, r.Unsupported, r.Errors, r.Posted, r.Unposted)
	}
	if r := st.Rules; r != nil {
		fmt.Fprintf(w, "  rules %s: +%d ~%d -%d since last sync, %d to index; deleted rules dropped %d keys, %d postings; %d runs relabeled\n",
			r.Set, r.Added, r.Changed, r.Deleted, r.Unindexed, r.DroppedKeys, r.DroppedPostings, r.Relabeled)
		if !r.Indexed && st.Finished {
			fmt.Fprintf(w, "  %d samples elsewhere still predate the rule set; their badges stay stale (~) until they are analyzed\n", r.Outdated)
		}
	}
	if st.Missing > 0 {
		fmt.Fprintf(w, "  %d samples missing from the store (recorded as errors)\n", st.Missing)
	}
	if st.Crashed > 0 {
		fmt.Fprintf(w, "  %d samples killed an earlier run (left in flight): recorded as crashed and skipped; --retry-errors tries them again\n", st.Crashed)
	}
	if st.BuiltFilled > 0 {
		fmt.Fprintf(w, "  exact build time read from the header for %d samples that held only the month\n", st.BuiltFilled)
	}
	if st.Finished {
		fmt.Fprintf(w, "  prevalence recomputed for %d keys\n", st.Recomputed)
	}
}

// pluginSpecs are the specs of the named engine plugins, each of which
// must be installed, an engine and switched on. The Set runs them; the
// caller closes it after the pass.
func pluginSpecs(cmd *cobra.Command, paths config.Paths, names []string) (*engines.Set, []analyze.Spec, error) {
	ui, err := config.ReadUI(paths.UIPath())
	if err != nil {
		return nil, nil, err
	}
	list := plugin.List(paths.Plugins)
	var on []*plugin.Manifest
	for _, name := range names {
		i := slices.IndexFunc(list, func(e plugin.Entry) bool { return e.Name == name })
		switch {
		case i < 0:
			return nil, nil, fmt.Errorf("analyze: no plugin %s in %s (staticbench plugin list)", name, paths.Plugins)
		case list[i].Err != nil:
			return nil, nil, fmt.Errorf("analyze: plugin %s cannot be used: %w", name, list[i].Err)
		case list[i].Manifest.Kind != plugin.Engine:
			return nil, nil, fmt.Errorf("analyze: plugin %s is a %s, not an engine: it has no evidence to index", name, list[i].Manifest.Kind)
		case !slices.Contains(ui.Plugins, name):
			return nil, nil, fmt.Errorf("analyze: plugin %s is not switched on, so it is not run (Settings, PLUGINS, Enter on its row)", name)
		}
		on = append(on, list[i].Manifest)
	}
	plugs := engines.New(engines.Options{Log: func(plug, level, msg string) {
		if level == "error" || level == "warn" {
			fmt.Fprintf(cmd.ErrOrStderr(), "plugin %s: %s\n", plug, msg)
		}
	}})
	if refused := plugs.Use(on); len(refused) > 0 {
		plugs.Close()
		return nil, nil, fmt.Errorf("analyze: %w", refused[0].Err)
	}
	var specs []analyze.Spec
	for _, name := range plugs.Names() {
		a, _ := plugs.Engine(name)
		sp, err := analyze.PluginSpec(a, a.KeyPrefix())
		if err != nil {
			plugs.Close()
			return nil, nil, err
		}
		specs = append(specs, sp)
	}
	return plugs, specs, nil
}
