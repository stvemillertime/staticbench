package main

import (
	"fmt"
	"io"
	"path/filepath"
	"strings"
	"text/tabwriter"
	"time"

	tea "charm.land/bubbletea/v2"
	"github.com/spf13/cobra"

	"staticbench/internal/config"
	"staticbench/internal/corpus"
	"staticbench/internal/index"
	"staticbench/internal/publish"
	"staticbench/internal/publish/entry"
	"staticbench/internal/ruleprof"
	"staticbench/internal/usererr"
)

type ruleProfileFlags struct {
	perSide          int
	maxSize          int64
	reps, workers    int
	timeout          time.Duration
	asJSON, progress bool
	noRecord, slice  bool
}

// newRuleProfileCmd is `staticbench rule profile`.
func newRuleProfileCmd() *cobra.Command {
	var f ruleProfileFlags
	c := &cobra.Command{
		Use:   "profile [RULE...]",
		Short: "Time each published rule alone over a fixed slice of 50 malware and 50 goodware files, slowest first",
		Long: `profile times every published rule (prod), or the ones named, one at a
time: each is compiled alone with the prelude (its closure: the helpers it
uses and the set's global rules) and scans a fixed slice of the corpora.
The YARA-X library staticbench links is built without rules-profiling, so
YARA-X cannot say which rule of a set is slow; this is the way round it.

The slice is the first --per-side malware samples and the first --per-side
goodware samples in sha256 order, of at most --max-size bytes, that the
store holds (a sample in both kinds of corpus is malware). The same corpora
give the same slice; its hash is printed, and --slice lists its files.

The prelude alone is timed the same way, as the baseline: what every scan
pays whatever the rule (its modules parse every file). A rule's "own" time
is its time minus the baseline's, file by file; "total" includes it. Each
file is scanned --reps times and its fastest scan kept. YARA-X's compiler
warnings on the rule (slow_pattern, potentially_slow_loop) are listed.

Each rule's time is recorded for the Library's time column
(cache/library/profile.json) unless --no-record. index.db is opened
read-only; samples are mapped read-only and scanned, nothing is executed.`,
		RunE: func(cmd *cobra.Command, args []string) error { return runRuleProfile(cmd, args, f) },
	}
	fl := c.Flags()
	fl.IntVar(&f.perSide, "per-side", ruleprof.DefaultPerSide, "malware files, and goodware files, in the slice")
	fl.Int64Var(&f.maxSize, "max-size", ruleprof.DefaultMaxSize, "the largest file the slice takes, in bytes")
	fl.IntVar(&f.reps, "reps", ruleprof.DefaultReps, "scans of each file per rule; the fastest is kept")
	fl.IntVar(&f.workers, "workers", ruleprof.DefaultWorkers, "rules timed at once (one thread each)")
	fl.DurationVar(&f.timeout, "timeout", ruleprof.DefaultTimeout, "per-scan YARA-X timeout")
	fl.BoolVar(&f.asJSON, "json", false, "print the report as JSON")
	fl.BoolVar(&f.progress, "progress", false, "print each rule to stderr as it is timed")
	fl.BoolVar(&f.noRecord, "no-record", false, "do not record the times for the Library")
	fl.BoolVar(&f.slice, "slice", false, "list the slice's files")
	return c
}

func runRuleProfile(cmd *cobra.Command, args []string, f ruleProfileFlags) error {
	ctx := cmd.Context()
	paths, err := config.Load()
	if err != nil {
		return err
	}
	if from, to, _, ok := index.PendingUpgrade(ctx, paths.Index); ok {
		return &usererr.Error{Msg: fmt.Sprintf("the index is schema %d and this staticbench reads %d: open the app once (or run any corpus command) to upgrade it, then profile again", from, to)}
	}
	db, err := index.OpenReadOnly(ctx, paths.Index)
	if err != nil {
		return err
	}
	defer func() { _ = db.Close() }()
	h := homeFor(paths, db, corpus.ReadStore(paths.Store))
	h.Timeout = f.timeout
	// Each timed scan runs in a scan worker, and is timed there.
	if wp := batchPool(cmd, readUI(paths), poolSize(f.workers, ruleprof.DefaultWorkers)); wp != nil {
		defer wp.Close()
		h.Files = wp
	}
	req := publish.ProfileRequest{PerSide: f.perSide, MaxSize: f.maxSize, Reps: f.reps, Workers: f.workers, NoRecord: f.noRecord}
	if len(args) > 0 {
		req.Rules = args
	}
	var send func(tea.Msg)
	if f.progress {
		errw := cmd.ErrOrStderr()
		send = func(m tea.Msg) {
			if p, ok := m.(ruleprof.Progress); ok {
				fmt.Fprintf(errw, "%d/%d %s\n", p.Done, p.Total, p.Rule)
			}
		}
	}
	rep, err := h.Profile(ctx, req, send)
	if rep == nil {
		return err
	}
	var perr error
	if f.asJSON {
		perr = writeJSON(cmd.OutOrStdout(), rep)
	} else {
		perr = printProfile(cmd.OutOrStdout(), rep, f, filepath.Join(paths.Cache, filepath.FromSlash(publish.ProfileFile)))
	}
	if err != nil {
		return err
	}
	return perr
}

func printProfile(w io.Writer, rep *ruleprof.Report, f ruleProfileFlags, cachePath string) error {
	var b strings.Builder
	if rep.RulesProfiling {
		fmt.Fprintf(&b, "YARA-X %s has rules-profiling, but each rule is still timed alone here\n", rep.YaraX)
	} else {
		fmt.Fprintf(&b, "YARA-X %s is built without rules-profiling: each rule is compiled alone with the prelude and timed\n", rep.YaraX)
	}
	mal, good, bytes := rep.Slice.Count()
	times := fmt.Sprintf("%d times, the fastest kept", rep.Reps)
	if rep.Reps == 1 {
		times = "once"
	}
	fmt.Fprintf(&b, "slice %.12s: %d malware + %d goodware files (%s), the first by sha256 of at most %s; each scanned %s\n",
		rep.SliceHash, mal, good, humanBytes(bytes), humanBytes(rep.Slice.MaxSize), times)
	if rep.Missing > 0 {
		fmt.Fprintf(&b, "  %d of them could not be mapped and were left out\n", rep.Missing)
	}
	if f.slice {
		for _, s := range rep.Slice.Samples {
			side := "good"
			if s.Mal {
				side = "mal "
			}
			fmt.Fprintf(&b, "  %s %s %10d %s\n", side, s.SHA256, s.Size, s.Format)
		}
	}
	fmt.Fprintf(&b, "baseline: the prelude alone takes %s over the slice (compile %s)\n\n", entry.ShortDur(rep.Baseline), entry.ShortDur(rep.BaselineCompile))
	tw := tabwriter.NewWriter(&b, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "rule\town\ttotal\tcompile\tmal\tgood\tslowest file (own)\t")
	for _, r := range rep.Rules {
		if r.Err != "" {
			continue
		}
		slow := "—"
		if r.Slowest != "" {
			slow = fmt.Sprintf("%.12s %s", r.Slowest, entry.ShortDur(r.SlowestTime))
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%d\t%d\t%s\t\n", r.Rule, entry.ShortDur(r.Own), entry.ShortDur(r.Total), entry.ShortDur(r.Compile), r.MatchedMal, r.MatchedGood, slow)
	}
	_ = tw.Flush()
	timed := 0
	for _, r := range rep.Rules {
		switch {
		case r.Err != "":
			fmt.Fprintf(&b, "  %s: not timed: %s\n", r.Rule, r.Err)
			continue
		case r.Timeouts > 0 || r.Errors > 0:
			fmt.Fprintf(&b, "  %s: %d timeouts, %d errors (a timed-out scan counts as the timeout)\n", r.Rule, r.Timeouts, r.Errors)
		}
		timed++
		for _, wn := range r.Warnings {
			fmt.Fprintf(&b, "  %s: %s\n", r.Rule, wn)
		}
	}
	fmt.Fprintf(&b, "%s timed in %s, %d workers", nOf(timed, "rule"), rep.Elapsed.Round(time.Millisecond), rep.Workers)
	switch {
	case rep.Cancelled:
		b.WriteString("; cancelled")
	case f.noRecord:
		b.WriteString("; not recorded (--no-record)")
	default:
		b.WriteString("; recorded for the Library (" + cachePath + ")")
	}
	b.WriteByte('\n')
	_, err := io.WriteString(w, b.String())
	return err
}
