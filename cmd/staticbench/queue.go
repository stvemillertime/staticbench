package main

import (
	"fmt"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"staticbench/internal/queue"
	"staticbench/internal/queue/qrow"
	"staticbench/internal/triage"
	"staticbench/internal/tui/views"
)

// staticbench queue is the Queue page without the screen:
// the same walk and the same rows, printed as they finish.

func newQueueCmd() *cobra.Command {
	var (
		o       headlessOptions
		asJSON  bool
		workers int
		max     int
	)
	c := &cobra.Command{
		Use:   "queue <folder>",
		Short: "Triage every file of a folder, a few at a time: format, top prod hits, rarest evidence, new or known (read-only; never executed)",
		Long: `Queue walks a folder (in name order, into its subfolders) and triages
each file as the Queue page of the TUI does, which is what triage does
to it: mapped read-only and run through the engines open uses (YARA-X
with prod and the rule sets Settings turned on, module features,
strings, capa when enabled, the engine plugins switched on) with the
per-sample result cache, the code steps, prevalence and the chaff
filter. Each file is then one row: its format, the prod rules it
matches (the most specific first: fewest goodware, then fewest malware
files), its rarest evidence (of its indexed keys no goodware file has,
the one on the fewest other malware files) and whether index.db already
has its bytes (new, or the side and corpora that hold it).

Nothing is written but the result cache: no file is ingested, added to a
corpus, flagged or stored. A link is never followed; an empty file, a
file over 256 MB, a named pipe, a socket or a device is listed with the
reason and never opened.

With --json each row is one JSON object per line, as it finishes.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runQueue(cmd, args[0], o, asJSON, queue.Options{Workers: workers, MaxFiles: max})
		},
	}
	c.Flags().BoolVar(&o.noCache, "no-cache", false, "do not read or write the per-sample result cache")
	flossFlags(c, &o.floss)
	c.Flags().BoolVar(&o.noChaff, "no-chaff", false, "do not load the goodware chaff filter (no kept-strings count)")
	c.Flags().BoolVar(&asJSON, "json", false, "print one JSON object per file")
	c.Flags().IntVar(&workers, "workers", 0, fmt.Sprintf("files triaged at once (default %d: half the CPUs, at most 6)", queue.DefaultWorkers()))
	c.Flags().IntVar(&max, "max", queue.DefaultMaxFiles, "most files listed; the walk stops there")
	return c
}

// queueTriage is a queue run's triage: the whole of it, as triage and
// open run it (on 200 real files the strings slot, the chaff verdicts and
// the code steps cost 0.7 s more than the rules and features alone).
func queueTriage() triage.Options {
	return triage.Options{}
}

func runQueue(cmd *cobra.Command, dir string, o headlessOptions, asJSON bool, opt queue.Options) error {
	root, err := queue.Root(dir)
	if err != nil {
		return err
	}
	h, err := openHeadless(cmd, o, true)
	if err != nil {
		return err
	}
	defer h.Close()
	h.batch(cmd, poolSize(opt.Workers, queue.DefaultWorkers()))
	var idx queue.Index
	if db, ok := lookupDB(h.pool.eng); ok && db != nil {
		idx = db
	}
	opt.Triage, opt.Chaff = queueTriage(), h.chaff != nil
	w := cmd.OutOrStdout()
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	if !asJSON {
		fmt.Fprintln(tw, "KNOWN\tFORMAT\tSIZE\tPROD HITS\tRAREST\tKEPT\tFILE")
	}
	start := time.Now()
	var last queue.Batch
	counts := map[qrow.State]int{}
	var werr error
	err = queue.Run(cmd.Context(), h.runner, idx, root, opt, func(b queue.Batch) {
		last = b
		for i := range b.Rows {
			r := &b.Rows[i]
			counts[r.State]++
			if werr != nil {
				continue
			}
			if asJSON {
				werr = writeJSONLine(w, queueJSON(r))
				continue
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n", r.KnownText(), queueFormat(r), queueSize(r), queueHits(r), queueRare(r), queueKept(r), queueName(r))
		}
		if !asJSON {
			werr = tw.Flush()
		}
	})
	if err != nil {
		return err
	}
	if werr != nil {
		return werr
	}
	sum := fmt.Sprintf("%d files in %s: %d triaged, %d skipped, %d failed", last.Sent, time.Since(start).Round(time.Millisecond),
		counts[qrow.Done], counts[qrow.Skipped], counts[qrow.Failed])
	if last.Truncated {
		sum += fmt.Sprintf(" (stopped at %d: --max lists more)", last.Sent)
	}
	fmt.Fprintln(cmd.ErrOrStderr(), sum)
	return nil
}

// queueRow is a row as --json prints it.
type queueRow struct {
	Path     string     `json:"path"`
	State    string     `json:"state"`
	Reason   string     `json:"reason,omitempty"`
	Size     int64      `json:"size"`
	SHA256   string     `json:"sha256,omitempty"`
	Format   string     `json:"format,omitempty"`
	Hits     []qrow.Hit `json:"prod_hits,omitempty"`
	HitCount int        `json:"prod_hit_count"`
	Kept     *int       `json:"kept_strings,omitempty"`
	Rare     *qrow.Rare `json:"rarest,omitempty"`
	Known    string     `json:"known"`
	Corpora  []string   `json:"corpora,omitempty"`
	TookMS   float64    `json:"took_ms,omitempty"`
}

func queueJSON(r *qrow.Row) queueRow {
	q := queueRow{Path: r.Path, State: r.State.String(), Reason: r.Reason, Size: r.Size, Hits: r.Hits, HitCount: r.HitCount,
		Rare: r.Rare, Known: r.KnownText(), Corpora: r.Corpora, TookMS: float64(r.Took.Microseconds()) / 1000}
	if r.State == qrow.Done {
		q.SHA256, q.Format = r.SHA256.String(), r.Format.Format
		if r.Kept >= 0 {
			k := r.Kept
			q.Kept = &k
		}
	}
	return q
}

func queueFormat(r *qrow.Row) string {
	if r.State != qrow.Done {
		if r.Mode != "" {
			return r.Mode
		}
		return "—"
	}
	return views.FormatName(r.Format)
}

func queueSize(r *qrow.Row) string {
	if r.State == qrow.Failed && r.Size == 0 {
		return "—"
	}
	return views.HumanSize(r.Size)
}

func queueHits(r *qrow.Row) string {
	if r.State != qrow.Done {
		return r.Reason
	}
	if r.HitCount == 0 {
		return "—"
	}
	names := make([]string, len(r.Hits))
	for i, h := range r.Hits {
		names[i] = h.Rule
	}
	s := strings.Join(names, ",")
	if n := r.HitCount - len(r.Hits); n > 0 {
		s += fmt.Sprintf(" +%d", n)
	}
	return oneLine(s, 60)
}

func queueRare(r *qrow.Row) string {
	if r.Rare == nil {
		return "—"
	}
	b, _, stale := views.Badge(&r.Rare.Prev)
	if stale {
		b = "~" + b
	}
	return b + " " + oneLine(r.Rare.Label, 60)
}

func queueKept(r *qrow.Row) string {
	if r.State != qrow.Done || r.Kept < 0 {
		return "—"
	}
	return views.Commas(r.Kept)
}

func queueName(r *qrow.Row) string { return r.Rel }
