package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"staticbench/internal/config"
	"staticbench/internal/engine/adapters"
	"staticbench/internal/evidence"
	"staticbench/internal/index"
	"staticbench/internal/index/pivotrow"
	"staticbench/internal/session"
	"staticbench/internal/triage"
	"staticbench/internal/tui/views"
)

// Evidence and prevalence lookups: the
// same engines, keys and index as the TUI, without it.

// kindNames maps --kind words to evidence kinds.
var kindNames = map[string]evidence.Kind{
	"yara": evidence.KindYaraRule, "yara_rule": evidence.KindYaraRule,
	"capa": evidence.KindCapaRule, "capa_rule": evidence.KindCapaRule,
	"feature": evidence.KindFeature, "features": evidence.KindFeature,
	"string": evidence.KindString, "strings": evidence.KindString,
	"region": evidence.KindRegion, "regions": evidence.KindRegion,
}

func parseKinds(s string) (map[evidence.Kind]bool, error) {
	out := map[evidence.Kind]bool{}
	for _, w := range strings.Split(s, ",") {
		w = strings.TrimSpace(strings.ToLower(w))
		if w == "" {
			continue
		}
		if w == "all" {
			for _, k := range kindNames {
				out[k] = true
			}
			continue
		}
		k, ok := kindNames[w]
		if !ok {
			return nil, fmt.Errorf("unknown kind %q (yara, capa, feature, string, region, all)", w)
		}
		out[k] = true
	}
	if len(out) == 0 {
		return nil, errors.New("no kinds selected")
	}
	return out, nil
}

func newEvidenceCmd() *cobra.Command {
	var (
		o      headlessOptions
		kinds  string
		asJSON bool
	)
	c := &cobra.Command{
		Use:   "evidence <file>",
		Short: "Run the engines on a file and print its evidence with corpus prevalence (read-only; never executed)",
		Long: `Evidence maps the file read-only and runs it as open and triage do
(one path, internal/triage): YARA-X with prod and the rule sets Settings
turned on, module features, and strings (flogg for every file, FLOSS for
x86/x64 PE, ELF and shellcode, native strings otherwise; the strings slot only runs when
strings are asked for). Rules and features get their corpus prevalence
from index.db, strings their chaff verdict. Results are cached per sample
under cache/, so a second run replays them.

--kind narrows the output: yara, capa, feature, string, region or all
(default yara,capa,feature,region; strings are many and never indexed).
--profile puts what is left through a filter profile: its filter decides
what is listed and its sort the order. With --json the output is one
document whose evidence records carry the same keys as the TUI; it is
the document staticbench triage prints, narrowed to the kinds.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			want, err := parseKinds(kinds)
			if err != nil {
				return err
			}
			h, err := openHeadless(cmd, o, want[evidence.KindString])
			if err != nil {
				return err
			}
			defer h.Close()
			// The strings slot and the code steps cost time and only
			// strings and regions come from them.
			opts := triage.Options{NoCode: !want[evidence.KindString] && !want[evidence.KindRegion]}
			if !want[evidence.KindString] {
				opts.Slots = func(slot string) bool { return !adapters.StringSlot(slot) }
			}
			rep, err := h.run(cmd, args[0], want, opts)
			if err != nil {
				return err
			}
			if asJSON {
				return writeJSON(cmd.OutOrStdout(), rep)
			}
			return printReport(cmd.OutOrStdout(), rep, 0)
		},
	}
	o.flags(c)
	c.Flags().StringVar(&kinds, "kind", "yara,capa,feature,region", "evidence kinds to print: yara, capa, feature, string, region, all")
	c.Flags().BoolVar(&asJSON, "json", false, "print JSON")
	return c
}

func oneLine(s string, n int) string {
	s = strings.ReplaceAll(s, "\n", `\n`)
	if len(s) > n {
		return s[:n] + "…"
	}
	return s
}

// indexedKey parses an evidence key and refuses kinds the index does not
// hold.
func indexedKey(s string) (evidence.Key, error) {
	k, err := evidence.ParseKey(s)
	if err != nil {
		return k, err
	}
	switch {
	case k.Kind == evidence.KindString:
		return k, errors.New("strings are not indexed, so they have no corpus prevalence (their prevalence is the chaff verdict)")
	case !session.Indexed(k.Kind):
		return k, fmt.Errorf("%s evidence is not indexed", k.Kind)
	}
	return k, nil
}

// prevalenceReport is staticbench prevalence --json.
type prevalenceReport struct {
	Key     string `json:"key"`
	Indexed bool   `json:"indexed"`
	evidence.Prevalence
	// GoodByOS is the goodware files per folder (--folders), GoodOSTotals
	// each folder's goodware; GoodOSNote says why there is no split.
	GoodByOS     []evidence.OSCount `json:"good_by_os,omitempty"`
	GoodOSTotals []evidence.OSCount `json:"good_os_totals,omitempty"`
	GoodOSNote   string             `json:"good_os_note,omitempty"`
}

func newPrevalenceCmd() *cobra.Command {
	var (
		asJSON   bool
		byFolder bool
	)
	c := &cobra.Command{
		Use:   "prevalence <key>",
		Short: "Print an evidence key's corpus prevalence",
		Long: `Prevalence looks one evidence key up in index.db, for example
'feature:pe.imphash=f34d5f2d4577ed6d9ceec516c1f5a744' or
'yara:prod/APT_Loader_XorStub': malware and goodware files,
the corpus totals, the index generation, and the
goodware files in each folder of the goodware corpus (the top-level
folders under its root, each out of the folder's own goodware), when
it has more than one. A rule
edited since its last reindex is marked stale (~). Strings are never
indexed.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			k, err := indexedKey(args[0])
			if err != nil {
				return err
			}
			key := k.String()
			ctx := cmd.Context()
			db, err := openReadOnly(ctx)
			if err != nil {
				if db != nil {
					_ = db.Close()
				}
				return err
			}
			defer func() { _ = db.Close() }()
			m, err := db.Prevalence(ctx, []string{key})
			if err != nil {
				return err
			}
			p, ok := m[key]
			rep := prevalenceReport{Key: key, Indexed: ok, Prevalence: p}
			// split: the goodware is in more than one folder. With one, or
			// none, the split says nothing: the JSON has it, the text not.
			split := false
			if ok && byFolder && p.GoodFiles > 0 {
				if rep.GoodOSTotals, err = db.GoodOSTotals(ctx); err != nil {
					return err
				}
				split = views.OSSplits(rep.GoodOSTotals)
				rep.GoodByOS, err = db.GoodByOS(ctx, key)
				switch {
				case errors.Is(err, index.ErrCommonFolders):
					rep.GoodOSNote = err.Error()
				case err != nil:
					return err
				}
			}
			if asJSON {
				return writeJSON(cmd.OutOrStdout(), rep)
			}
			w := cmd.OutOrStdout()
			fmt.Fprintln(w, key)
			if !ok {
				fmt.Fprintln(w, "  not in the index (no corpus sample carries it, or it was never analyzed)")
				return nil
			}
			counts, totals := views.FullPrevalence(&rep.Prevalence)
			fmt.Fprintf(w, "  %s%s  (generation %d)\n", counts, totals, p.Gen)
			if p.Stale {
				fmt.Fprintln(w, "  ~ rule changed since its last reindex (staticbench corpus reindex)")
			}
			if p.Common {
				fmt.Fprintf(w, "  + on more than %s samples: the counts stopped when it passed, and it is not pivoted\n", views.Commas(index.CommonCap))
			}
			if split && rep.GoodOSNote != "" {
				fmt.Fprintf(w, "  goodware by folder: %s\n", rep.GoodOSNote)
			}
			if split && len(rep.GoodByOS) > 0 {
				fmt.Fprintln(w, "  goodware by folder:")
				for _, c := range rep.GoodByOS {
					fmt.Fprintf(w, "    %-20s %s%s\n", views.OSLabel(c.OS), views.Commas(c.Files), osOf(rep.GoodOSTotals, c.OS))
				}
				if none := views.OSNone(rep.GoodByOS, rep.GoodOSTotals); len(none) > 0 {
					fmt.Fprintf(w, "    none in %s\n", strings.Join(none, ", "))
				}
			}
			return nil
		},
	}
	c.Flags().BoolVar(&asJSON, "json", false, "print JSON")
	c.Flags().BoolVar(&byFolder, "folders", true, "split the goodware files by the goodware corpus's folders (the folder totals take a scan of the goodware paths)")
	c.Flags().BoolVar(&byFolder, "os", true, "the old name of --folders")
	_ = c.Flags().MarkDeprecated("os", "use --folders")
	return c
}

func newPivotCmd() *cobra.Command {
	var (
		corpusName string
		asJSON     bool
		limit      int
		at         string
		within     time.Duration
	)
	c := &cobra.Command{
		Use:   "pivot <key> | --time <unix|RFC3339> [--within 24h]",
		Short: "List the corpus samples that carry an evidence key, or a time",
		Long: `Pivot lists every corpus sample sharing an evidence key: sha256, polarity, build time, size,
corpora and source path, in ingest order. --corpus limits it to one
corpus. Lists are cut at --limit (the total is still reported).

--time pivots on a time instead of a key: every sample with that exact
second in any of its timestamp fields (the PE header, the export and
resource tables, signatures, LNK and document times), or with --within,
any time that near it, nearest first. FIELD is the field that matched
and DELTA how far off it is. The time is unix seconds or RFC 3339; a
key of the form time:<unix> or time:<unix>±<seconds> is the same pivot.
A time that is not one (0, Delphi's 1992 constant, outside 1980-2099)
is refused, and a second on more than 1,000 samples is not listed.`,
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			var k evidence.Key
			tAt, tWin, timed := int64(0), int64(0), false
			switch {
			case at != "" && len(args) > 0:
				return errors.New("pivot takes a key or --time, not both")
			case at != "":
				if tAt, timed = evidence.ParseTime(at); !timed {
					return fmt.Errorf("--time %q is not unix seconds or an RFC 3339 time", at)
				}
				tWin = int64(within / time.Second)
			case len(args) == 0:
				return errors.New("pivot needs an evidence key or --time")
			default:
				if tAt, tWin, timed = index.ParseTimeTerm(args[0]); !timed {
					var err error
					if k, err = indexedKey(args[0]); err != nil {
						return err
					}
				}
			}
			if within != 0 && (at == "" || within < time.Second) {
				return errors.New("--within goes with --time and is at least 1s")
			}
			ctx := cmd.Context()
			_, db, err := openHome(ctx)
			if err != nil {
				if db != nil {
					_ = db.Close()
				}
				return err
			}
			defer func() { _ = db.Close() }()
			var res index.PivotResult
			if timed {
				res, err = db.PivotTime(ctx, tAt, tWin, index.PivotOptions{Corpus: corpusName, Limit: limit})
			} else {
				res, err = db.Pivot(ctx, k.String(), index.PivotOptions{Corpus: corpusName, Limit: limit})
			}
			if err != nil {
				return err
			}
			if asJSON {
				return writeJSON(cmd.OutOrStdout(), res)
			}
			return printPivot(cmd.OutOrStdout(), res, corpusName)
		},
	}
	c.Flags().StringVar(&corpusName, "corpus", "", "only samples in this corpus (default: every corpus)")
	c.Flags().BoolVar(&asJSON, "json", false, "print JSON")
	c.Flags().IntVar(&limit, "limit", index.DefaultPivotLimit, "most samples to list")
	c.Flags().StringVar(&at, "time", "", "pivot on a time (unix seconds or RFC 3339) in any timestamp field")
	c.Flags().DurationVar(&within, "within", 0, "with --time: any time this near it, either side (24h)")
	return c
}

// printTimePivot prints a time pivot: the rows nearest first, each with
// the field that matched, its time and how far off it is.
func printTimePivot(w io.Writer, res index.PivotResult, scope string) error {
	at, window, _ := index.ParseTimeTerm(res.Key)
	what := fmt.Sprintf("%s (%d)", evidence.Stamp(at), at)
	if window > 0 {
		what += " " + pivotrow.WindowText(window)
	}
	if res.Common {
		_, err := fmt.Fprintf(w, "%s: too common: %s samples carry this exact second (a compiler's or packer's constant, not a build time)\n",
			what, views.Commas(res.Total))
		return err
	}
	fmt.Fprintf(w, "%s: %d samples in %s", what, res.Total, scope)
	if res.Truncated() {
		fmt.Fprintf(w, " (nearest %d)", len(res.Rows))
	}
	fmt.Fprintln(w)
	if res.Skipped > 0 {
		fmt.Fprintf(w, "left out: %d second(s) in the window on more than %s samples each (constants, not build times)\n",
			res.Skipped, views.Commas(index.CommonTime))
	}
	if len(res.Rows) == 0 {
		return nil
	}
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "SHA256\tPOL\tFIELD\tTIME\tDELTA\tSIZE\tCORPORA\tSOURCE")
	for _, r := range res.Rows {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%d\t%s\t%s\n", r.SHA256, r.Polarity(), r.Field, evidence.Stamp(r.At),
			pivotrow.DeltaText(r.Delta), r.Size, strings.Join(r.Corpora, ","), r.Source)
	}
	return tw.Flush()
}

func printPivot(w io.Writer, res index.PivotResult, corpusName string) error {
	scope := "every corpus"
	if corpusName != "" {
		scope = "corpus " + corpusName
	}
	if res.Time {
		return printTimePivot(w, res, scope)
	}
	if res.Common {
		_, err := fmt.Fprintf(w, "%s: on more than %s samples; too common to list (staticbench prevalence shows its counts)\n",
			res.Key, views.Commas(index.CommonCap))
		return err
	}
	fmt.Fprintf(w, "%s: %d samples in %s", res.Key, res.Total, scope)
	if res.Truncated() {
		fmt.Fprintf(w, " (first %d)", len(res.Rows))
	}
	fmt.Fprintln(w)
	if len(res.Rows) == 0 {
		return nil
	}
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "SHA256\tPOL\tBUILT\tSIZE\tCORPORA\tSOURCE")
	for _, r := range res.Rows {
		seen := "-"
		if r.Built > 0 {
			seen = index.BuiltText(r.Built)
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%d\t%s\t%s\n", r.SHA256, r.Polarity(), seen, r.Size, strings.Join(r.Corpora, ","), r.Source)
	}
	return tw.Flush()
}

// osOf is " of N" for folder os's goodware total, "" when not known.
func osOf(totals []evidence.OSCount, os string) string {
	if t := views.OSTotal(totals, os); t > 0 {
		return " of " + views.Commas(t)
	}
	return ""
}

// openReadOnly opens the home's index for a command that only reads it
// (prevalence), read-only. An index that needs an upgrade
// is opened as openHome opens it, which upgrades it first.
func openReadOnly(ctx context.Context) (*index.DB, error) {
	paths, err := config.Load()
	if err != nil {
		return nil, err
	}
	if _, _, _, ok := index.PendingUpgrade(ctx, paths.Index); ok {
		_, db, err := openHome(ctx)
		return db, err
	}
	if _, err := os.Stat(paths.Index); err != nil {
		_, db, err := openHome(ctx) // no index yet: made as before
		return db, err
	}
	return index.OpenReadOnly(ctx, paths.Index)
}
