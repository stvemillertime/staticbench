package main

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"text/tabwriter"

	"github.com/spf13/cobra"

	"staticbench/internal/buffer"
	"staticbench/internal/cases"
	"staticbench/internal/chaff"
	"staticbench/internal/config"
	"staticbench/internal/deadline"
	"staticbench/internal/engine/adapters"
	"staticbench/internal/evidence"
	"staticbench/internal/fsutil"
	"staticbench/internal/profile"
	"staticbench/internal/triage"
	"staticbench/internal/tui/views"
	"staticbench/internal/worker"
)

// Headless triage. triage and
// evidence are two printings of one run (internal/triage): the engine
// pool is the one open builds (buildEngines), so the rule sets scanned,
// the result cache and the index are the TUI's.

// headlessOptions are the flags triage and evidence share.
type headlessOptions struct {
	profile string
	noCache bool
	noChaff bool
	floss   adapters.FLOSSOptions
}

func (o *headlessOptions) flags(c *cobra.Command) {
	c.Flags().StringVar(&o.profile, "profile", "", "filter profile the evidence goes through: a built-in ("+strings.Join(builtinProfiles(), ", ")+") or a file in profiles/ (default: no filter)")
	c.Flags().BoolVar(&o.noCache, "no-cache", false, "do not read or write the per-sample result cache")
	flossFlags(c, &o.floss)
}

func builtinProfiles() []string {
	var out []string
	for _, p := range profile.Builtins() {
		out = append(out, p.ID)
	}
	return out
}

// headless is an open home without the screen: the engine pool, the
// chaff filter, the filter profile and the cases (for a profile's
// "carted").
type headless struct {
	pool   *enginePool
	chaff  *chaff.Filter
	runner *triage.Runner
	lens   *profile.Lens // nil: no --profile
	cases  *cases.Store
	eng    triage.Engines
	ui     config.UI
	// workers is a batch's scan workers (batch); nil: in this process.
	workers *worker.Pool
}

// openHeadless opens what a run needs. withChaff is false when no string
// will be printed.
func openHeadless(cmd *cobra.Command, o headlessOptions, withChaff bool) (*headless, error) {
	var lens *profile.Lens
	paths, err := config.Load()
	if err != nil {
		return nil, err
	}
	if o.profile != "" {
		set := profile.LoadDir(paths.Profiles)
		p, ok := set.Get(o.profile)
		if !ok {
			var ids []string
			for _, q := range set.List() {
				ids = append(ids, q.ID)
			}
			for _, problem := range set.Problems {
				fmt.Fprintln(cmd.ErrOrStderr(), "warning:", problem)
			}
			return nil, fmt.Errorf("no profile %q (there are: %s)", o.profile, strings.Join(ids, ", "))
		}
		if lens, err = profile.NewLens(p, nil); err != nil {
			return nil, fmt.Errorf("profile %s: %w", o.profile, err)
		}
	}
	// A headless run says its warnings on stderr, where they are read,
	// and in the ledger, as the TUI does.
	notes := startNotes{echo: cmd.ErrOrStderr()}
	var ui config.UI
	if ui, err = config.ReadUI(paths.UIPath()); err != nil {
		notes.warn("settings", fmt.Sprintf("ui.toml was not read, so the defaults are in use: %v", err))
	}
	pool, err := buildEngines(cmd, o.floss, ui, notes.warn)
	if err != nil {
		return nil, err
	}
	h := &headless{pool: pool, lens: lens, cases: cases.Open(paths.Cases)}
	eng := triage.Engines{Router: pool.eng.Router, Cache: pool.eng.Cache, Lookup: pool.eng.Lookup, Timeout: ui.SampleTimeout(), Modules: pool.modules}
	// FLOSS has minutes where the sample's deadline is one: its run is
	// cut at its own limit, not at the sample's.
	eng.EngineTimeout = flossTimeout(cmd, o.floss, ui.FLOSS)
	if o.noCache {
		eng.Cache = nil
	}
	if withChaff && !o.noChaff {
		if h.chaff = openChaff(notes.warn); h.chaff != nil {
			eng.Scorer = h.chaff
		}
	}
	eng.Startup = notes.list
	h.eng, h.ui = eng, ui
	h.runner = triage.New(cmd.Context(), eng)
	return h, nil
}

// batch makes h's runs a batch's (the queue): the YARA-X engines run in
// scan workers, size at once, so a file that crashes or hangs one is
// that file's failure. Nothing changes with [limits]
// in_process.
func (h *headless) batch(cmd *cobra.Command, size int) {
	wp := workerPool(h.ui, size)
	if wp == nil {
		return
	}
	h.runner.Close()
	eng := h.eng
	eng.Router = eng.Router.Map(wp.Engine)
	h.runner, h.workers = triage.New(cmd.Context(), eng), wp
}

func (h *headless) Close() {
	h.runner.Close()
	if h.chaff != nil {
		_ = h.chaff.Close()
	}
	if h.workers != nil {
		h.workers.Close()
	}
	h.pool.close()
}

// run maps path read-only, runs it and returns its report through the
// profile and kinds (nil: every kind).
func (h *headless) run(cmd *cobra.Command, path string, kinds map[evidence.Kind]bool, opts triage.Options) (triage.Report, error) {
	buf, err := buffer.Open(path)
	if err != nil {
		return triage.Report{}, err
	}
	defer func() { _ = buf.Close() }()
	res, err := h.runner.Run(cmd.Context(), buf, path, opts)
	switch {
	case err != nil && res != nil && errors.Is(err, deadline.ErrSample):
		// Over its deadline: what finished is reported, and the report's
		// steps say what was stopped.
		fmt.Fprintf(cmd.ErrOrStderr(), "warning: %s: %v; the report has what finished\n", path, err)
	case err != nil:
		return triage.Report{}, err
	}
	v := triage.View{Kinds: kinds, Lens: h.lens}
	if h.lens != nil {
		v.Env = &profile.Env{Buffer: buf.ID}
		// The profile's "carted" reads the sample's case, as in the TUI.
		if c, err := h.cases.Load(buf.ID); err != nil {
			fmt.Fprintf(cmd.ErrOrStderr(), "warning: case not read, nothing counts as carted: %v\n", err)
		} else if c != nil {
			v.Env.Carted = c.Carted
		}
	}
	return res.Report(v), nil
}

func newTriageCmd() *cobra.Command {
	var (
		o      headlessOptions
		asJSON bool
		outDir string
	)
	c := &cobra.Command{
		Use:   "triage <file|dir>",
		Short: "Triage a file or a folder without the TUI: every engine's evidence with prevalence (read-only; never executed)",
		Long: `Triage does what open does to a file, without the screen: it maps the
file read-only and runs the same engines through the same result cache
(YARA-X with prod and the rule sets Settings turned on, module features,
strings, capa when enabled), the code steps that end in evidence (data
tables, crypto constants, stack strings), corpus prevalence from index.db
and the chaff verdict of each string. What it prints is what the TUI
holds for the file: the same evidence keys, prevalence and gaps.

--profile puts the evidence through a filter profile: its filter decides
what is listed, its sort the order, and "hidden" says how many records it
left out. With no profile everything is listed.

With --json a file is one JSON document: sample (the sha256), md5, sha1,
tlsh, size, format, engines (each slot with its gaps or its error) and
evidence (each record with its prevalence; a string with its chaff
verdict). A folder is walked (every regular file under it, in name
order) and prints one document per line. --out DIR writes
DIR/<sha256>.json for each file instead and prints one line per file.

A file that cannot be read is reported and the walk goes on; the exit
code is 1 when any file failed.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runTriage(cmd, args[0], o, asJSON, outDir)
		},
	}
	o.flags(c)
	c.Flags().BoolVar(&o.noChaff, "no-chaff", false, "do not load the goodware chaff filter (strings get no verdict)")
	c.Flags().BoolVar(&asJSON, "json", false, "print JSON")
	c.Flags().StringVar(&outDir, "out", "", "write each file's JSON document to this folder as <sha256>.json")
	return c
}

// triageFiles are the files of a triage argument: the file itself, or
// every regular file under a folder in name order (links are not
// followed).
func triageFiles(arg string) (files []string, isDir bool, err error) {
	fi, err := os.Stat(arg)
	if err != nil {
		return nil, false, err
	}
	if !fi.IsDir() {
		return []string{arg}, false, nil
	}
	err = filepath.WalkDir(arg, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.Type().IsRegular() {
			files = append(files, p)
		}
		return nil
	})
	sort.Strings(files)
	return files, true, err
}

func runTriage(cmd *cobra.Command, arg string, o headlessOptions, asJSON bool, outDir string) error {
	files, isDir, err := triageFiles(arg)
	if err != nil {
		return err
	}
	if len(files) == 0 {
		return fmt.Errorf("%s: no files", arg)
	}
	h, err := openHeadless(cmd, o, true)
	if err != nil {
		return err
	}
	defer h.Close()
	if outDir != "" {
		if err := os.MkdirAll(outDir, 0o700); err != nil {
			return err
		}
	}
	w := cmd.OutOrStdout()
	failed := 0
	for i, path := range files {
		rep, err := h.run(cmd, path, nil, triage.Options{})
		if cmd.Context().Err() != nil {
			return cmd.Context().Err()
		}
		if err != nil {
			failed++
			fmt.Fprintf(cmd.ErrOrStderr(), "staticbench: %s: %v\n", path, err)
			continue
		}
		switch {
		case outDir != "":
			dst := filepath.Join(outDir, rep.Sample.String()+".json")
			if err := writeReportFile(dst, rep); err != nil {
				return err
			}
			fmt.Fprintf(w, "%s  %d evidence  %s\n", dst, len(rep.Evidence), path)
		case asJSON && isDir:
			if err := writeJSONLine(w, rep); err != nil { // one document per line
				return err
			}
		case asJSON:
			if err := writeJSON(w, rep); err != nil {
				return err
			}
		default:
			if i > 0 {
				fmt.Fprintln(w)
			}
			if err := printReport(w, rep, textStrings); err != nil {
				return err
			}
		}
	}
	if failed > 0 {
		return fmt.Errorf("%d of %d files failed", failed, len(files))
	}
	return nil
}

// writeReportFile writes rep to dst through a temporary file, so a
// report is whole or absent.
func writeReportFile(dst string, rep triage.Report) error {
	return fsutil.WriteAtomicFunc(dst, 0o600, func(w io.Writer) error { return writeJSON(w, rep) })
}

// textStrings is how many strings the text output of triage lists; the
// JSON has them all.
const textStrings = 40

// printReport is the text form: the sample, its engine slots and one row
// per record. At most maxStrings strings are listed (0: all).
func printReport(w io.Writer, rep triage.Report, maxStrings int) error {
	fmt.Fprintf(w, "%s  %s  %s\n", rep.Sample, rep.Format.Format, rep.Path)
	if rep.MD5 != "" {
		fmt.Fprintf(w, "  size %s  md5 %s  sha1 %s\n", views.Commas(int(rep.Size)), rep.MD5, rep.SHA1)
	}
	if rep.TLSH != "" {
		fmt.Fprintf(w, "  tlsh %s\n", rep.TLSH)
	}
	if rep.Profile != "" {
		fmt.Fprintf(w, "  profile %s: %d listed, %d hidden\n", rep.Profile, len(rep.Evidence), rep.Hidden)
	}
	printStatus(w, rep.Steps, rep.Strings)
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "KIND\tPREVALENCE\tSPANS\tTAGS\tKEY")
	strs, cut := 0, 0
	for _, e := range rep.Evidence {
		if e.Kind == evidence.KindString {
			if strs++; maxStrings > 0 && strs > maxStrings {
				cut++
				continue
			}
		}
		badge := ""
		switch {
		case e.Prevalence != nil:
			b, _, stale := views.Badge(e.Prevalence)
			if stale {
				b = "~" + b
			}
			badge = b
		case e.Chaff != nil:
			badge = e.Chaff.Text
		}
		n := len(e.Spans)
		for _, c := range e.Children {
			n += len(c.Spans)
		}
		key := e.Key
		if e.Kind == evidence.KindString || e.Kind == evidence.KindRegion {
			key += "  " + e.Value // the key is a hash: the string, the section or constant's name
		}
		if at, ok := e.TimeText(); ok {
			key += "  " + at // the key has only the month: the time in full
		}
		fmt.Fprintf(tw, "%s\t%s\t%d\t%s\t%s\n", e.Kind, badge, n, stringTags(e.Kind, e.Meta, e.Children), oneLine(key, 120))
	}
	if err := tw.Flush(); err != nil {
		return err
	}
	if cut > 0 {
		fmt.Fprintf(w, "… %d more strings (--json lists them all, a --profile narrows them)\n", cut)
	}
	return nil
}

// stringTags is a string's TAGS column: FLOSS's tags of it and of its
// occurrences ("#winapi #common"), "—" when FLOSS tagged nothing, ""
// for evidence that is no string. The tags are FLOSS's sanitised words
// (adapters.FLOSSTags): nothing of the sample's.
func stringTags(k evidence.Kind, meta map[string]string, kids []evidence.Evidence) string {
	if k != evidence.KindString {
		return ""
	}
	var out []string
	add := func(v string) {
		for w := range strings.FieldsSeq(v) {
			if !slices.Contains(out, w) {
				out = append(out, w)
			}
		}
	}
	add(meta["tags"])
	for _, c := range kids {
		add(c.Meta["tags"])
	}
	if len(out) == 0 {
		return "—"
	}
	return strings.Join(out, " ")
}
