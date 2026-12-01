// Package publish promotes draft rules to the prod rule set and back.
//
// Promote re-runs the draft's unit tests and goals over the current
// sample, its references and both corpora, and refuses anything but a
// pass. It then writes the rule, its <rule>.test.toml and its A/B
// <rule>.history.toml into rulesets/prod (a git repo), checks the prod
// set still compiles, commits exactly those files with a message naming
// the rule, its version, the test's metrics, the case and the A/B
// decisions, removes the draft, and indexes the rule across the corpora
// so its prevalence shows everywhere. The gating test's hits are posted
// directly when nothing they depend on changed since it started;
// otherwise the rule is scanned again on its own.
//
// Unpublish moves a published rule back to drafts with a commit and drops
// it from the index (its postings, its prevalence and any labels it set);
// its history stays in git.
//
// Everything here does I/O; call it off the UI goroutine.
package publish

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"

	"staticbench/internal/abdiff"
	"staticbench/internal/analyze"
	"staticbench/internal/corpus"
	"staticbench/internal/engine"
	"staticbench/internal/fsutil"
	"staticbench/internal/index"
	"staticbench/internal/rulesets"
	"staticbench/internal/ruletest"
	"staticbench/internal/scan"
	"staticbench/internal/wizard"
)

// Home is a staticbench home's rule sets, index and store.
type Home struct {
	Rulesets string // <home>/rulesets
	Compiled string // the compiled-rules cache (config.Paths.Compiled)
	Cache    string // <home>/cache: the library's test status lives under it
	DB       *index.DB
	Store    *corpus.Store
	// RuleSets is the process's rule sets (the TUI's engines, so a
	// published rule decorates files at once). Nil: a private one is
	// opened for each call and closed after.
	RuleSets *engine.RuleSets
	Workers  int
	Timeout  time.Duration
	Now      func() time.Time
	// Files scans the corpora's files in the scan worker (rule tests,
	// rule profiles; internal/worker): nil scans in this process.
	Files rulesets.FileScanner
}

func (h *Home) now() time.Time {
	if h.Now != nil {
		return h.Now()
	}
	return time.Now()
}

func (h *Home) prodDir() string   { return filepath.Join(h.Rulesets, rulesets.ProdName) }
func (h *Home) draftsDir() string { return filepath.Join(h.Rulesets, rulesets.DraftsName) }

// ruleSets is h.RuleSets, or a private set closed by the returned func.
func (h *Home) ruleSets() (*engine.RuleSets, func()) {
	if h.RuleSets != nil {
		return h.RuleSets, func() {}
	}
	rs := engine.NewRuleSets(h.Rulesets, h.Compiled, h.Workers, h.Timeout)
	return rs, rs.Close
}

// Stage is where a promotion is.
type Stage string

const (
	StageRead   Stage = "read"
	StageTest   Stage = "test" // unit tests and goals over the corpora
	StageWrite  Stage = "write"
	StageCommit Stage = "commit"
	StageIndex  Stage = "index"
	StageDone   Stage = "done"
)

// Request is one promotion.
type Request struct {
	ID   uint64 // names the run in its messages (0: assigned)
	Rule string // the draft's rule name
	// Sample is the open sample the rule was written from (the wizard's):
	// it must match, as in the wizard's test. Nil in the CLI, where the
	// references stand for it.
	Sample *ruletest.Sample
	// NoIndex leaves indexing to `corpus reindex`.
	NoIndex bool
	// ForceRescan ignores the gating test's hits and scans the rule again
	// when indexing (tests and benchmarks of the fallback path).
	ForceRescan bool
	// KeepVersion republishes over the published rule under its version
	// number (the Library's "update this version"): the
	// text changes, the number does not. The test gates it as any
	// promotion.
	KeepVersion bool
}

// Reuse says whether the gating test's hits were posted directly.
type Reuse struct {
	Reused bool   `json:"reused"`
	Why    string `json:"why"`
}

// Result is a promotion's outcome.
type Result struct {
	Rule     string `json:"rule"`
	Version  int    `json:"version"`
	Case     string `json:"case,omitempty"`
	Draft    string `json:"draft"` // the draft file, relative to drafts
	Prod     string `json:"prod"`  // the rule file, relative to prod
	Replaced bool   `json:"replaced"`
	// Updated: the published rule was replaced under its own version
	// number (Request.KeepVersion).
	Updated bool `json:"updated,omitempty"`
	// Test is the gating test; Blocked lists why the rule was not
	// promoted (empty when it was).
	Test      *ruletest.Report        `json:"test,omitempty"`
	Verdict   ruletest.Verdict        `json:"verdict"`
	Blocked   []string                `json:"blocked,omitempty"`
	Published bool                    `json:"published"`
	Commit    string                  `json:"commit,omitempty"`
	Message   string                  `json:"message,omitempty"`
	Files     []string                `json:"files,omitempty"` // committed, relative to prod
	History   int                     `json:"history"`         // A/B decisions carried into prod
	Reuse     Reuse                   `json:"reuse"`
	Index     *analyze.RuleIndexStats `json:"index,omitempty"`
	IndexErr  string                  `json:"index_error,omitempty"`
	Elapsed   time.Duration           `json:"elapsed_ns"`
}

// Progress is published while a promotion runs: the stage, the gating
// test's snapshot during StageTest, the index scan's progress during
// StageIndex.
type Progress struct {
	ID    uint64
	Stage Stage
	Test  *ruletest.Report
	Scan  *scan.Progress
	Note  string
}

// Done is published once at the end.
type Done struct {
	ID     uint64
	Result *Result
	Err    error
}

// NewID is a fresh run id (shared with ruletest's, so the TUI can tell a
// promotion's messages from a test's).
func NewID() uint64 { return ruletest.NewID() }

// ErrBlocked: the gating test did not pass; Result.Blocked says why.
var ErrBlocked = errors.New("publish: promotion blocked")

// draftFile is a rule file the wizard wrote: one rule, with its test and
// history beside it.
type draftFile struct {
	set     string
	rel     string // in the set
	path    string // absolute
	raw     string
	test    string // absolute paths of the companions (may not exist)
	history string
}

// findSingle finds rule in set and checks its file holds only that rule
// (the wizard writes one rule per file; publish moves whole files).
func findSingle(rulesetsDir, set, rule string) (draftFile, error) {
	src, err := rulesets.FindRule(rulesetsDir, set, rule)
	if err != nil {
		return draftFile{}, err
	}
	d := draftFile{set: set, rel: src.File, path: filepath.Join(rulesetsDir, set, filepath.FromSlash(src.File))}
	b, err := os.ReadFile(d.path) //nolint:gosec // a rule file of the home's set
	if err != nil {
		return d, err
	}
	d.raw = string(b)
	names, err := rulesets.RuleNames(d.raw)
	if err != nil {
		return d, fmt.Errorf("%s/%s: %w", set, d.rel, err)
	}
	if len(names) != 1 {
		return d, fmt.Errorf("%s/%s holds %d rules: publishing moves one rule per file (split it first)", set, d.rel, len(names))
	}
	d.test = ruletest.TestPath(d.path, rule)
	d.history = abdiff.HistoryPath(d.path, rule)
	return d, nil
}

var (
	reMetaStatus   = regexp.MustCompile(`(?m)^(\s*status\s*=\s*)"[^"\n]*"`)
	reMetaVersion  = regexp.MustCompile(`(?m)^(\s*version\s*=\s*)(-?\d+)`)
	reMetaModified = regexp.MustCompile(`(?m)^(\s*modified\s*=\s*)"[^"\n]*"`)
	reMetaString   = func(key string) *regexp.Regexp {
		return regexp.MustCompile(`(?m)^\s*` + regexp.QuoteMeta(key) + `\s*=\s*"([^"\n]*)"`)
	}
	reBodyStart = regexp.MustCompile(`(?m)^\s*(strings|condition)\s*:`)
)

// metaPart is the part of a one-rule file before its strings or
// condition section: where its meta lives.
func metaPart(raw string) int {
	if loc := reBodyStart.FindStringIndex(raw); loc != nil {
		return loc[0]
	}
	return len(raw)
}

// setMeta rewrites the status, and optionally version and modified, of a
// one-rule file's meta. Fields the rule does not have are not added.
func setMeta(raw, status string, version int, modified string) string {
	end := metaPart(raw)
	head, tail := raw[:end], raw[end:]
	head = reMetaStatus.ReplaceAllString(head, `${1}"`+status+`"`)
	if version > 0 {
		head = reMetaVersion.ReplaceAllString(head, "${1}"+strconv.Itoa(version))
	}
	if modified != "" {
		head = reMetaModified.ReplaceAllString(head, `${1}"`+modified+`"`)
	}
	return head + tail
}

// metaVersion reads a one-rule file's meta version (0 when absent).
func metaVersion(raw string) int {
	m := reMetaVersion.FindStringSubmatch(raw[:metaPart(raw)])
	if m == nil {
		return 0
	}
	v, _ := strconv.Atoi(m[2])
	return v
}

// metaString reads a string meta field of a one-rule file.
func metaString(raw, key string) string {
	m := reMetaString(key).FindStringSubmatch(raw[:metaPart(raw)])
	if m == nil {
		return ""
	}
	return m[1]
}

const (
	draftHeader     = "// Saved by the staticbench rule wizard."
	publishedHeader = "// Published by staticbench (rule wizard)."
)

// Promote publishes a draft. A blocked promotion returns ErrBlocked with
// the result saying why; publish (may be nil) gets Progress and one Done.
func (h *Home) Promote(ctx context.Context, req Request, publish func(tea.Msg)) (*Result, error) {
	if publish == nil {
		publish = func(tea.Msg) {}
	}
	if req.ID == 0 {
		req.ID = NewID()
	}
	start := h.now()
	res := &Result{Rule: req.Rule}
	finish := func(err error) (*Result, error) {
		res.Elapsed = h.now().Sub(start)
		publish(Done{ID: req.ID, Result: res, Err: err})
		return res, err
	}
	stage := func(s Stage, note string) { publish(Progress{ID: req.ID, Stage: s, Note: note}) }
	stage(StageRead, "")
	if msg := wizard.CheckName(req.Rule); msg != "" {
		return finish(errors.New(msg))
	}
	prodDir := h.prodDir()
	if _, err := rulesets.EnsureProd(ctx, prodDir); err != nil {
		return finish(err)
	}
	d, err := findSingle(h.Rulesets, rulesets.DraftsName, req.Rule)
	if errors.Is(err, rulesets.ErrNoRule) {
		return finish(fmt.Errorf("no draft %s: save it in the wizard first (S)", req.Rule))
	}
	if err != nil {
		return finish(err)
	}
	res.Draft = d.rel
	spec, hasSpec, err := ruletest.Load(d.test)
	if err != nil {
		return finish(fmt.Errorf("%s: %w", filepath.Base(d.test), err))
	}
	history, err := abdiff.LoadHistory(d.history)
	if err != nil {
		return finish(err)
	}
	preludeB, err := os.ReadFile(filepath.Join(prodDir, filepath.FromSlash(rulesets.PreludeRel))) //nolint:gosec // the home's prelude
	if err != nil {
		return finish(err)
	}
	prelude := string(preludeB)

	// Where it goes: over the published rule of the same name, else at
	// the draft's path in prod.
	res.Prod = d.rel
	version := max(metaVersion(d.raw), 1)
	old, err := findSingle(h.Rulesets, rulesets.ProdName, req.Rule)
	// offOld: the published rule of that name is switched off
	// (disable.go). The new version takes its place and is on.
	var offOld *draftFile
	if errors.Is(err, rulesets.ErrNoRule) {
		if off, offErr := h.findOff(req.Rule); offErr == nil {
			offOld = &off
			old, err = off, nil
			old.rel = strings.TrimSuffix(off.rel, OffSuffix)
		}
	}
	switch {
	case err == nil:
		res.Prod, res.Replaced = old.rel, true
		if req.KeepVersion {
			version, res.Updated = max(metaVersion(old.raw), 1), true
		} else {
			version = max(version, metaVersion(old.raw)+1)
		}
	case errors.Is(err, rulesets.ErrNoRule):
	default:
		return finish(err)
	}
	target := filepath.Join(prodDir, filepath.FromSlash(res.Prod))
	if !res.Replaced {
		if b, err := os.ReadFile(target); err == nil { //nolint:gosec // in prod
			names, _ := rulesets.RuleNames(string(b))
			return finish(fmt.Errorf("prod/%s already exists and holds %s: rename the draft", res.Prod, strings.Join(names, ", ")))
		} else if !errors.Is(err, fs.ErrNotExist) {
			return finish(err)
		}
	}
	today := h.now().Format(time.DateOnly)
	text := setMeta(d.raw, "published", version, today)
	text = strings.Replace(text, draftHeader, publishedHeader, 1)
	res.Version = version
	res.Case = metaString(text, "case")
	src, err := rulesets.StripImports(text)
	if err != nil {
		return finish(err)
	}

	// 1. The gating test: the exact text that will be committed.
	stage(StageTest, "")
	var stamp index.CorpusStamp
	if h.DB != nil {
		if stamp, err = h.DB.CorpusStamp(ctx); err != nil {
			return finish(err)
		}
	}
	hits := map[int64]bool{}
	treq := ruletest.Request{ID: req.ID, Prelude: prelude, Source: src, Rules: []string{req.Rule},
		Specs: map[string]ruletest.Spec{req.Rule: spec}, Sample: req.Sample, Workers: h.Workers, Timeout: h.Timeout,
		Self: map[string]string{req.Rule: req.Rule},
		OnHit: func(fh scan.FileHit) {
			for _, m := range fh.Matches {
				if m.Rule == req.Rule {
					hits[fh.Target.ID] = true
				}
			}
		}}
	rep, err := ruletest.Run(ctx, ruletest.Env{DB: h.DB, Store: h.Store, Files: h.Files}, treq, func(m tea.Msg) {
		switch m := m.(type) {
		case ruletest.Progress:
			publish(Progress{ID: req.ID, Stage: StageTest, Test: m.Report})
		case ruletest.Done:
			// Promote's own Done follows.
		}
	})
	res.Test = rep
	if rep != nil {
		if rr := rep.Rule(req.Rule); rr != nil {
			res.Verdict = rr.Verdict
			if rr.Verdict != ruletest.Pass {
				res.Blocked = append(res.Blocked, "the test did not pass: "+string(rr.Verdict))
				res.Blocked = append(res.Blocked, rr.Why...)
			}
		}
	}
	if err != nil {
		return finish(err)
	}
	if !hasSpec && req.Sample == nil && len(res.Blocked) == 0 {
		res.Blocked = append(res.Blocked, "no "+req.Rule+ruletest.TestSuffix+": a published rule needs a test")
	}
	if len(res.Blocked) > 0 {
		return finish(ErrBlocked)
	}

	// 2. Write the rule and its companions into prod; check prod compiles.
	stage(StageWrite, "")
	files := []string{res.Prod}
	writes := map[string][]byte{target: []byte(text)}
	if hasSpec {
		b, err := spec.Encode(req.Rule)
		if err != nil {
			return finish(err)
		}
		writes[ruletest.TestPath(target, req.Rule)] = b
	}
	// The A/B history joins prod's: decisions the prod file already holds
	// are not repeated.
	histPath := abdiff.HistoryPath(target, req.Rule)
	carried := history
	if res.Replaced {
		prev, err := abdiff.LoadHistory(histPath)
		if err != nil {
			return finish(err)
		}
		carried = newDecisions(prev, history)
	}
	res.History = len(carried)
	backup := map[string][]byte{} // what each written path held before (nil: nothing)
	restore := func() {
		for p, b := range backup {
			if b == nil {
				_ = os.Remove(p)
			} else {
				_ = h.writeRule(p, b)
			}
		}
	}
	for p := range writes {
		b, err := os.ReadFile(p) //nolint:gosec // in prod
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return finish(err)
		}
		backup[p] = b
	}
	if _, err := os.Stat(histPath); err == nil {
		b, _ := os.ReadFile(histPath) //nolint:gosec // in prod
		backup[histPath] = b
	} else {
		backup[histPath] = nil
	}
	for p, b := range writes {
		if err := h.writeRule(p, b); err != nil {
			restore()
			return finish(err)
		}
	}
	if offOld != nil {
		backup[offOld.path] = []byte(offOld.raw)
		if err := os.Remove(offOld.path); err != nil {
			restore()
			return finish(err)
		}
		files = append(files, offOld.rel)
	}
	if len(carried) > 0 {
		if _, err := abdiff.SaveHistory(histPath, req.Rule, carried); err != nil {
			restore()
			return finish(err)
		}
	}
	for p := range backup {
		if _, err := os.Stat(p); err == nil {
			if rel, err := filepath.Rel(prodDir, p); err == nil && !slices.Contains(files, filepath.ToSlash(rel)) {
				files = append(files, filepath.ToSlash(rel))
			}
		}
	}
	slices.Sort(files)
	if err := h.checkProd(); err != nil {
		restore()
		return finish(err)
	}

	// 3. Commit exactly these files.
	stage(StageCommit, "")
	res.Message = commitMessage(res, rep, carried)
	res.Files = files
	if res.Commit, err = rulesets.Commit(ctx, prodDir, res.Message, files...); err != nil {
		restore()
		return finish(err)
	}
	res.Published = true
	// The draft moved: its files leave drafts.
	for _, p := range []string{d.path, d.test, d.history} {
		if err := os.Remove(p); err != nil && !errors.Is(err, fs.ErrNotExist) {
			res.IndexErr = "the draft could not be removed: " + err.Error()
		}
	}
	h.recordStatus(res.Rule, rep, true)

	// 4. Index it across the corpora.
	if req.NoIndex || h.DB == nil {
		res.Reuse.Why = "not indexed: `corpus reindex` indexes it"
		return finish(nil)
	}
	stage(StageIndex, "")
	opts := analyze.RuleIndexOptions{Store: h.Store, Rule: req.Rule, Workers: h.Workers, Timeout: h.Timeout, Now: h.Now,
		Publish: func(m tea.Msg) {
			if p, ok := m.(scan.Progress); ok {
				publish(Progress{ID: req.ID, Stage: StageIndex, Scan: &p})
			}
		}}
	res.Reuse = h.reusable(ctx, req, rep, stamp, prelude)
	if res.Reuse.Reused {
		ts, err := h.DB.ScanTargets(ctx, nil)
		if err != nil {
			return finish(err)
		}
		opts.Covered = make(map[int64]bool, len(ts))
		for _, t := range ts {
			opts.Covered[t.ID] = true
		}
		for id := range hits {
			opts.Hits = append(opts.Hits, id)
		}
	}
	rs, closeRS := h.ruleSets()
	defer closeRS()
	opts.RuleSets = rs
	st, err := analyze.IndexRule(ctx, h.DB, opts)
	res.Index = &st
	if err != nil {
		// Published and committed; indexing can be redone by a reindex.
		res.IndexErr = err.Error()
	}
	return finish(nil)
}

// reusable decides whether the gating test's corpus hits can be posted
// as the rule's postings.
func (h *Home) reusable(ctx context.Context, req Request, rep *ruletest.Report, stamp index.CorpusStamp, prelude string) Reuse {
	if req.ForceRescan {
		return Reuse{Why: "rescan requested"}
	}
	if rep == nil || !rep.Corpus {
		return Reuse{Why: "the test did not scan the corpora"}
	}
	if rep.Stopped != scan.Completed {
		return Reuse{Why: "the test's corpus scan stopped early (" + string(rep.Stopped) + ")"}
	}
	for ph, ps := range rep.Phases {
		if n := ps.Errors + ps.Timeouts + ps.Missing; n > 0 {
			return Reuse{Why: fmt.Sprintf("the test could not read or scan %d %s files", n, scan.Phase(ph))}
		}
	}
	now, err := h.DB.CorpusStamp(ctx)
	if err != nil {
		return Reuse{Why: "corpus stamp: " + err.Error()}
	}
	if now != stamp {
		return Reuse{Why: fmt.Sprintf("the corpora changed during the test (%s, then %s)", stamp, now)}
	}
	b, err := os.ReadFile(filepath.Join(h.prodDir(), filepath.FromSlash(rulesets.PreludeRel))) //nolint:gosec // the home's prelude
	if err != nil || string(b) != prelude {
		return Reuse{Why: "the prelude changed during the test"}
	}
	if v := analyze.YaraVersion(); v != rep.YaraVersion && rep.YaraVersion != "" {
		return Reuse{Why: "YARA-X " + rep.YaraVersion + " ran the test; " + v + " indexes"}
	}
	return Reuse{Reused: true, Why: "the gating test's hits (same prelude, YARA-X " + analyze.YaraVersion() + ", " + stamp.String() + ")"}
}

// checkProd compiles the prod set as it now is on disk.
func (h *Home) checkProd() error {
	set, err := rulesets.SetFor(h.Rulesets, rulesets.ProdName)
	if err != nil {
		return err
	}
	src, err := rulesets.Load(set, filepath.Join(h.prodDir(), filepath.FromSlash(rulesets.PreludeRel)))
	if err != nil {
		return err
	}
	c, err := rulesets.Compile(src, h.Compiled)
	if err != nil {
		return fmt.Errorf("prod would not compile with this rule: %w", err)
	}
	c.Yara.Destroy()
	return nil
}

// newDecisions are the decisions of add that have is not holding yet.
func newDecisions(have, add []abdiff.Decision) []abdiff.Decision {
	var out []abdiff.Decision
	for _, d := range add {
		dup := false
		for _, o := range have {
			dup = dup || sameDecision(o, d)
		}
		if !dup {
			out = append(out, d)
		}
	}
	return out
}

func sameDecision(a, b abdiff.Decision) bool {
	return a.Date == b.Date && a.Kept == b.Kept && a.Summary == b.Summary && slices.Equal(a.Dropped, b.Dropped)
}

// commitMessage lists the rule, its version, the gating test's metrics,
// the case and the A/B decisions.
func commitMessage(res *Result, rep *ruletest.Report, decisions []abdiff.Decision) string {
	var b strings.Builder
	verb := "publish"
	if res.Replaced {
		verb = "republish"
	}
	if res.Updated {
		verb = "update"
	}
	fmt.Fprintf(&b, "%s: %s v%d", verb, res.Rule, res.Version)
	b.WriteString("\n\n")
	fmt.Fprintf(&b, "Rule: %s\nVersion: %d\n", res.Rule, res.Version)
	if res.Case != "" {
		fmt.Fprintf(&b, "Case: %s\n", res.Case)
	}
	fmt.Fprintf(&b, "Draft: drafts/%s\n", res.Draft)
	if rep != nil {
		if rr := rep.Rule(res.Rule); rr != nil {
			fmt.Fprintf(&b, "Test: %s\n", rr.Verdict)
			if rep.Corpus {
				m := rr.Metrics
				fmt.Fprintf(&b, "Metrics: TP %d files, FP %d files\n", m.TPFiles, m.FPFiles)
				var files, bytes int64
				var dur time.Duration
				for _, ps := range rep.Phases {
					files += int64(ps.Scanned)
					bytes += ps.Bytes
					dur = max(dur, ps.Elapsed)
				}
				fmt.Fprintf(&b, "Scanned: %d files, %d bytes in %s\n", files, bytes, dur.Round(time.Millisecond))
			}
			for _, g := range rr.Goals {
				fmt.Fprintf(&b, "Goal: %s %s (%s)\n", g.Goal, g.State, g.Have)
			}
			pass := 0
			for _, u := range rr.Units {
				if u.Pass {
					pass++
				}
			}
			if len(rr.Units) > 0 {
				fmt.Fprintf(&b, "Unit test: %d/%d references pass\n", pass, len(rr.Units))
			}
		}
	}
	if len(decisions) > 0 {
		b.WriteString("\nA/B history:\n")
		for _, d := range decisions {
			fmt.Fprintf(&b, "- %s\n", d.Meta())
			for _, x := range d.Dropped {
				from := ""
				if x.From != "" {
					from = " (" + x.From + ")"
				}
				fmt.Fprintf(&b, "  dropped %s%s: %d lines\n", x.Label, from, strings.Count(strings.TrimRight(x.Text, "\n"), "\n")+1)
			}
		}
	}
	return b.String()
}

// UnpublishResult is an unpublish's outcome.
type UnpublishResult struct {
	Rule     string                  `json:"rule"`
	Prod     string                  `json:"prod"`  // where it was, relative to prod
	Draft    string                  `json:"draft"` // where it is now, relative to drafts
	Commit   string                  `json:"commit"`
	Index    *analyze.RuleIndexStats `json:"index,omitempty"`
	IndexErr string                  `json:"index_error,omitempty"`
}

// Unpublish moves a published rule (with its test and history) back to
// drafts, commits the removal and drops the rule from the index.
func (h *Home) Unpublish(ctx context.Context, rule string) (*UnpublishResult, error) {
	res := &UnpublishResult{Rule: rule}
	if msg := wizard.CheckName(rule); msg != "" {
		return res, errors.New(msg)
	}
	p, err := findSingle(h.Rulesets, rulesets.ProdName, rule)
	if errors.Is(err, rulesets.ErrNoRule) {
		return res, fmt.Errorf("prod has no rule %s", rule)
	}
	if err != nil {
		return res, err
	}
	res.Prod, res.Draft = p.rel, p.rel
	if src, err := rulesets.FindRule(h.Rulesets, rulesets.DraftsName, rule); err == nil {
		return res, fmt.Errorf("drafts already has a rule %s (%s): rename or remove it first", rule, src.File)
	} else if !errors.Is(err, rulesets.ErrNoRule) {
		return res, err
	}
	dst := filepath.Join(h.draftsDir(), filepath.FromSlash(p.rel))
	if _, err := os.Stat(dst); err == nil {
		return res, fmt.Errorf("drafts/%s already exists", p.rel)
	}
	text := setMeta(p.raw, "draft", 0, "")
	text = strings.Replace(text, publishedHeader, draftHeader, 1)
	moves := map[string]string{p.path: dst}
	for _, c := range []string{p.test, p.history} {
		if _, err := os.Stat(c); err == nil {
			moves[c] = filepath.Join(filepath.Dir(dst), filepath.Base(c))
		}
	}
	var written []string
	undo := func() {
		for _, w := range written {
			_ = os.Remove(w)
		}
	}
	for from, to := range moves {
		b := []byte(text)
		if from != p.path {
			if b, err = os.ReadFile(from); err != nil { //nolint:gosec // in prod
				undo()
				return res, err
			}
		}
		if err := h.writeRule(to, b); err != nil {
			undo()
			return res, err
		}
		written = append(written, to)
	}
	prodDir := h.prodDir()
	var rels []string
	for from := range moves {
		rel, _ := filepath.Rel(prodDir, from)
		rels = append(rels, filepath.ToSlash(rel))
	}
	slices.Sort(rels)
	for from := range moves {
		_ = os.Remove(from)
	}
	version := metaVersion(p.raw)
	msg := fmt.Sprintf("unpublish: %s v%d\n\nRule: %s\nMoved back to drafts/%s; its history stays in git.\n", rule, version, rule, p.rel)
	if res.Commit, err = rulesets.Commit(ctx, prodDir, msg, rels...); err != nil {
		_, _ = rulesets.Git(ctx, prodDir, append([]string{"checkout", "-q", "HEAD", "--"}, rels...)...)
		undo()
		return res, err
	}
	h.forgetStatus(rule)
	if h.DB == nil {
		return res, nil
	}
	rs, closeRS := h.ruleSets()
	defer closeRS()
	st, err := analyze.UnindexRule(ctx, h.DB, rs, rule, h.Now)
	res.Index = &st
	if err != nil {
		res.IndexErr = err.Error()
	}
	return res, nil
}

// writeRule writes path, a file under the rule sets folder (prod or
// drafts), in place through an os.Root on that folder: a link inside it
// never takes the write out of it.
func (h *Home) writeRule(path string, b []byte) error {
	root, rel, err := h.rulesRoot(path)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	if err := root.MkdirAll(filepath.Dir(rel), 0o700); err != nil {
		return err
	}
	return fsutil.WriteAtomicIn(root, rel, b, 0o600)
}

// moveRule renames from to to, both under the rule sets folder, through
// an os.Root on it.
func (h *Home) moveRule(from, to string) error {
	root, relFrom, err := h.rulesRoot(from)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	relTo, err := filepath.Rel(h.Rulesets, to)
	if err != nil || !filepath.IsLocal(relTo) {
		return fmt.Errorf("publish: %s is not in the rule sets folder", to)
	}
	return fsutil.MoveIn(root, relFrom, relTo)
}

// rulesRoot opens the rule sets folder as a root and gives path inside
// it.
func (h *Home) rulesRoot(path string) (*os.Root, string, error) {
	rel, err := filepath.Rel(h.Rulesets, path)
	if err != nil || !filepath.IsLocal(rel) {
		return nil, "", fmt.Errorf("publish: %s is not in the rule sets folder", path)
	}
	root, err := os.OpenRoot(h.Rulesets)
	if err != nil {
		return nil, "", err
	}
	return root, rel, nil
}

// writeAtomic writes path, outside the rule sets (the status file in the
// cache), in place (fsutil.WriteAtomic).
func writeAtomic(path string, b []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	return fsutil.WriteAtomic(path, b, 0o600)
}
