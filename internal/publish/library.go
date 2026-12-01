package publish

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"slices"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"

	"staticbench/internal/abdiff"
	"staticbench/internal/evidence"
	"staticbench/internal/rulesets"
	"staticbench/internal/ruletest"
)

// The detection library (`:library`): the
// published rules with their TTPs (meta ttp; capa's ATT&CK and MBC
// mappings join with capa),
// test status, prevalence, reference binaries, A/B history and last
// commit.

// Library is the prod set read for the library view.
type Library struct {
	Entries []Entry
	Notes   []string
	Read    time.Time
}

// Library reads every rule the analyst has: the published ones, the ones
// switched off and the drafts. It reads files, git and index.db;
// call it off the UI goroutine.
func (h *Home) Library(ctx context.Context) (*Library, error) {
	lib := &Library{Read: h.now()}
	set, err := rulesets.SetFor(h.Rulesets, rulesets.ProdName)
	if err != nil {
		return nil, err
	}
	// No prod yet: the drafts are still listed.
	var files []rulesets.File
	prelude := ""
	hashes := map[string]string{}
	src, err := rulesets.Load(set, filepath.Join(h.prodDir(), filepath.FromSlash(rulesets.PreludeRel)))
	switch {
	case errors.Is(err, fs.ErrNotExist):
		lib.Notes = append(lib.Notes, "no prod rule set yet: publish a draft from the wizard (P)")
	case err != nil:
		return nil, err
	default:
		files, prelude = src.Files, src.Prelude.Raw
		if rules, err := src.ReadRules(); err == nil {
			h.adopt(rules) // records of an older build's hash (details.go)
			for _, r := range rules {
				hashes[r.Name] = fmtHash(r.SourceHash)
			}
		} else {
			lib.Notes = append(lib.Notes, "prod: "+err.Error())
		}
	}
	for _, f := range Untracked(ctx, h.prodDir()) {
		lib.Notes = append(lib.Notes, "prod/"+f+" is not committed: it decorates files but has no publish history")
	}
	status := h.LoadStatus()
	profiles := h.LoadProfiles()
	commits := lastCommits(ctx, h.prodDir())
	var keys []string
	// add lists the rules of one file. A draft named like a rule already
	// listed is that rule's pending version, not a row of its own.
	byName := map[string]int{}
	add := func(where Where, dir, rel, raw string) {
		metas, err := rulesets.ReadMeta(raw)
		if err != nil {
			lib.Notes = append(lib.Notes, fmt.Sprintf("%s: %v", rel, err))
			return
		}
		texts := rulesets.RuleTexts(raw)
		for _, m := range metas {
			if m.Private || m.Global {
				continue
			}
			if i, ok := byName[m.Name]; ok && where == Draft {
				lib.Entries[i].Pending = &Pending{File: rel, Version: m.Get("version"), Text: texts[m.Name]}
				continue
			}
			e := Entry{Where: where, Text: texts[m.Name], Rule: m.Name, File: rel, Line: m.Line,
				TTP: m.All("ttp"), Version: m.Get("version"), Score: m.Get("score"), Description: m.Get("description"),
				Author: m.Get("author"), Case: m.Get("case")}
			if where != Draft { // drafts is not a git repo
				e.Commit = commits[rel]
			}
			if k, err := evidence.YaraKey(rulesets.ProdName, m.Name); err == nil && where == Published {
				e.Key = k.String()
				keys = append(keys, e.Key)
			}
			// A switched-off rule's test and history keep the names they
			// had beside the rule's file.
			path := filepath.Join(dir, filepath.FromSlash(strings.TrimSuffix(rel, OffSuffix)))
			spec, ok, err := ruletest.Load(ruletest.TestPath(path, m.Name))
			e.HasTest = ok
			if err != nil {
				e.TestErr = err.Error()
			}
			e.Match, e.NoMatch, e.Goals = spec.Match, spec.NoMatch, spec.Goals
			if ref := m.Get("reference_sha256"); ref != "" && len(e.Match) == 0 {
				e.Match = []ruletest.Ref{{SHA256: ref, Note: "meta reference_sha256"}}
			}
			if ds, err := abdiff.LoadHistory(abdiff.HistoryPath(path, m.Name)); err == nil {
				e.Decisions = ds
			}
			st, ok := status[m.Name]
			if ok {
				e.Status = &st
			}
			switch where {
			case Published:
				e.State, e.StateWhy = stateOf(st, ok, e.HasTest, hashes[m.Name], prelude)
				if p, ok := profiles[m.Name]; ok {
					e.Profile, e.ProfileStale = &p, profileStale(p, hashes[m.Name], prelude)
				}
			case Off:
				e.Status, e.State, e.StateWhy = nil, StateUntested, "switched off: it matches nothing until it is enabled"
			case Draft:
				e.Status, e.State, e.StateWhy = nil, StateUntested, "a draft: it matches nothing until it is published"
			}
			byName[m.Name] = len(lib.Entries)
			lib.Entries = append(lib.Entries, e)
		}
	}
	for _, f := range files {
		add(Published, h.prodDir(), f.Rel, f.Raw)
	}
	offs, err := h.offFiles()
	if err != nil {
		lib.Notes = append(lib.Notes, "prod: "+err.Error())
	}
	for _, f := range offs {
		add(Off, h.prodDir(), f.rel, f.raw)
	}
	if set, err := rulesets.SetFor(h.Rulesets, rulesets.DraftsName); err == nil {
		// Drafts are read as files: a draft that does not compile is
		// still a rule the analyst has.
		drafts, err := rulesets.Files(set)
		if err != nil {
			lib.Notes = append(lib.Notes, "drafts: "+err.Error())
		}
		for _, f := range drafts {
			add(Draft, h.draftsDir(), f.Rel, f.Raw)
		}
	}
	if h.DB != nil && len(keys) > 0 {
		prev, err := h.DB.Prevalence(ctx, keys)
		if err != nil {
			lib.Notes = append(lib.Notes, "prevalence: "+err.Error())
		}
		for i := range lib.Entries {
			if p, ok := prev[lib.Entries[i].Key]; ok {
				lib.Entries[i].Prev, lib.Entries[i].HasPrev = p, true
			}
		}
	}
	slices.SortStableFunc(lib.Entries, func(a, b Entry) int {
		return cmp.Compare(a.Rule, b.Rule)
	})
	return lib, nil
}

func fmtHash(h [32]byte) string { return fmt.Sprintf("%x", h[:]) }

// lastCommits maps each file of the repo to its last commit, from one
// git log walk.
func lastCommits(ctx context.Context, dir string) map[string]string {
	out := map[string]string{}
	log, err := rulesets.Git(ctx, dir, "log", "--name-only", "--format=\x1e%h %cs %s", "-n", "2000")
	if err != nil {
		return out
	}
	for _, rec := range strings.Split(log, "\x1e") {
		head, files, _ := strings.Cut(rec, "\n")
		for _, f := range strings.Split(files, "\n") {
			if f = strings.TrimSpace(f); f != "" {
				if _, seen := out[f]; !seen {
					out[f] = head
				}
			}
		}
	}
	return out
}

// TestAllRequest is `rule test --all`.
type TestAllRequest struct {
	ID       uint64
	Rules    []string // nil: every published rule
	Corpora  []string
	NoCorpus bool
	NoGuard  bool
}

// TestAll tests every published rule (or the named ones) in one pass
// against its test file and records the verdicts for the library. Rules
// without a test file are "untested". publish gets the test's Progress
// and Done (ruletest's messages).
func (h *Home) TestAll(ctx context.Context, req TestAllRequest, publish func(tea.Msg)) (*ruletest.Report, error) {
	set, err := rulesets.SetFor(h.Rulesets, rulesets.ProdName)
	if err != nil {
		return nil, err
	}
	src, err := rulesets.Load(set, filepath.Join(h.prodDir(), filepath.FromSlash(rulesets.PreludeRel)))
	if err != nil {
		return nil, err
	}
	rules, err := src.ReadRules()
	if err != nil {
		return nil, err
	}
	hashes := map[string]string{}
	var b strings.Builder
	for _, f := range src.Files {
		s, err := rulesets.StripImports(f.Raw)
		if err != nil {
			return nil, fmt.Errorf("prod/%s: %w", f.Rel, err)
		}
		b.WriteString(s)
		b.WriteString("\n")
	}
	treq := ruletest.Request{ID: req.ID, Prelude: src.Prelude.Raw, Source: b.String(), Specs: map[string]ruletest.Spec{},
		Corpora: req.Corpora, NoCorpus: req.NoCorpus, NoGuard: req.NoGuard, Workers: h.Workers, Timeout: h.Timeout, Self: map[string]string{}}
	for _, r := range rules {
		if r.Private || r.Global || req.Rules != nil && !slices.Contains(req.Rules, r.Name) {
			continue
		}
		hashes[r.Name] = fmtHash(r.SourceHash)
		treq.Rules = append(treq.Rules, r.Name)
		treq.Self[r.Name] = r.Name
		spec, _, err := ruletest.Load(ruletest.TestPath(filepath.Join(h.prodDir(), filepath.FromSlash(r.File)), r.Name))
		if err != nil {
			return nil, fmt.Errorf("%s: %w", r.Name, err)
		}
		treq.Specs[r.Name] = spec
	}
	for _, n := range req.Rules {
		if _, ok := hashes[n]; !ok {
			return nil, fmt.Errorf("%w: prod/%s", rulesets.ErrNoRule, n)
		}
	}
	if len(treq.Rules) == 0 {
		return nil, errors.New("prod has no published rule to test")
	}
	rep, err := ruletest.Run(ctx, ruletest.Env{DB: h.DB, Store: h.Store, Files: h.Files}, treq, publish)
	if rep != nil && err == nil {
		at := h.now()
		h.updateStatus(func(m map[string]Status) {
			for _, rr := range rep.Rules {
				m[rr.Rule] = statusOf(rr, rep, hashes[rr.Rule], src.Prelude.Raw, "test --all", at)
			}
		})
	}
	return rep, err
}

// Untracked is every prod rule file git does not know: published by hand,
// not through Promote (the library notes them).
func Untracked(ctx context.Context, prodDir string) []string {
	out, err := rulesets.Git(ctx, prodDir, "ls-files", "--others", "--exclude-standard")
	if err != nil {
		return nil
	}
	var files []string
	for _, l := range strings.Split(out, "\n") {
		if l = strings.TrimSpace(l); strings.HasSuffix(l, ".yar") || strings.HasSuffix(l, ".yara") {
			files = append(files, l)
		}
	}
	return files
}
