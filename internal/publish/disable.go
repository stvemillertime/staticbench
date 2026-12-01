package publish

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	tea "charm.land/bubbletea/v2"

	"staticbench/internal/abdiff"
	"staticbench/internal/analyze"
	"staticbench/internal/rulesets"
	"staticbench/internal/ruletest"
	"staticbench/internal/scan"
	"staticbench/internal/wizard"
)

// Disable and enable. The analyst, on the Library's
// [× unpublish]: "unpublish DELETES A RULE? … I should be able to
// 'disable' a rule … so that it is no longer used in matching, but is
// still 'saved'."
//
// A disabled rule stays where it is in prod, under the name
// <file>.yar.off. The rule set reader takes .yar and .yara files only
// (rulesets.isRuleFile), so the rule leaves the compiled set, the
// decoration of every file, `rule test --all` and the export without the
// reader knowing about it; its test and history files stay beside it and
// the Library lists it as off. Both directions are a commit in prod.
// Disabling drops the rule from the index as an unpublish does; enabling
// indexes it across the corpora again.

// OffSuffix is appended to a disabled rule's file name.
const OffSuffix = ".off"

// SwitchResult is a disable's or an enable's outcome.
type SwitchResult struct {
	Rule     string                  `json:"rule"`
	Enabled  bool                    `json:"enabled"`
	File     string                  `json:"file"` // where it is now, relative to prod
	Commit   string                  `json:"commit"`
	Index    *analyze.RuleIndexStats `json:"index,omitempty"`
	IndexErr string                  `json:"index_error,omitempty"`
}

// offFile is a disabled rule's file.
type offFile struct {
	rel, path, raw string
}

// offFiles reads every disabled rule file of prod.
func (h *Home) offFiles() ([]offFile, error) {
	dir := h.prodDir()
	var out []offFile
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if path != dir && (strings.HasPrefix(d.Name(), ".") || d.Name() == "_global" || d.Name() == "capa") {
				return filepath.SkipDir
			}
			return nil
		}
		if !isOff(d.Name()) || d.Type()&fs.ModeSymlink != 0 {
			return nil
		}
		b, err := os.ReadFile(path) //nolint:gosec // a file of the home's prod set
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(dir, path)
		out = append(out, offFile{rel: filepath.ToSlash(rel), path: path, raw: string(b)})
		return nil
	})
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	return out, err
}

func isOff(name string) bool {
	base := strings.TrimSuffix(name, OffSuffix)
	ext := strings.ToLower(filepath.Ext(base))
	return base != name && (ext == ".yar" || ext == ".yara")
}

// findOff finds the disabled file that holds rule.
func (h *Home) findOff(rule string) (draftFile, error) {
	offs, err := h.offFiles()
	if err != nil {
		return draftFile{}, err
	}
	for _, f := range offs {
		names, err := rulesets.RuleNames(f.raw)
		if err != nil || len(names) != 1 || names[0] != rule {
			continue
		}
		on := strings.TrimSuffix(f.path, OffSuffix)
		return draftFile{set: rulesets.ProdName, rel: f.rel, path: f.path, raw: f.raw,
			test: ruletest.TestPath(on, rule), history: abdiff.HistoryPath(on, rule)}, nil
	}
	return draftFile{}, fmt.Errorf("%w: %s/%s (disabled)", rulesets.ErrNoRule, rulesets.ProdName, rule)
}

// Disable switches a published rule off: its file is renamed in prod with
// a commit and the rule leaves the index. The rule, its test and its
// history stay in prod.
func (h *Home) Disable(ctx context.Context, rule string) (*SwitchResult, error) {
	res := &SwitchResult{Rule: rule}
	if msg := wizard.CheckName(rule); msg != "" {
		return res, errors.New(msg)
	}
	p, err := findSingle(h.Rulesets, rulesets.ProdName, rule)
	if errors.Is(err, rulesets.ErrNoRule) {
		if _, offErr := h.findOff(rule); offErr == nil {
			return res, fmt.Errorf("%s is already off", rule)
		}
		return res, fmt.Errorf("prod has no rule %s", rule)
	}
	if err != nil {
		return res, err
	}
	res.File = p.rel + OffSuffix
	if err := h.moveRule(p.path, p.path+OffSuffix); err != nil {
		return res, err
	}
	msg := fmt.Sprintf("disable: %s v%d\n\nRule: %s\nSwitched off: prod/%s. It matches nothing until it is enabled.\n", rule, metaVersion(p.raw), rule, res.File)
	if res.Commit, err = rulesets.Commit(ctx, h.prodDir(), msg, p.rel, res.File); err != nil {
		_ = h.moveRule(p.path+OffSuffix, p.path)
		return res, err
	}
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

// Enable switches a disabled rule on again: its file takes its name back
// with a commit, prod must still compile with it, and the rule is indexed
// across the corpora. publish (may be nil) gets the index scan's progress
// as Progress messages under id.
func (h *Home) Enable(ctx context.Context, rule string, id uint64, publish func(tea.Msg)) (*SwitchResult, error) {
	res := &SwitchResult{Rule: rule, Enabled: true}
	if publish == nil {
		publish = func(tea.Msg) {}
	}
	if msg := wizard.CheckName(rule); msg != "" {
		return res, errors.New(msg)
	}
	p, err := h.findOff(rule)
	if errors.Is(err, rulesets.ErrNoRule) {
		if _, onErr := rulesets.FindRule(h.Rulesets, rulesets.ProdName, rule); onErr == nil {
			return res, fmt.Errorf("%s is already on", rule)
		}
		return res, fmt.Errorf("prod has no disabled rule %s", rule)
	}
	if err != nil {
		return res, err
	}
	on := strings.TrimSuffix(p.path, OffSuffix)
	res.File = strings.TrimSuffix(p.rel, OffSuffix)
	if _, err := os.Stat(on); err == nil {
		return res, fmt.Errorf("prod/%s already exists", res.File)
	}
	if err := h.moveRule(p.path, on); err != nil {
		return res, err
	}
	back := func() { _ = h.moveRule(on, p.path) }
	if err := h.checkProd(); err != nil {
		back()
		return res, err
	}
	msg := fmt.Sprintf("enable: %s v%d\n\nRule: %s\nSwitched on again: prod/%s.\n", rule, metaVersion(p.raw), rule, res.File)
	if res.Commit, err = rulesets.Commit(ctx, h.prodDir(), msg, p.rel, res.File); err != nil {
		back()
		return res, err
	}
	if h.DB == nil {
		return res, nil
	}
	rs, closeRS := h.ruleSets()
	defer closeRS()
	st, err := analyze.IndexRule(ctx, h.DB, analyze.RuleIndexOptions{RuleSets: rs, Store: h.Store, Rule: rule, Workers: h.Workers, Timeout: h.Timeout, Now: h.Now,
		Publish: func(m tea.Msg) {
			if sp, ok := m.(scan.Progress); ok {
				publish(Progress{ID: id, Stage: StageIndex, Scan: &sp})
			}
		}})
	res.Index = &st
	if err != nil {
		res.IndexErr = err.Error()
	}
	return res, nil
}
