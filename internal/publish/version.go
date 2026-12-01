package publish

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"

	"staticbench/internal/rulesets"
	"staticbench/internal/ruletest"
	"staticbench/internal/wizard"
)

// Versions of a rule from the Library's drawer. The
// analyst: "I should be able to edit it and save a new 'version' of it
// that I can test. or I should be able to update the current version."
//
// A rule has the version that is published and, at most, one draft of the
// same name waiting in drafts: its next version. SaveVersion writes that
// draft from text typed in the drawer; the published rule keeps matching
// until the draft is promoted (Promote: version N+1, or the same number
// with Request.KeepVersion). TestText tests text as it is, saved or not.

// SavedVersion is a draft SaveVersion wrote.
type SavedVersion struct {
	Rule     string
	Rel      string // in drafts
	Version  int
	Replaced bool // an earlier draft of the rule was replaced
	// The fields below are Save's (details.go).
	// Was is the rule's old name when the save renamed it.
	Was string
	// Details: only the rule's name, tags, meta section or comments
	// changed, so its file was rewritten in place (Prod: the published
	// rule's, with Commit). No new version, no test, no index pass.
	Details bool
	Prod    bool
	Commit  string
	// Unchanged: the text is what the file already holds.
	Unchanged bool
	// IndexErr: the files are saved; the index could not follow.
	IndexErr string
}

// prelude is prod's prelude, or the default one before prod exists.
func (h *Home) prelude() string {
	b, err := os.ReadFile(filepath.Join(h.prodDir(), filepath.FromSlash(rulesets.PreludeRel))) //nolint:gosec // the home's prelude
	if err != nil {
		return rulesets.DefaultPrelude
	}
	return string(b)
}

// Prelude is the prelude a rule typed in the Library is checked against.
func (h *Home) Prelude() string { return h.prelude() }

// oneRule is the name of the single rule text holds.
func oneRule(text string) (string, error) {
	names, err := rulesets.RuleNames(text)
	if err != nil {
		return "", err
	}
	if len(names) != 1 {
		return "", fmt.Errorf("the text holds %d rules: one rule is edited at a time", len(names))
	}
	if msg := wizard.CheckName(names[0]); msg != "" {
		return "", errors.New(msg)
	}
	return names[0], nil
}

// published finds the rule in prod, on or switched off.
func (h *Home) published(rule string) (draftFile, bool) {
	if p, err := findSingle(h.Rulesets, rulesets.ProdName, rule); err == nil {
		return p, true
	}
	if p, err := h.findOff(rule); err == nil {
		p.rel = strings.TrimSuffix(p.rel, OffSuffix)
		return p, true
	}
	return draftFile{}, false
}

// SaveVersion writes text as the rule's draft: status draft, and the
// version after the published one (the published one's own with keep, for
// an update). It must hold one rule and compile against the prelude. The
// published rule's test goes with a draft that has none, so the draft can
// be tested and promoted. Nothing in prod changes.
func (h *Home) SaveVersion(text string, keep bool) (*SavedVersion, error) {
	rule, err := oneRule(text)
	if err != nil {
		return nil, err
	}
	out := &SavedVersion{Rule: rule}
	old, hasOld := h.published(rule)
	out.Version = max(metaVersion(text), 1)
	if hasOld {
		out.Version = max(metaVersion(old.raw), 1)
		if !keep {
			out.Version++
		}
	}
	today := h.now().Format(time.DateOnly)
	text = setMeta(strings.TrimRight(text, "\n")+"\n", "draft", out.Version, today)
	for _, hd := range []string{publishedHeader, draftHeader} {
		if strings.HasPrefix(text, hd) {
			if i := strings.IndexByte(text, '\n'); i >= 0 {
				text = text[i+1:]
			}
		}
	}
	chk, err := rulesets.CheckRule(h.prelude(), text)
	if err != nil {
		return nil, err
	}
	if err := chk.Err(); err != nil {
		return nil, err
	}
	text = draftHeader + " No imports: the prelude supplies them.\n" + text

	out.Rel = rule + ".yar"
	if hasOld {
		out.Rel = old.rel
	}
	d, err := findSingle(h.Rulesets, rulesets.DraftsName, rule)
	switch {
	case err == nil && keep && hasOld:
		return nil, fmt.Errorf("%s has a draft of its next version (drafts/%s): publish or discard it before updating v%d", rule, d.rel, out.Version)
	case err == nil:
		out.Rel, out.Replaced = d.rel, true
	case !errors.Is(err, rulesets.ErrNoRule):
		return nil, err
	}
	path := filepath.Join(h.draftsDir(), filepath.FromSlash(out.Rel))
	if b, err := os.ReadFile(path); err == nil && !out.Replaced { //nolint:gosec // in drafts
		if names, _ := rulesets.RuleNames(string(b)); len(names) != 1 || names[0] != rule {
			return nil, fmt.Errorf("drafts/%s holds other rules: rename this one", out.Rel)
		}
	} else if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	if err := h.writeRule(path, []byte(text)); err != nil {
		return nil, err
	}
	if test := ruletest.TestPath(path, rule); hasOld {
		if _, err := os.Stat(test); errors.Is(err, fs.ErrNotExist) {
			if b, err := os.ReadFile(old.test); err == nil { //nolint:gosec // in prod
				if err := h.writeRule(test, b); err != nil {
					return out, err
				}
			}
		}
	}
	return out, nil
}

// RuleSpec is a rule's saved test: its draft's, and the published rule's
// when the draft has none (no references and no goals). The Library's
// T tests against it and "open in wizard" starts the wizard's test from
// it. A rule with no test file has an empty one. A test file that does
// not parse is the error, and the other file's test is still returned.
func (h *Home) RuleSpec(rule string) (ruletest.Spec, error) {
	var spec ruletest.Spec
	var errs []error
	if d, err := findSingle(h.Rulesets, rulesets.DraftsName, rule); err == nil {
		s, _, err := ruletest.Load(d.test)
		if err != nil {
			errs = append(errs, fmt.Errorf("drafts/%s: %w", d.rel, err))
		}
		spec = s
	}
	if old, ok := h.published(rule); ok && len(spec.Match)+len(spec.NoMatch)+len(spec.Goals) == 0 {
		s, _, err := ruletest.Load(old.test)
		if err != nil {
			errs = append(errs, fmt.Errorf("prod/%s: %w", old.rel, err))
		}
		spec = s
	}
	return spec, errors.Join(errs...)
}

// TestText tests rule text as it is typed: against the rule's test (its
// draft's, else the published rule's) and the corpora, as a promotion's
// gating test does. No rule file is written. A finished test of text
// that matches what the published rule matches is recorded as that
// rule's test status.
func (h *Home) TestText(ctx context.Context, text string, id uint64, publish func(tea.Msg)) (*ruletest.Report, error) {
	rule, err := oneRule(text)
	if err != nil {
		return nil, err
	}
	spec, _ := h.RuleSpec(rule)
	src, err := rulesets.StripImports(text)
	if err != nil {
		return nil, err
	}
	if publish == nil {
		publish = func(tea.Msg) {}
	}
	req := ruletest.Request{ID: id, Prelude: h.prelude(), Source: src, Rules: []string{rule},
		Specs: map[string]ruletest.Spec{rule: spec},
		Self:  map[string]string{rule: rule}, Workers: h.Workers, Timeout: h.Timeout}
	rep, err := ruletest.Run(ctx, ruletest.Env{DB: h.DB, Store: h.Store, Files: h.Files}, req, publish)
	if err == nil && rep != nil && rep.Stage == ruletest.StageDone && rep.Corpus {
		// The text matches what the published rule matches: this test
		// is that rule's, and its status in the library is this one.
		if p, ok := h.prodRule(rule); ok && !p.off && SameLogic(p.raw, text) {
			h.recordStatus(rule, rep, false)
		}
	}
	return rep, err
}
