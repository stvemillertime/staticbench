package publish

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"staticbench/internal/abdiff"
	"staticbench/internal/analyze"
	"staticbench/internal/rulesets"
	"staticbench/internal/ruletest"
	"staticbench/internal/wizard"
)

// A rule's details. The analyst: "simple renaming
// or updating metadata on a rule should not create a whole new version
// that needs publishing, testing and re-indexing."
//
// What a rule matches is its modifiers, its strings and its condition
// (rulesets.RuleText.Logic). Its name, its tags, its meta section and its
// comments are its details. Save looks at which of the two an edit
// changed:
//
//   - only details: the rule's file is rewritten where it is, prod or
//     drafts. A published rule keeps its version and its test status, is
//     committed, and nothing is scanned.
//   - what it matches: the text becomes the rule's draft, its next
//     version (SaveVersion), to be tested and published.
//
// A new name renames the rule wherever it is saved (Rename) before either
// of those: it is the same rule, so its files, its test, its test status
// and its index key take the name. It is never a second rule.

// SaveRequest is one save of rule text typed in the Library's drawer.
type SaveRequest struct {
	// Was is the rule's name before the edit ("": the name in Text).
	Was  string
	Text string
	// Keep: a change of what the rule matches updates the published
	// version instead of adding one (SaveVersion).
	Keep bool
	// Draft: the text edited was the rule's draft, not its published
	// version. It decides which is rewritten when both match the same.
	Draft bool
}

// logicOf is what the single rule of text matches.
func logicOf(text string) (string, error) {
	rules, err := rulesets.SplitRules(text)
	if err != nil {
		return "", err
	}
	if len(rules) != 1 {
		return "", fmt.Errorf("the text holds %d rules: one rule is edited at a time", len(rules))
	}
	return rules[0].Logic, nil
}

// SameLogic reports whether two one-rule texts match the same: they
// differ at most in the rule's name, tags, meta section and comments.
func SameLogic(a, b string) bool {
	la, errA := logicOf(a)
	lb, errB := logicOf(b)
	return errA == nil && errB == nil && la == lb
}

// prodFile is a published rule's file as it is on disk.
type prodFile struct {
	draftFile        // rel and path are the file's own (with .off when off)
	off       bool   // switched off
	onPath    string // the path it has when it is on
}

// prodRule finds a published rule, on or switched off.
func (h *Home) prodRule(rule string) (prodFile, bool) {
	if p, err := findSingle(h.Rulesets, rulesets.ProdName, rule); err == nil {
		return prodFile{draftFile: p, onPath: p.path}, true
	}
	if p, err := h.findOff(rule); err == nil {
		return prodFile{draftFile: p, off: true, onPath: strings.TrimSuffix(p.path, OffSuffix)}, true
	}
	return prodFile{}, false
}

// stripHeader drops the line staticbench writes over a rule it saved.
func stripHeader(text string) string {
	for _, hd := range []string{publishedHeader, draftHeader} {
		if strings.HasPrefix(text, hd) {
			if i := strings.IndexByte(text, '\n'); i >= 0 {
				text = text[i+1:]
			}
		}
	}
	return text
}

// headerOf is the staticbench line over a saved rule, with its newline
// ("" when the file has none).
func headerOf(raw string) string {
	for _, hd := range []string{publishedHeader, draftHeader} {
		if strings.HasPrefix(raw, hd) {
			if i := strings.IndexByte(raw, '\n'); i >= 0 {
				return raw[:i+1]
			}
		}
	}
	return ""
}

// Save saves rule text typed in the drawer. See the note at the top.
func (h *Home) Save(ctx context.Context, req SaveRequest) (*SavedVersion, error) {
	name, err := oneRule(req.Text)
	if err != nil {
		return nil, err
	}
	logic, err := logicOf(req.Text)
	if err != nil {
		return nil, err
	}
	// The text must stand before anything is renamed or written.
	plain, err := rulesets.StripImports(stripHeader(req.Text))
	if err != nil {
		return nil, err
	}
	chk, err := rulesets.CheckRule(h.prelude(), plain)
	if err != nil {
		return nil, err
	}
	if err := chk.Err(); err != nil {
		return nil, err
	}
	was := req.Was
	if was == "" {
		was = name
	}
	find := func(rule string) (prodFile, bool, draftFile, bool, error) {
		pub, hasPub := h.prodRule(rule)
		d, err := findSingle(h.Rulesets, rulesets.DraftsName, rule)
		if err != nil && !errors.Is(err, rulesets.ErrNoRule) {
			return pub, hasPub, d, false, err
		}
		return pub, hasPub, d, err == nil, nil
	}
	pub, hasPub, d, hasDraft, err := find(was)
	if err != nil {
		return nil, err
	}
	renamed := ""
	if name != was && (hasPub || hasDraft) {
		if _, err := h.Rename(ctx, was, name); err != nil {
			return nil, err
		}
		renamed = was
		if pub, hasPub, d, hasDraft, err = find(name); err != nil {
			return nil, err
		}
	}
	same := func(raw string) bool {
		l, err := logicOf(raw)
		return err == nil && l == logic
	}
	var out *SavedVersion
	switch {
	case hasDraft && same(d.raw) && (req.Draft || !hasPub || !same(pub.raw)):
		out, err = h.saveDraftDetails(d, name, req.Text)
	case hasPub && same(pub.raw):
		out, err = h.saveProdDetails(ctx, pub, name, req.Text)
	default:
		out, err = h.SaveVersion(req.Text, req.Keep)
	}
	if out != nil {
		out.Was = renamed
	}
	return out, err
}

// saveDraftDetails rewrites a draft in place: its details changed, not
// what it matches. It keeps its version.
func (h *Home) saveDraftDetails(d draftFile, rule, text string) (*SavedVersion, error) {
	out := &SavedVersion{Rule: rule, Rel: d.rel, Version: max(metaVersion(d.raw), 1), Replaced: true, Details: true}
	text = setMeta(strings.TrimRight(stripHeader(text), "\n")+"\n", "draft", out.Version, h.now().Format(time.DateOnly))
	text = draftHeader + " No imports: the prelude supplies them.\n" + text
	if text == d.raw {
		out.Unchanged = true
		return out, nil
	}
	return out, h.writeRule(d.path, []byte(text))
}

// saveProdDetails rewrites a published rule in place with a commit: its
// details changed, not what it matches. Its version, its test status and
// its postings stay; nothing is tested or scanned.
func (h *Home) saveProdDetails(ctx context.Context, p prodFile, rule, text string) (*SavedVersion, error) {
	out := &SavedVersion{Rule: rule, Rel: p.rel, Version: max(metaVersion(p.raw), 1), Replaced: true, Details: true, Prod: true}
	text = setMeta(strings.TrimRight(stripHeader(text), "\n")+"\n", "published", out.Version, h.now().Format(time.DateOnly))
	text = headerOf(p.raw) + text
	if text == p.raw {
		out.Unchanged = true
		return out, nil
	}
	h.beforeDetails(ctx)
	if err := h.writeRule(p.path, []byte(text)); err != nil {
		return out, err
	}
	restore := func() { _ = h.writeRule(p.path, []byte(p.raw)) }
	if !p.off {
		if err := h.checkProd(); err != nil {
			restore()
			return out, err
		}
	}
	msg := fmt.Sprintf("details: %s v%d\n\nRule: %s\nIts meta section, tags or comments were edited in prod/%s. What it matches did not change: no test, no index pass.\n",
		rule, out.Version, rule, p.rel)
	var err error
	if out.Commit, err = rulesets.Commit(ctx, h.prodDir(), msg, p.rel); err != nil {
		restore()
		return out, err
	}
	if !p.off {
		out.IndexErr = h.retitle(ctx, rule, rule)
	}
	return out, nil
}

// beforeDetails runs before a details edit writes into prod. Records an
// older build made hold a hash of the whole rule text; they take the hash
// of what the rule matches now, while the text is still the one they
// were made from. After the write nothing could tell them from records
// of a rule that changed.
func (h *Home) beforeDetails(ctx context.Context) {
	h.adoptHashes()
	if h.DB == nil {
		return
	}
	rs, closeRS := h.ruleSets()
	defer closeRS()
	_ = analyze.SyncRules(ctx, h.DB, rs)
}

// retitle tells the index a published rule's details changed (its name
// when was differs). It returns what went wrong, "" when nothing did:
// the files are saved and committed either way, and a reindex puts the
// index right.
func (h *Home) retitle(ctx context.Context, was, rule string) string {
	if h.DB == nil {
		return ""
	}
	rs, closeRS := h.ruleSets()
	defer closeRS()
	if _, err := analyze.RetitleRule(ctx, h.DB, rs, was, rule, h.Now); err != nil {
		return err.Error()
	}
	return ""
}

// Renamed is what Rename did.
type Renamed struct {
	Was, Rule string
	Prod      string // the published rule's file now, in prod ("": not published)
	Draft     string // its draft's file now, in drafts ("": no draft)
	Commit    string
	IndexErr  string
}

// Rename gives a rule a new name wherever it is saved: the published
// rule (on or off) and its draft. The rule's file takes the name when it
// had the old one, and its test, its A/B history, its test status, its
// profile and its index key go with it. Nothing is tested or scanned: a
// name is not what a rule matches.
func (h *Home) Rename(ctx context.Context, was, name string) (*Renamed, error) {
	res := &Renamed{Was: was, Rule: name}
	for _, n := range []string{was, name} {
		if msg := wizard.CheckName(n); msg != "" {
			return res, errors.New(msg)
		}
	}
	if was == name {
		return res, fmt.Errorf("%s already has that name", was)
	}
	pub, hasPub := h.prodRule(was)
	d, err := findSingle(h.Rulesets, rulesets.DraftsName, was)
	hasDraft := err == nil
	if err != nil && !errors.Is(err, rulesets.ErrNoRule) {
		return res, err
	}
	if !hasPub && !hasDraft {
		return res, fmt.Errorf("no rule %s in prod or drafts", was)
	}
	if err := h.nameFree(was, name, hasPub); err != nil {
		return res, err
	}
	// Every write is planned first, so a name that cannot be taken
	// changes nothing.
	type move struct {
		f       draftFile
		path    string // the rule file's new path
		onPath  string // its path when on: the companions sit beside it
		text    string
		test    []byte
		history []abdiff.Decision
	}
	plan := func(f draftFile, onPath string) (move, error) {
		m := move{f: f, path: f.path, onPath: onPath}
		var err error
		if m.text, err = rulesets.RenameRule(f.raw, was, name); err != nil {
			return m, err
		}
		ext := filepath.Ext(onPath)
		if strings.TrimSuffix(filepath.Base(onPath), ext) == was {
			m.onPath = filepath.Join(filepath.Dir(onPath), name+ext)
			m.path = m.onPath + strings.TrimPrefix(f.path, onPath) // ".off" stays
			for _, p := range []string{m.path, m.onPath, m.onPath + OffSuffix} {
				if _, err := os.Stat(p); err == nil {
					return m, fmt.Errorf("%s already exists: pick another name", h.relOf(p))
				} else if !errors.Is(err, fs.ErrNotExist) {
					return m, err
				}
			}
		}
		spec, hasSpec, err := ruletest.Load(f.test)
		if err != nil {
			return m, fmt.Errorf("%s: %w", filepath.Base(f.test), err)
		}
		if hasSpec {
			if m.test, err = spec.Encode(name); err != nil {
				return m, err
			}
		}
		m.history, err = abdiff.LoadHistory(f.history)
		return m, err
	}
	var moves []move
	if hasPub {
		m, err := plan(pub.draftFile, pub.onPath)
		if err != nil {
			return res, err
		}
		moves = append(moves, m)
	}
	if hasDraft {
		m, err := plan(d, d.path)
		if err != nil {
			return res, err
		}
		moves = append(moves, m)
	}
	if hasPub {
		h.beforeDetails(ctx)
	}
	backup := map[string][]byte{} // what each touched path held (nil: nothing)
	keep := func(p string) {
		if _, seen := backup[p]; seen {
			return
		}
		b, err := os.ReadFile(p) //nolint:gosec // a file of the home's rule sets
		if err != nil {
			b = nil
		}
		backup[p] = b
	}
	restore := func() {
		for p, b := range backup {
			if b == nil {
				_ = os.Remove(p)
			} else {
				_ = h.writeRule(p, b)
			}
		}
	}
	apply := func(m move) error {
		newTest, newHist := ruletest.TestPath(m.onPath, name), abdiff.HistoryPath(m.onPath, name)
		for _, p := range []string{m.f.path, m.path, m.f.test, newTest, m.f.history, newHist} {
			keep(p)
		}
		if err := h.writeRule(m.path, []byte(m.text)); err != nil {
			return err
		}
		if m.test != nil {
			if err := h.writeRule(newTest, m.test); err != nil {
				return err
			}
		}
		if len(m.history) > 0 {
			if _, err := abdiff.SaveHistory(newHist, name, m.history); err != nil {
				return err
			}
		}
		for _, old := range []string{m.f.path, m.f.test, m.f.history} {
			if old == m.path || old == newTest || old == newHist {
				continue
			}
			if err := os.Remove(old); err != nil && !errors.Is(err, fs.ErrNotExist) {
				return err
			}
		}
		return nil
	}
	for _, m := range moves {
		if err := apply(m); err != nil {
			restore()
			return res, err
		}
	}
	if hasDraft {
		res.Draft = h.relIn(h.draftsDir(), moves[len(moves)-1].path)
	}
	if !hasPub {
		return res, nil
	}
	res.Prod = h.relIn(h.prodDir(), moves[0].path)
	if !pub.off {
		if err := h.checkProd(); err != nil {
			restore()
			return res, err
		}
	}
	var files []string
	for p := range backup {
		if rel := h.relIn(h.prodDir(), p); rel != "" {
			_, statErr := os.Stat(p)
			if backup[p] != nil || statErr == nil { // a path that was or is a file
				files = append(files, rel)
			}
		}
	}
	slices.Sort(files)
	msg := fmt.Sprintf("rename: %s → %s\n\nRule: %s\nWas: %s\nThe rule has a new name in prod/%s. What it matches did not change: no test, no index pass.\n",
		was, name, name, was, res.Prod)
	if res.Commit, err = rulesets.Commit(ctx, h.prodDir(), msg, files...); err != nil {
		restore()
		return res, err
	}
	h.renameRecords(was, name)
	if !pub.off {
		res.IndexErr = h.retitle(ctx, was, name)
	}
	return res, nil
}

// relIn is path relative to dir, slash-separated ("" when it is not in
// it).
func (h *Home) relIn(dir, path string) string {
	rel, err := filepath.Rel(dir, path)
	if err != nil || !filepath.IsLocal(rel) {
		return ""
	}
	return filepath.ToSlash(rel)
}

// relOf names a path of the rule sets folder as the analyst knows it
// (prod/x.yar).
func (h *Home) relOf(path string) string {
	if rel := h.relIn(h.Rulesets, path); rel != "" {
		return rel
	}
	return filepath.Base(path)
}

// nameFree checks a rule can take a name: no saved rule has it, and, for
// a published rule, no other published rule's condition names the rule
// (that condition would stop compiling).
func (h *Home) nameFree(was, name string, published bool) error {
	if _, ok := h.prodRule(name); ok {
		return fmt.Errorf("prod already has a rule %s: pick another name", name)
	}
	if _, err := rulesets.FindRule(h.Rulesets, rulesets.DraftsName, name); err == nil {
		return fmt.Errorf("drafts already has a rule %s: pick another name", name)
	}
	set, err := rulesets.SetFor(h.Rulesets, rulesets.ProdName)
	if err != nil {
		return nil //nolint:nilerr // no prod: nothing there has the name
	}
	files, err := rulesets.Files(set)
	if err != nil {
		return nil //nolint:nilerr // as above
	}
	for _, f := range files {
		rules, err := rulesets.SplitRules(f.Raw)
		if err != nil {
			continue
		}
		for _, r := range rules {
			if r.Name == name {
				return fmt.Errorf("prod already has a rule %s (prod/%s): pick another name", name, f.Rel)
			}
			if !published || r.Name == was {
				continue
			}
			if slices.ContainsFunc(r.Refs, func(ref rulesets.Ref) bool { return ref.Name == was }) {
				return fmt.Errorf("%s (prod/%s) uses %s in its condition: change it there first", r.Name, f.Rel, was)
			}
		}
	}
	return nil
}

// renameRecords moves a rule's test status and profile to its new name.
func (h *Home) renameRecords(was, name string) {
	h.updateStatus(func(m map[string]Status) {
		if st, ok := m[was]; ok {
			m[name] = st
			delete(m, was)
		}
	})
	_ = h.updateProfiles(func(m map[string]Profile) {
		if p, ok := m[was]; ok {
			m[name] = p
			delete(m, was)
		}
	})
}

// adoptHashes rewrites the status and profile records an older build
// made, which hold a hash of the whole rule text, with the hash of what
// the rule matches, for every rule whose text is still the one they were
// made from. Such a rule did not change. It writes only when a record
// needs it.
func (h *Home) adoptHashes() {
	if rules, err := h.prodRules(); err == nil {
		h.adopt(rules)
	}
}

// prodRules reads prod's rules with their hashes, without compiling.
func (h *Home) prodRules() ([]rulesets.Rule, error) {
	set, err := rulesets.SetFor(h.Rulesets, rulesets.ProdName)
	if err != nil {
		return nil, err
	}
	src, err := rulesets.Load(set, filepath.Join(h.prodDir(), filepath.FromSlash(rulesets.PreludeRel)))
	if err != nil {
		return nil, err
	}
	return src.ReadRules()
}

func (h *Home) adopt(rules []rulesets.Rule) {
	legacy := make(map[string][2]string, len(rules))
	for _, r := range rules {
		if r.LegacyHash != r.SourceHash {
			legacy[r.Name] = [2]string{fmtHash(r.LegacyHash), fmtHash(r.SourceHash)}
		}
	}
	old := func(rule, hash string) (string, bool) {
		l, ok := legacy[rule]
		return l[1], ok && hash == l[0]
	}
	stale := false
	for rule, st := range h.LoadStatus() {
		if _, ok := old(rule, st.SourceHash); ok {
			stale = true
		}
	}
	if stale {
		h.updateStatus(func(m map[string]Status) {
			for rule, st := range m {
				if now, ok := old(rule, st.SourceHash); ok {
					st.SourceHash = now
					m[rule] = st
				}
			}
		})
	}
	stale = false
	for rule, p := range h.LoadProfiles() {
		if _, ok := old(rule, p.SourceHash); ok {
			stale = true
		}
	}
	if stale {
		_ = h.updateProfiles(func(m map[string]Profile) {
			for rule, p := range m {
				if now, ok := old(rule, p.SourceHash); ok {
					p.SourceHash = now
					m[rule] = p
				}
			}
		})
	}
}
