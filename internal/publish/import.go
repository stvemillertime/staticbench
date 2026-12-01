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

	"staticbench/internal/rulesets"
)

// Import: rules written somewhere else come into prod
// as rules of its own, one rule per file, so every one of them can be
// read, edited, tested, switched off and removed on the Rules page like a
// rule published from the wizard. The file they came from is not kept as
// a second place to look: after an import, prod is the source.
//
// A rule that would break prod (a module that is not approved or not in
// the prelude, a global rule, a rule YARA-X refuses, a rule that names
// one of those) is written to drafts instead, with the reason as its
// first line. Nothing of the import is dropped without being reported.

// Limits of one import: what is read, never what a rule may be.
const (
	importMaxFile  = 64 << 20
	importMaxFiles = 10000
)

// ImportRequest is one import.
type ImportRequest struct {
	// Path is a .yar or .yara file, or a folder of them.
	Path string
	// As names the folder in prod the rules go into ("" is Path's own
	// name without its extension).
	As string
	// Update replaces a published rule of the same name whose text
	// differs. Without it such a rule is reported and left alone.
	Update bool
}

// ImportedRule is one rule of an import and where it went, or why not.
type ImportedRule struct {
	Rule string `json:"rule"`
	File string `json:"file,omitempty"` // relative to prod (or to drafts)
	Why  string `json:"why,omitempty"`
}

// ImportReport is an import's outcome.
type ImportReport struct {
	Source    string         `json:"source"` // the folder in prod
	Files     int            `json:"files"`  // rule files read
	Imported  []ImportedRule `json:"imported"`
	Updated   []ImportedRule `json:"updated,omitempty"`
	Unchanged int            `json:"unchanged"`
	Drafts    []ImportedRule `json:"drafts,omitempty"`  // written to drafts, with why
	Skipped   []ImportedRule `json:"skipped,omitempty"` // not written, with why
	Notes     []string       `json:"notes,omitempty"`
	Commit    string         `json:"commit,omitempty"`
}

// Summary is the report in a sentence.
func (r *ImportReport) Summary() string {
	parts := []string{fmt.Sprintf("%d imported into prod/%s", len(r.Imported), r.Source)}
	if n := len(r.Updated); n > 0 {
		parts = append(parts, fmt.Sprintf("%d updated", n))
	}
	if r.Unchanged > 0 {
		parts = append(parts, fmt.Sprintf("%d already there", r.Unchanged))
	}
	if n := len(r.Drafts); n > 0 {
		parts = append(parts, fmt.Sprintf("%d to drafts (not usable as they are)", n))
	}
	if n := len(r.Skipped); n > 0 {
		parts = append(parts, fmt.Sprintf("%d skipped", n))
	}
	return strings.Join(parts, ", ")
}

// importName is the folder in prod for an import of path: letters,
// digits, '-', '_' and '.', never hidden and never a folder a rule set
// does not read (_global, capa).
func importName(as, path string) string {
	name := as
	if name == "" {
		name = filepath.Base(path)
		if fi, err := os.Stat(path); err == nil && !fi.IsDir() {
			name = strings.TrimSuffix(name, filepath.Ext(name))
		}
	}
	var b strings.Builder
	for _, c := range name {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '-', c == '_', c == '.':
			b.WriteRune(c)
		default:
			b.WriteByte('_')
		}
	}
	name = strings.TrimLeft(b.String(), "._")
	if len(name) > 64 {
		name = name[:64]
	}
	if name == "" || name == "capa" {
		return "imported"
	}
	return name
}

// plain is s on one line with nothing a comment could not hold.
func plain(s string) string {
	var b strings.Builder
	for _, c := range s {
		if c < 0x20 || c == 0x7f || c >= 0x80 && c < 0xa0 || c == ' ' || c == ' ' {
			b.WriteByte(' ')
			continue
		}
		b.WriteRune(c)
	}
	s = strings.Join(strings.Fields(b.String()), " ")
	if len(s) > 300 {
		s = s[:300]
	}
	return s
}

type importFile struct {
	name string // as the report names it: relative to the import's folder
	raw  string
}

// importFiles reads the rule files of path.
func importFiles(path string) ([]importFile, []string, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return nil, nil, err
	}
	var notes []string
	read := func(p, name string) (importFile, bool) {
		st, err := os.Lstat(p)
		if err != nil || !st.Mode().IsRegular() {
			notes = append(notes, name+": not a regular file, not read")
			return importFile{}, false
		}
		if st.Size() > importMaxFile {
			notes = append(notes, fmt.Sprintf("%s: %d MiB is more than an import reads (%d MiB)", name, st.Size()>>20, importMaxFile>>20))
			return importFile{}, false
		}
		b, err := os.ReadFile(p) //nolint:gosec // the rule file the analyst named
		if err != nil {
			notes = append(notes, name+": "+err.Error())
			return importFile{}, false
		}
		return importFile{name: name, raw: string(b)}, true
	}
	isRules := func(n string) bool {
		e := strings.ToLower(filepath.Ext(n))
		return e == ".yar" || e == ".yara"
	}
	if !fi.IsDir() {
		f, ok := read(path, filepath.Base(path))
		if !ok {
			return nil, notes, fmt.Errorf("import: %s", strings.Join(notes, "; "))
		}
		return []importFile{f}, nil, nil
	}
	var out []importFile
	err = filepath.WalkDir(path, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			notes = append(notes, p+": "+err.Error())
			return nil //nolint:nilerr // a folder that cannot be read is a note: the rest is still imported
		}
		if d.IsDir() {
			if p != path && strings.HasPrefix(d.Name(), ".") {
				return filepath.SkipDir
			}
			return nil
		}
		if !isRules(d.Name()) {
			return nil
		}
		if len(out) >= importMaxFiles {
			notes = append(notes, fmt.Sprintf("more than %d rule files: the rest were not read", importMaxFiles))
			return filepath.SkipAll
		}
		rel, _ := filepath.Rel(path, p)
		if f, ok := read(p, filepath.ToSlash(rel)); ok {
			out = append(out, f)
		}
		return nil
	})
	if err != nil {
		return nil, notes, err
	}
	if len(out) == 0 {
		return nil, notes, fmt.Errorf("import: no .yar or .yara file in %s", path)
	}
	return out, notes, nil
}

// importRule is one rule of the import on its way in.
type importRule struct {
	rulesets.RuleText
	text   string
	from   string // the file it was read from
	update string // the prod file it replaces ("" for a new rule)
	why    string // why it cannot go into prod ("" while it can)
}

// Import brings the rules of req.Path into prod: one file per rule under
// prod/<name>/, checked, compiled with the rest of prod and committed
// once. It does not index them: `corpus reindex` (Settings' [re-index])
// does, and until then their counts are missing, not wrong.
func (h *Home) Import(ctx context.Context, req ImportRequest) (*ImportReport, error) {
	if strings.TrimSpace(req.Path) == "" {
		return nil, errors.New("import: no file or folder named")
	}
	files, notes, err := importFiles(req.Path)
	if err != nil {
		return nil, err
	}
	rep := &ImportReport{Source: importName(req.As, req.Path), Files: len(files), Notes: notes}
	prodDir := h.prodDir()
	if _, err := rulesets.EnsureProd(ctx, prodDir); err != nil {
		return nil, err
	}
	set, err := rulesets.SetFor(h.Rulesets, rulesets.ProdName)
	if err != nil {
		return nil, err
	}
	src, err := rulesets.Load(set, filepath.Join(prodDir, filepath.FromSlash(rulesets.PreludeRel)))
	if err != nil {
		return nil, err
	}

	// What prod, its switched-off rules, the prelude and drafts hold.
	type held struct {
		rel    string
		norm   string
		single bool
	}
	inPrelude := map[string]bool{}
	if rs, err := rulesets.SplitRules(src.Prelude.Raw); err == nil {
		for _, r := range rs {
			inPrelude[r.Name] = true
		}
	}
	inProd := map[string]held{}
	taken := map[string]bool{} // file paths in use, lower-cased: two names may differ only by case
	for _, f := range src.Files {
		taken[strings.ToLower(f.Rel)] = true
		rs, err := rulesets.SplitRules(f.Raw)
		if err != nil {
			continue
		}
		for _, r := range rs {
			inProd[r.Name] = held{rel: f.Rel, norm: r.Norm, single: len(rs) == 1}
		}
	}
	inOff := map[string]bool{}
	if offs, err := h.offFiles(); err == nil {
		for _, f := range offs {
			taken[strings.ToLower(f.rel)] = true
			names, _ := rulesets.RuleNames(f.raw)
			for _, n := range names {
				inOff[n] = true
			}
		}
	}
	inDrafts := map[string]bool{}
	draftTaken := map[string]bool{}
	if ds, err := rulesets.SetFor(h.Rulesets, rulesets.DraftsName); err == nil {
		if dfs, err := rulesets.Files(ds); err == nil {
			for _, f := range dfs {
				draftTaken[strings.ToLower(f.Rel)] = true
				names, _ := rulesets.RuleNames(f.Raw)
				for _, n := range names {
					inDrafts[n] = true
				}
			}
		}
	}

	// 1. Split, and sort out what is already held.
	var rules []*importRule
	byName := map[string]*importRule{}
	skip := func(name, why string) {
		rep.Skipped = append(rep.Skipped, ImportedRule{Rule: name, Why: why})
	}
	for _, f := range files {
		rs, err := rulesets.SplitRules(f.raw)
		if err != nil {
			rep.Notes = append(rep.Notes, fmt.Sprintf("%s: %v: nothing was imported from it", plain(f.name), err))
			continue
		}
		for _, r := range rs {
			if first, dup := byName[r.Name]; dup {
				skip(r.Name, "defined twice in the import: the one in "+plain(first.from)+" was taken")
				continue
			}
			ir := &importRule{RuleText: r, text: f.raw[r.Start:r.End], from: f.name}
			byName[r.Name] = ir
			switch have, ok := inProd[r.Name]; {
			case inPrelude[r.Name]:
				skip(r.Name, "the prelude has a rule of this name")
			case ok && have.norm == r.Norm:
				rep.Unchanged++
			case ok && !req.Update:
				skip(r.Name, "prod/"+have.rel+" has a different rule of this name (import with update to replace it)")
			case ok && !have.single:
				skip(r.Name, "prod/"+have.rel+" holds several rules: it is not replaced")
			case inOff[r.Name]:
				skip(r.Name, "switched off in prod: enable or remove it first")
			default:
				if ok {
					ir.update = have.rel
				}
				rules = append(rules, ir)
			}
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	// 2. What cannot go into prod, by what it is.
	for _, r := range rules {
		switch {
		case r.Global:
			r.why = "a global rule would decide for every rule in prod"
		default:
			for _, u := range r.Mods {
				if _, title, refused := rulesets.ModuleRefusal(u.Module); refused {
					r.why = title
					break
				}
				if !slices.Contains(src.PreludeImports, u.Module) {
					r.why = fmt.Sprintf("module %s is not in the prelude: add `import %q` to prod/%s", u.Module, u.Module, rulesets.PreludeRel)
					break
				}
			}
		}
	}
	// 3. What YARA-X refuses, each rule after the rules it names.
	var order []rulesets.Named
	state := map[*importRule]int{}
	var visit func(r *importRule)
	inImport := map[*importRule]bool{}
	for _, r := range rules {
		inImport[r] = true
	}
	visit = func(r *importRule) {
		if state[r] != 0 || r.why != "" {
			return
		}
		state[r] = 1
		for _, ref := range r.Refs {
			if dep, ok := byName[ref.Name]; ok && dep != r && inImport[dep] {
				visit(dep)
			}
		}
		state[r] = 2
		order = append(order, rulesets.Named{Name: r.Name, Text: r.text})
	}
	for _, r := range rules {
		visit(r)
	}
	replaced := map[string]bool{}
	for _, r := range rules {
		if r.update != "" {
			replaced[r.update] = true
		}
	}
	var have []rulesets.File
	for _, f := range src.Files {
		if !replaced[f.Rel] {
			have = append(have, f)
		}
	}
	bad, err := rulesets.CheckEach(src.Prelude.Raw, have, order)
	if err != nil {
		return nil, err
	}
	for _, r := range rules {
		if d, ok := bad[r.Name]; ok && r.why == "" {
			r.why = "YARA-X: " + plain(d.Title)
			if d.Line > 0 {
				r.why += fmt.Sprintf(" (line %d of the rule)", d.Line)
			}
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	// 4. Write prod's files, check prod compiles, commit them once.
	pick := func(used map[string]bool, name string) string {
		for i := 1; ; i++ {
			rel := rep.Source + "/" + name + ".yar"
			if i > 1 {
				rel = fmt.Sprintf("%s/%s-%d.yar", rep.Source, name, i)
			}
			if !used[strings.ToLower(rel)] {
				used[strings.ToLower(rel)] = true
				return rel
			}
		}
	}
	backup := map[string][]byte{} // what each written prod path held (nil: nothing)
	restore := func() {
		for p, b := range backup {
			if b == nil {
				_ = os.Remove(p)
			} else {
				_ = h.writeRule(p, b)
			}
		}
	}
	var paths []string
	for _, r := range rules {
		if r.why != "" {
			continue
		}
		rel := r.update
		if rel == "" {
			rel = pick(taken, r.Name)
		}
		p := filepath.Join(prodDir, filepath.FromSlash(rel))
		var old []byte
		if r.update != "" {
			if old, err = os.ReadFile(p); err != nil { //nolint:gosec // in prod
				restore()
				return nil, err
			}
		}
		backup[p] = old
		body := fmt.Sprintf("// Imported by staticbench from %s. No imports: the prelude supplies them.\n%s\n", plain(r.from), r.text)
		if err := h.writeRule(p, []byte(body)); err != nil {
			restore()
			return nil, err
		}
		paths = append(paths, rel)
		ir := ImportedRule{Rule: r.Name, File: rel}
		if r.update != "" {
			rep.Updated = append(rep.Updated, ir)
		} else {
			rep.Imported = append(rep.Imported, ir)
		}
	}
	if len(paths) > 0 {
		if err := h.checkProd(); err != nil {
			restore()
			return nil, fmt.Errorf("import: nothing was imported: %w", err)
		}
		msg := fmt.Sprintf("import: %d rules from %s", len(rep.Imported), rep.Source)
		if n := len(rep.Updated); n > 0 {
			msg += fmt.Sprintf(", %d updated", n)
		}
		slices.Sort(paths)
		if rep.Commit, err = rulesets.Commit(ctx, prodDir, msg+"\n", paths...); err != nil {
			restore()
			return nil, err
		}
	}

	// 5. The rest go to drafts, each saying why it is there.
	for _, r := range rules {
		switch {
		case r.why == "":
			continue
		case r.update != "":
			skip(r.Name, "not updated: "+r.why)
			continue
		case inDrafts[r.Name]:
			skip(r.Name, "already in drafts, and not usable in prod: "+r.why)
			continue
		}
		rel := pick(draftTaken, r.Name)
		body := fmt.Sprintf("// Imported by staticbench from %s.\n// Not in prod: %s\n%s\n", plain(r.from), plain(r.why), r.text)
		if err := h.writeRule(filepath.Join(h.draftsDir(), filepath.FromSlash(rel)), []byte(body)); err != nil {
			skip(r.Name, "could not be written to drafts: "+err.Error())
			continue
		}
		rep.Drafts = append(rep.Drafts, ImportedRule{Rule: r.Name, File: rel, Why: r.why})
	}
	return rep, nil
}
