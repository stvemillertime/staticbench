// Package wizhome is the rule wizard's side that reads and writes the
// staticbench home and compiles: the setup read once per sample, a
// draft's save (and its copies into other rule sets), and the lint with
// YARA-X's compile. The views draw internal/wizard's drafts and lint
// results and never reach this package (ADR 0003).
package wizhome

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"

	"staticbench/internal/abdiff"
	"staticbench/internal/evidence"
	"staticbench/internal/fsutil"
	"staticbench/internal/rulesets"
	"staticbench/internal/ruletest"
	"staticbench/internal/wizard"
)

// Home is the wizard's view of a staticbench home.
type Home struct {
	Rulesets string // <home>/rulesets
	// Author is config.toml's [wizard] author; "" falls back to the login
	// name.
	Author string
}

// Setup reads the prelude, the schema (drafts' schema.toml, else prod's,
// else the default: drafts are checked by the schema of the set they are
// saved in, and prod's stands in until drafts has its own).
func (h Home) Setup(ctx context.Context, sha evidence.BufferID) (wizard.Setup, error) {
	author := h.Author
	if author == "" {
		author = wizard.LoginName()
	}
	s := wizard.DefaultSetup(author)
	if h.Rulesets != "" {
		b, err := os.ReadFile(filepath.Join(h.Rulesets, rulesets.ProdName, filepath.FromSlash(rulesets.PreludeRel)))
		switch {
		case err == nil:
			s.Prelude = string(b)
			imps, err := rulesets.PreludeImports(s.Prelude)
			if err != nil {
				return s, fmt.Errorf("wizard: prelude: %w", err)
			}
			s.Imports = imps
		case !errors.Is(err, fs.ErrNotExist):
			return s, fmt.Errorf("wizard: prelude: %w", err)
		}
		for _, set := range []string{rulesets.DraftsName, rulesets.ProdName} {
			path := filepath.Join(h.Rulesets, set, wizard.SchemaFile)
			st, err := os.Stat(path)
			if err != nil {
				continue
			}
			if st.Size() > wizard.MaxSchema {
				s.SchemaErr = fmt.Sprintf("%s is larger than %d bytes", path, wizard.MaxSchema)
				break
			}
			b, err := os.ReadFile(path)
			if err == nil {
				var sc wizard.Schema
				if sc, err = wizard.ParseSchema(b, set+"/"+wizard.SchemaFile); err == nil {
					s.Schema = sc
					break
				}
			}
			s.SchemaErr = err.Error()
			break
		}
	}
	return s, nil
}

// Saved is a draft written to disk.
type Saved struct {
	Path     string // absolute
	Rel      string // in the drafts set: "loaderx/MAL_Win_LoaderX_Gate.yar"
	Replaced bool   // an earlier save of the same rule was replaced
	Text     string // the rule as written
	Note     string // e.g. prod has a rule of that name
	// Date and Modified are the meta values written (first save; this one).
	Date, Modified string
	// Rule is the rule's name as saved, and Was its name in the save it
	// replaced when the rule was renamed since ("" otherwise).
	Rule, Was string
}

var reDateMeta = regexp.MustCompile(`(?m)^\s*date\s*=\s*"(\d{4}-\d{2}-\d{2})"`)

// Save writes the draft as rulesets/drafts/<Name>.yar (wizard step 8,
// "save as a draft"). The file holds exactly that rule. Saving the same
// rule again replaces it where it is, keeps its first date and sets
// modified: a draft an earlier staticbench saved in a subfolder stays in
// it. A file holding other rules is an error. The rule is compiled against the prelude once more
// before it is written.
//
// drafts is the only place a save writes: publishing
// is how a rule reaches prod. Call it off the UI goroutine.
func (h Home) Save(d *wizard.Draft, today, prelude string) (Saved, error) {
	return h.SaveAs(d, "", today, prelude)
}

// SaveAs is Save for a rule whose earlier save had the name was. A rule
// renamed since is the same rule: its file takes the new name (when it
// had the old one) with its test and its A/B history, and the old file
// goes. It is never a second draft. was is "" or the rule's own name for
// a rule that was not renamed.
func (h Home) SaveAs(d *wizard.Draft, was, today, prelude string) (Saved, error) {
	d = d.Clone()
	if msg := wizard.CheckName(d.Name); msg != "" {
		return Saved{}, errors.New(msg)
	}
	if h.Rulesets == "" {
		return Saved{}, errors.New("no staticbench home: drafts cannot be saved")
	}
	dir := filepath.Join(h.Rulesets, rulesets.DraftsName)
	rel := d.Name + ".yar"
	src, err := rulesets.FindRule(h.Rulesets, rulesets.DraftsName, d.Name)
	if err == nil {
		rel = src.File // where it is: flat, or an older save's subfolder
	}
	// oldRel: the earlier save under the old name, which this one replaces.
	oldRel := ""
	if errors.Is(err, rulesets.ErrNoRule) && was != "" && was != d.Name {
		if old, oldErr := rulesets.FindRule(h.Rulesets, rulesets.DraftsName, was); oldErr == nil {
			// The file is the rule's only when it holds nothing else.
			if b, rerr := readIn(dir, old.File); rerr == nil {
				if all, _ := rulesets.RuleNames(string(b)); len(all) == 1 {
					oldRel, src, err = old.File, old, nil
					rel = old.File
					if path.Base(old.File) == was+".yar" {
						rel = path.Join(path.Dir(old.File), d.Name+".yar")
					}
				}
			}
		}
	}
	out := Saved{Rel: rel, Path: filepath.Join(dir, filepath.FromSlash(rel)), Rule: d.Name}
	if oldRel != "" {
		out.Was = was
	}
	switch {
	case err == nil:
		out.Replaced = true
		if m := reDateMeta.FindStringSubmatch(src.Text); m != nil {
			d.Meta.Set("date", m[1])
		}
		if _, ok := (wizard.Schema{Fields: d.Meta.Fields}).Field("modified"); ok {
			d.Meta.Set("modified", today)
		}
	case !errors.Is(err, rulesets.ErrNoRule):
		return Saved{}, err
	default:
		d.Meta.Set("date", today)
		d.Meta.Set("modified", "")
	}
	if b, err := readIn(dir, rel); err == nil {
		names, err := rulesets.RuleNames(string(b))
		if err != nil || len(names) != 1 || names[0] != d.Name && (rel != oldRel || names[0] != was) {
			return Saved{}, fmt.Errorf("%s holds other rules: the wizard writes one rule per file", out.Rel)
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return Saved{}, err
	}
	if _, err := rulesets.FindRule(h.Rulesets, rulesets.ProdName, d.Name); err == nil {
		out.Note = "prod has a rule " + d.Name + ": publishing replaces it"
	}

	r := d.Sync()
	if ps := d.Problems(); len(ps) > 0 {
		return Saved{}, fmt.Errorf("metadata: %s %s", ps[0].Field, ps[0].Text)
	}
	chk, err := rulesets.CheckRule(prelude, r.Text)
	if err != nil {
		return Saved{}, err
	}
	if err := chk.Err(); err != nil {
		return Saved{}, err
	}
	out.Date, out.Modified = d.Meta.Get("date"), d.Meta.Get("modified")
	out.Text = savedHeader + " No imports: the prelude supplies them.\n" + r.Text
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return Saved{}, err
	}
	if err := writeIn(dir, rel, []byte(out.Text)); err != nil {
		return Saved{}, err
	}
	if oldRel != "" {
		if err := moveRenamed(dir, oldRel, rel, was, d.Name); err != nil {
			return out, err
		}
	}
	return out, nil
}

// moveRenamed finishes a renamed rule's save: the rule is written at rel
// under its new name; its test and history files take the name, and the
// old rule file goes when it is another file.
func moveRenamed(dir, oldRel, rel, was, name string) error {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	in := func(r, base string) string { return filepath.Join(filepath.Dir(filepath.FromSlash(r)), base) }
	for _, suffix := range []string{ruletest.TestSuffix, abdiff.HistorySuffix} {
		from, to := in(oldRel, was+suffix), in(rel, name+suffix)
		if _, err := root.Stat(from); err != nil {
			continue
		}
		if _, err := root.Stat(to); err == nil {
			continue // the new name has one already: it is not overwritten
		}
		if err := fsutil.MoveIn(root, from, to); err != nil {
			return err
		}
	}
	if oldRel != rel {
		if err := root.Remove(filepath.FromSlash(oldRel)); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	return nil
}

// savedHeader starts every file Save writes.
const savedHeader = "// Saved by the staticbench rule wizard."

// readIn reads rel (slash-separated) inside the rule set folder dir. A
// link that leads out of dir is an error, not a read.
func readIn(dir, rel string) ([]byte, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()
	return root.ReadFile(filepath.FromSlash(rel))
}

// writeIn writes rel (slash-separated) inside the rule set folder dir in
// place. The folder may be a clone of somebody else's repository: a link
// in it named like a folder never takes the write out of it,
// since every step goes through an os.Root on dir.
func writeIn(dir, rel string, b []byte) error {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	name := filepath.FromSlash(rel)
	if err := root.MkdirAll(filepath.Dir(name), 0o700); err != nil {
		return err
	}
	return fsutil.WriteAtomicIn(root, name, b, 0o600)
}
