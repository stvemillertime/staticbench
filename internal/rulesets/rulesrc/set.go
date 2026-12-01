// Package rulesrc is rule source read without YARA-X: the rule sets on
// disk, their files and rules, the lexer, guards, metadata, bundles and
// the rule text helpers. It is a leaf for the packages and views that
// read rules but never compile or scan them (ADR 0003);
// rulesets aliases it and adds the compiler, the cache, the pool and the
// index.
package rulesrc

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"staticbench/internal/evidence"
)

// The index's rule set roles and rule statuses (RoleProd, …;
// TestIndexConstants holds them equal), so this leaf needs no index.
const (
	RoleProd        = "prod"
	RoleDrafts      = "drafts"
	StatusPublished = "published"
	StatusDraft     = "draft"
)

// DraftOrigin is the origin CheckRule gives the checked source, so its
// diagnostics can be told from the prelude's.
const DraftOrigin = "draft.yar"

// Well-known rule sets and the prelude's place in the prod repo.
const (
	ProdName   = "prod"
	DraftsName = "drafts"
	PreludeRel = "_global/prelude.yar"
)

// cacheKeyTag versions the cache key. Bump it when the compiler options in
// compile.go or the way sources are fed to the compiler change.
const cacheKeyTag = "staticbench/rulesets/v2" // v2: unapproved modules banned

// Set is a rule set on disk.
type Set struct {
	Name string `json:"name"`
	Role string `json:"role"` // RoleProd or RoleDrafts
	Dir  string `json:"path"`
}

// Status is the rule.status of the set's rules: published in prod, draft
// everywhere else.
func (s Set) Status() string {
	if s.Role == RoleProd {
		return StatusPublished
	}
	return StatusDraft
}

// roleOf: prod's rules are the published ones. Anything else is rule text
// that is not published: drafts, or a folder given to one command.
func roleOf(name string) string {
	if name == ProdName {
		return RoleProd
	}
	return RoleDrafts
}

// SetFor names the folder name under rulesetsDir as a rule set. There is
// one rule set, prod; drafts is where a rule in
// progress is saved, and any other name is a folder of rule text a caller
// compiles on its own, never one the app finds or scans.
func SetFor(rulesetsDir, name string) (Set, error) {
	if _, err := evidence.YaraKey(name, "x"); err != nil {
		return Set{}, fmt.Errorf("rulesets: %q is not a valid rule set name", name)
	}
	return Set{Name: name, Role: roleOf(name), Dir: filepath.Join(rulesetsDir, name)}, nil
}

// Discover lists the folders of rules staticbench keeps under
// rulesetsDir: drafts and prod, each when its folder is there. No other
// folder is a rule set: rules written elsewhere are
// imported into prod.
func Discover(rulesetsDir string) ([]Set, error) {
	var sets []Set
	for _, name := range []string{DraftsName, ProdName} {
		if !isSetDir(filepath.Join(rulesetsDir, name)) {
			continue
		}
		s, err := SetFor(rulesetsDir, name)
		if err != nil {
			return nil, err
		}
		sets = append(sets, s)
	}
	return sets, nil
}

// isSetDir reports whether p is a folder, following a symbolic link.
func isSetDir(p string) bool {
	fi, err := os.Stat(p)
	return err == nil && fi.IsDir()
}

// Note is something staticbench changed or noticed in a rule file without
// failing it, such as a stripped import line.
type Note struct {
	File string `json:"file"`
	Line int    `json:"line"`
	Text string `json:"text"`
}

func (n Note) String() string { return fmt.Sprintf("%s:%d: %s", n.File, n.Line, n.Text) }

// SplitRules are the rules the splitter found in the file (after Load or
// Prepare).
func (f File) SplitRules() []RuleText { return f.rules }

// File is one rule file.
type File struct {
	Rel string // slash-separated, relative to the set (the prelude: "_global/prelude.yar")
	Raw string // bytes on disk
	Src string // what is compiled: Raw with import lines blanked
	parsed
}

// Rule is one rule of a set with its source hash.
type Rule struct {
	Name    string `json:"name"`
	File    string `json:"file"`
	Line    int    `json:"line"`
	Private bool   `json:"private,omitempty"`
	Global  bool   `json:"global,omitempty"`
	// SourceHash is sha256 over what the rule matches (RuleText.Logic)
	// and, by name, the source hashes of every rule its condition
	// references (prelude helpers included) and of the namespace's global
	// rules. Editing a helper therefore changes the hash of every rule
	// that uses it. Editing a rule's name, tags, meta section or comments
	// changes nothing: the rule needs no new test and no new index pass.
	SourceHash [32]byte `json:"-"`
	// LegacyHash is the hash as it was before Nov 28 2026, over the whole
	// rule text (name and meta section too). It is only compared with
	// what an older build stored, to take that over as SourceHash
	// (rulesets.Sync, the publish status and profile records).
	LegacyHash [32]byte `json:"-"`
	// Guard is the files the rule can match, read from its condition and
	// the helpers and global rules it depends on (see Guard).
	Guard Guard `json:"guard"`
}

// Source is a rule set read from disk, ready to compile.
type Source struct {
	Set            Set
	Prelude        File
	PreludeImports []string
	Files          []File
	Notes          []Note
	// Rejected are the set's module rejections (CheckModules), filled by
	// Prepare: a set with any is never compiled or loaded from the cache.
	Rejected []Diag
	Rules    []Rule   // the set's own rules (not the prelude's), in file order
	Key      [32]byte // compiled-rules cache key, also ruleset.compiled_hash
}

func isRuleFile(name string) bool {
	ext := strings.ToLower(filepath.Ext(name))
	return ext == ".yar" || ext == ".yara"
}

// Load reads a rule set (its Key is rulesets.Load's, which knows the
// YARA-X version) and the prelude at preludePath. The rule files are
// every *.yar and *.yara under the set's directory, except hidden
// directories and, at the top level, _global (the prelude) and capa (capa
// rules). Symbolic links are skipped with a note.
func Load(set Set, preludePath string) (*Source, error) {
	raw, err := os.ReadFile(preludePath)
	if err != nil {
		return nil, fmt.Errorf("rulesets: prelude: %w", err)
	}
	src := &Source{Set: set, Prelude: File{Rel: PreludeRel, Raw: string(raw), Src: string(raw)}}
	if src.Prelude.parsed, err = split(src.Prelude.Raw); err != nil {
		return nil, fmt.Errorf("rulesets: %s: %w", PreludeRel, err)
	}
	for _, im := range src.Prelude.imports {
		src.PreludeImports = append(src.PreludeImports, im.Module)
	}
	files, notes, missing, err := readSetFiles(set)
	if err != nil {
		return nil, err
	}
	if missing {
		return src, nil
	}
	src.Files, src.Notes = files, notes
	return src, nil
}

// Files reads the set's rule files as they are on disk, sorted by path,
// without a prelude and without compiling anything (the Library lists
// drafts that do not compile). A set with no directory has none.
func Files(set Set) ([]File, error) {
	files, _, _, err := readSetFiles(set)
	return files, err
}

// readSetFiles reads the set's rule files, sorted by path (a file after
// the files its rules name: depOrder). missing is
// true when the set's directory does not exist.
func readSetFiles(set Set) (files []File, notes []Note, missing bool, err error) {
	// A set's folder may itself be a link (a folder linked into
	// rulesets/): the walk starts from where it leads, since WalkDir does
	// not follow its root.
	dir := set.Dir
	if real, err := filepath.EvalSymlinks(dir); err == nil {
		dir = real
	}
	// Reads go through an os.Root, so a path swapped for a symlink after
	// the walk listed it cannot lead outside the set.
	root, err := os.OpenRoot(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil, true, nil
	} else if err != nil {
		return nil, nil, false, fmt.Errorf("rulesets: %s: %w", set.Name, err)
	}
	defer root.Close()
	err = filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(dir, path)
		rel = filepath.ToSlash(rel)
		if d.IsDir() {
			if path != dir && (strings.HasPrefix(d.Name(), ".") || rel == "_global" || rel == "capa") {
				return filepath.SkipDir
			}
			return nil
		}
		if !isRuleFile(d.Name()) {
			return nil
		}
		if d.Type()&fs.ModeSymlink != 0 {
			notes = append(notes, Note{File: rel, Text: "symbolic link skipped"})
			return nil
		}
		b, err := root.ReadFile(filepath.FromSlash(rel))
		if err != nil {
			return err
		}
		files = append(files, File{Rel: rel, Raw: string(b)})
		return nil
	})
	if err != nil {
		return nil, nil, false, fmt.Errorf("rulesets: %s: %w", set.Name, err)
	}
	sort.Slice(files, func(i, j int) bool { return files[i].Rel < files[j].Rel })
	return depOrder(files), notes, false, nil
}

// depOrder puts each file after the files that define the rules its own
// rules name, and otherwise keeps the order by path. YARA-X wants a rule
// defined before it is named, and a set with one rule per file
// has a rule and its helper in two files whose names
// say nothing about which comes first. A set with no rule naming a rule
// of a later file is returned as it is; a cycle is left for YARA-X to
// refuse.
func depOrder(files []File) []File {
	owner := map[string]int{}
	rules := make([][]RuleText, len(files))
	for i, f := range files {
		p, err := split(f.Raw)
		if err != nil {
			continue
		}
		rules[i] = p.rules
		for _, r := range p.rules {
			if _, dup := owner[r.Name]; !dup {
				owner[r.Name] = i
			}
		}
	}
	moved := false
	out := make([]File, 0, len(files))
	state := make([]uint8, len(files))
	var visit func(i int)
	visit = func(i int) {
		if state[i] != 0 {
			return
		}
		state[i] = 1
		for _, r := range rules[i] {
			for _, ref := range r.Refs {
				if j, ok := owner[ref.Name]; ok && j != i && state[j] == 0 {
					moved = moved || j > i
					visit(j)
				}
			}
		}
		state[i] = 2
		out = append(out, files[i])
	}
	for i := range files {
		visit(i)
	}
	if !moved {
		return files
	}
	return out
}

// Prepare strips imports from every rule file and splits it, and lists
// the set's module rejections (Rejected). A lexer error
// here is reported only when YARA-X accepted the file (see Compile), since
// YARA-X's own error is the better message.
func (s *Source) Prepare() error {
	rejected := s.Prelude.moduleDiags(PreludeRel)
	defer func() { s.Rejected = rejected }()
	for i := range s.Files {
		f := &s.Files[i]
		p, err := split(f.Raw)
		if err != nil {
			f.Src = f.Raw
			return fmt.Errorf("%s: %w", f.Rel, err)
		}
		f.parsed = p
		f.Src = stripImports(f.Raw, p.imports)
		rejected = append(rejected, p.moduleDiags(f.Rel)...)
		for _, im := range p.imports {
			if !ModuleApproved(im.Module) {
				continue // rejected above, not a note
			}
			why := "the prelude imports " + im.Module
			if !slices.Contains(s.PreludeImports, im.Module) {
				why = im.Module + " is not imported by the prelude; add it to " + PreludeRel
			}
			s.Notes = append(s.Notes, Note{File: f.Rel, Line: im.Line,
				Text: fmt.Sprintf("import %q stripped: rules never carry imports (%s)", im.Module, why)})
		}
	}
	return nil
}

// computeRules fills s.Rules with source hashes.
func (s *Source) ComputeRules() error {
	type entry struct {
		RuleText
		file    string
		prelude bool
	}
	var all []entry
	byName := map[string]int{}
	add := func(f File, prelude bool) error {
		for _, r := range f.rules {
			if j, dup := byName[r.Name]; dup {
				return fmt.Errorf("rulesets: %s:%d: duplicate rule %s (first in %s)", f.Rel, r.Line, r.Name, all[j].file)
			}
			byName[r.Name] = len(all)
			all = append(all, entry{RuleText: r, file: f.Rel, prelude: prelude})
		}
		return nil
	}
	if err := add(s.Prelude, true); err != nil {
		return err
	}
	for _, f := range s.Files {
		if err := add(f, false); err != nil {
			return err
		}
	}
	var globals []string
	for _, e := range all {
		if e.Global {
			globals = append(globals, e.Name)
		}
	}
	deps := func(e entry) []string {
		set := map[string]bool{}
		for _, ref := range e.Refs {
			if _, ok := byName[ref.Name]; ok {
				set[ref.Name] = true
			}
		}
		if !e.Global {
			for _, g := range globals {
				set[g] = true
			}
		}
		delete(set, e.Name)
		out := make([]string, 0, len(set))
		for n := range set {
			out = append(out, n)
		}
		sort.Strings(out)
		return out
	}
	visiting := make([]bool, len(all))
	hasher := func(text func(entry) string) func(i int) [32]byte {
		memo := make([]*[32]byte, len(all))
		var hashOf func(i int) [32]byte
		hashOf = func(i int) [32]byte {
			if memo[i] != nil {
				return *memo[i]
			}
			visiting[i] = true
			h := sha256.New()
			writeField(h, "rule")
			writeField(h, text(all[i]))
			for _, d := range deps(all[i]) {
				j := byName[d]
				if visiting[j] { // YARA-X rejects cycles; never loop on one
					continue
				}
				dh := hashOf(j)
				writeField(h, d)
				writeField(h, string(dh[:]))
			}
			var sum [32]byte
			h.Sum(sum[:0])
			visiting[i] = false
			memo[i] = &sum
			return sum
		}
		return hashOf
	}
	hashOf := hasher(func(e entry) string { return e.Logic })
	legacyOf := hasher(func(e entry) string { return e.Norm })
	gmemo := make([]*Guard, len(all))
	var guardOf func(i int) Guard
	guardOf = func(i int) Guard {
		if gmemo[i] != nil {
			return *gmemo[i]
		}
		e := all[i]
		g := AnyFile()
		if th, ok := trustedHelpers[e.Name]; ok && e.prelude && e.Norm == th.norm {
			g.Formats = slices.Clone(th.formats)
		} else {
			visiting[i] = true
			for _, t := range e.guard {
				if t.ref == "" {
					g = g.intersect(Guard{MinSize: t.min, MaxSize: t.max})
					continue
				}
				if j, ok := byName[t.ref]; ok && !visiting[j] {
					g = g.intersect(guardOf(j))
				}
			}
			if !e.Global { // every global rule must also match
				for _, name := range globals {
					if j := byName[name]; !visiting[j] {
						g = g.intersect(guardOf(j))
					}
				}
			}
			visiting[i] = false
		}
		gmemo[i] = &g
		return g
	}
	s.Rules = s.Rules[:0]
	for i, e := range all {
		if e.prelude {
			continue
		}
		s.Rules = append(s.Rules, Rule{Name: e.Name, File: e.file, Line: e.Line, Private: e.Private, Global: e.Global,
			SourceHash: hashOf(i), LegacyHash: legacyOf(i), Guard: guardOf(i)})
	}
	return nil
}

func writeField(h hash.Hash, s string) {
	var n [8]byte
	binary.BigEndian.PutUint64(n[:], uint64(len(s)))
	h.Write(n[:])
	h.Write([]byte(s))
}

// cacheKey is sha256 over the YARA-X version, the namespace, the prelude and
// every rule file (path and bytes) in path order. Any edit, added or
// removed file, or YARA-X upgrade gives a new key.
func CacheKey(version, set, prelude string, files []File) [32]byte {
	h := sha256.New()
	writeField(h, cacheKeyTag)
	writeField(h, version)
	writeField(h, set)
	writeField(h, prelude)
	for _, f := range files {
		writeField(h, f.Rel)
		writeField(h, f.Raw)
	}
	var k [32]byte
	h.Sum(k[:0])
	return k
}
