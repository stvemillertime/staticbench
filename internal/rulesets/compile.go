package rulesets

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"staticbench/internal/fsutil"
	"staticbench/internal/rulesets/rulesrc"
	"strings"
	"time"

	yara_x "github.com/VirusTotal/yara-x/go"
)

func origin(labels []yara_x.Label) string {
	for _, l := range labels {
		if l.CodeOrigin != "" {
			return l.CodeOrigin
		}
	}
	return ""
}

// CompileError is a rule set that YARA-X rejected, or that was rejected
// for its modules before YARA-X saw it.
type CompileError struct {
	Set    string
	Errors []Diag
}

func (e *CompileError) Error() string {
	msgs := make([]string, len(e.Errors))
	for i, d := range e.Errors {
		msgs[i] = d.String()
	}
	if !slices.ContainsFunc(e.Errors, func(d Diag) bool { return !rulesrc.IsModuleDiag(d) }) {
		return fmt.Sprintf("rulesets: %s: rejected: %s", e.Set, strings.Join(msgs, "; "))
	}
	return fmt.Sprintf("rulesets: %s: %d compile error(s): %s", e.Set, len(e.Errors), strings.Join(msgs, "; "))
}

// Compiled is a compiled rule set.
type Compiled struct {
	*Source
	Yara     *yara_x.Rules
	Cached   bool          // loaded from the compiled-rules cache
	Elapsed  time.Duration // compile or cache load
	Warnings []Diag        // compiler warnings (kept with the cache entry)
}

// Hash is the cache key as hex: ruleset.compiled_hash.
func (c *Compiled) Hash() string { return hex.EncodeToString(c.Key[:]) }

// newCompiler holds every compiler option. Changing one means bumping
// cacheKeyTag.
//
// Every module YARA-X has that is not approved (rulesrc.ApprovedModules)
// is banned, so an import of one is an error whatever text reaches the
// compiler. The source check (rulesrc.CheckModules) says it first, with
// the better message; checkImports is the net behind both.
func newCompiler() (*yara_x.Compiler, error) {
	opts := []yara_x.CompileOption{yara_x.EnableIncludes(false)}
	for _, m := range rulesrc.KnownModules {
		// YARA-X reports a ban as E100 with the title given here.
		if _, title, refused := rulesrc.ModuleRefusal(m); refused {
			opts = append(opts, yara_x.BanModule(m, title, title))
		}
	}
	return yara_x.NewCompiler(opts...)
}

// rejection is a set's module rejections as the error Compile returns.
func rejection(src *Source) error {
	if len(src.Rejected) == 0 {
		return nil
	}
	return &CompileError{Set: src.Set.Name, Errors: src.Rejected}
}

// checkImports refuses compiled rules that import a module that is not
// approved: the check of what was built, whatever its source said, and
// the only one for rules that arrive compiled (the cache, the scan
// worker). The name may be one this code has never heard of.
func checkImports(set string, r *yara_x.Rules) error {
	var ce *CompileError
	for _, m := range r.Imports() {
		code, title, refused := rulesrc.ModuleRefusal(m)
		if !refused {
			continue
		}
		if ce == nil {
			ce = &CompileError{Set: set}
		}
		ce.Errors = append(ce.Errors, Diag{Code: code, Title: title, Text: "error[" + code + "]: " + title})
	}
	if ce == nil {
		return nil
	}
	return ce
}

// cachePaths are the compiled rules and their warnings sidecar.
func cachePaths(cacheDir string, src *Source) (rules, warnings string) {
	base := filepath.Join(cacheDir, src.Set.Name, hex.EncodeToString(src.Key[:]))
	return base + ".yrx", base + ".json"
}

// Compile compiles a rule set, or loads it from cacheDir when an entry for
// its key exists. A fresh compile writes the cache entry and removes the
// set's older entries. cacheDir is typically <home>/cache/rules.
func Compile(src *Source, cacheDir string) (*Compiled, error) {
	start := time.Now()
	lexErr := src.Prepare()
	if err := rejection(src); err != nil {
		return nil, err
	}
	c := &Compiled{Source: src}
	rulesPath, warnPath := cachePaths(cacheDir, src)
	if r, err := readCache(rulesPath); err == nil {
		c.Yara, c.Cached = r, true
		if b, err := os.ReadFile(warnPath); err == nil {
			_ = json.Unmarshal(b, &c.Warnings) // the sidecar is informational
		}
	} else {
		if err := c.compile(); err != nil {
			return nil, err
		}
		if err := writeCache(rulesPath, warnPath, c); err != nil {
			return nil, err
		}
	}
	if lexErr != nil { // YARA-X accepted what the splitter could not read
		return nil, fmt.Errorf("rulesets: %s: splitting rules: %w", src.Set.Name, lexErr)
	}
	if err := src.ComputeRules(); err != nil {
		return nil, err
	}
	if !c.Cached {
		if err := c.checkNames(); err != nil {
			return nil, err
		}
	}
	c.Elapsed = time.Since(start)
	return c, nil
}

func (c *Compiled) compile() error {
	comp, err := newCompiler()
	if err != nil {
		return fmt.Errorf("rulesets: %w", err)
	}
	defer comp.Destroy()
	comp.NewNamespace(c.Set.Name)
	// AddSource errors are also returned by Errors, with their origin; a
	// failed source does not stop the rest, so every file is reported.
	_ = comp.AddSource(c.Prelude.Src, yara_x.WithOrigin(PreludeRel))
	for _, f := range c.Files {
		_ = comp.AddSource(f.Src, yara_x.WithOrigin(f.Rel))
	}
	if errs := comp.Errors(); len(errs) > 0 {
		ce := &CompileError{Set: c.Set.Name}
		for _, e := range errs {
			ce.Errors = append(ce.Errors, errDiag(e))
		}
		return ce
	}
	for _, w := range comp.Warnings() {
		c.Warnings = append(c.Warnings, warnDiag(w))
	}
	c.Yara = comp.Build()
	if err := checkImports(c.Set.Name, c.Yara); err != nil {
		c.Yara.Destroy()
		c.Yara = nil
		return err
	}
	return nil
}

func readCache(path string) (*yara_x.Rules, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return ReadRules(f)
}

// writeCache writes the entry atomically (temp file and rename), then
// removes every other entry of the set: a new key means the old one can
// never be asked for again.
func writeCache(rulesPath, warnPath string, c *Compiled) error {
	dir := filepath.Dir(rulesPath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("rulesets: cache: %w", err)
	}
	// The cache is rebuilt from the rules, so it is not synced (ADR 0004).
	put := func(path string, write func(io.Writer) error) error {
		return fsutil.WriteAtomicFunc(path, 0o600, write, fsutil.NoSync)
	}
	warn, err := json.Marshal(c.Warnings)
	if err != nil {
		return err
	}
	if err := put(warnPath, func(w io.Writer) error { _, err := w.Write(warn); return err }); err != nil {
		return fmt.Errorf("rulesets: cache: %w", err)
	}
	if err := put(rulesPath, func(w io.Writer) error { _, err := c.Yara.WriteTo(w); return err }); err != nil {
		return fmt.Errorf("rulesets: cache: %w", err)
	}
	keep := strings.TrimSuffix(filepath.Base(rulesPath), ".yrx")
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil //nolint:nilerr // pruning is best effort
	}
	for _, e := range ents {
		if !strings.HasPrefix(e.Name(), keep) && !fsutil.IsTemp(e.Name()) {
			if err := os.Remove(filepath.Join(dir, e.Name())); err != nil && !errors.Is(err, fs.ErrNotExist) {
				return fmt.Errorf("rulesets: cache prune: %w", err)
			}
		}
	}
	return nil
}

// checkNames cross-checks the splitter against YARA-X after a fresh
// compile: the rules YARA-X built in the set's namespace must be exactly
// the rules the splitter found (prelude included). A mismatch means a
// source hash would be wrong, so it fails the compile.
func (c *Compiled) checkNames() error {
	want := map[string]bool{}
	for _, r := range c.Prelude.SplitRules() {
		want[r.Name] = true
	}
	for _, r := range c.Rules {
		want[r.Name] = true
	}
	for _, r := range c.Yara.Slice() {
		if r.Namespace() != c.Set.Name {
			continue
		}
		if !want[r.Identifier()] {
			return fmt.Errorf("rulesets: %s: YARA-X compiled rule %s, which the splitter did not find", c.Set.Name, r.Identifier())
		}
		delete(want, r.Identifier())
	}
	for _, r := range c.Rules {
		if want[r.Name] && !r.Private {
			return fmt.Errorf("rulesets: %s: the splitter found rule %s (%s:%d), which YARA-X did not compile", c.Set.Name, r.Name, r.File, r.Line)
		}
	}
	return nil
}
