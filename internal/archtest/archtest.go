// Package archtest holds the architecture invariants of CLAUDE.md as
// tests, so they stay true without a review: which
// packages may import what, who starts processes and plugins, who makes
// the evidence no engine sends, and that views never branch on the
// engine. The checks read the module's packages with `go list` and their
// source with go/parser; nothing is built or run.
//
// An exception to an invariant is allowed only with its reason
// written beside it, so it is fixed or decided, not forgotten.
//
// Leaks is a goroutine leak check for tests elsewhere (the TUI's).
package archtest

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
)

// Module is the module path.
const Module = "staticbench"

// Package is one package of the module as `go list` sees it.
type Package struct {
	ImportPath string
	Dir        string
	GoFiles    []string // non-test files, for the default build
	CgoFiles   []string
	Imports    []string // direct, non-test
	Deps       []string // transitive, non-test
}

// Rel is the import path without the module: "internal/tui/views/hex".
func (p *Package) Rel() string { return strings.TrimPrefix(p.ImportPath, Module+"/") }

// Files are the package's non-test source files, with their paths.
func (p *Package) Files() []string {
	var out []string
	for _, f := range append(slices.Clone(p.GoFiles), p.CgoFiles...) {
		out = append(out, filepath.Join(p.Dir, f))
	}
	return out
}

var (
	loadOnce sync.Once
	loaded   []*Package
	loadErr  error
)

// Packages lists the module's packages (./... and the fixture generators
// under testdata/), once per test binary.
func Packages(t testing.TB) []*Package {
	t.Helper()
	loadOnce.Do(func() { loaded, loadErr = list() })
	if loadErr != nil {
		t.Fatal(loadErr)
	}
	return loaded
}

func list() ([]*Package, error) {
	root, err := moduleRoot()
	if err != nil {
		return nil, err
	}
	cmd := exec.Command("go", "list", "-json", Module+"/...")
	cmd.Dir = root
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("archtest: go list: %w: %s", err, stderr.String())
	}
	var pkgs []*Package
	dec := json.NewDecoder(bytes.NewReader(out))
	for {
		var p Package
		if err := dec.Decode(&p); errors.Is(err, io.EOF) {
			break
		} else if err != nil {
			return nil, fmt.Errorf("archtest: go list output: %w", err)
		}
		pkgs = append(pkgs, &p)
	}
	return pkgs, nil
}

func moduleRoot() (string, error) {
	out, err := exec.Command("go", "env", "GOMOD").Output()
	if err != nil {
		return "", fmt.Errorf("archtest: go env GOMOD: %w", err)
	}
	mod := strings.TrimSpace(string(out))
	if mod == "" || mod == "/dev/null" {
		return "", errors.New("archtest: not inside the module")
	}
	return filepath.Dir(mod), nil
}

// Under is the packages whose path (without the module) is prefix or is
// below it.
func Under(pkgs []*Package, prefix string) []*Package {
	var out []*Package
	for _, p := range pkgs {
		if r := p.Rel(); r == prefix || strings.HasPrefix(r, prefix+"/") {
			out = append(out, p)
		}
	}
	return out
}

// File is one parsed source file.
type File struct {
	Path string
	Fset *token.FileSet
	AST  *ast.File
	Pkg  *Package
}

// Pos is f's position of n as "internal/tui/app.go:12".
func (f *File) Pos(n ast.Node) string {
	p := f.Fset.Position(n.Pos())
	rel := p.Filename
	if i := strings.Index(rel, "/internal/"); i >= 0 {
		rel = rel[i+1:]
	} else if i := strings.Index(rel, "/cmd/"); i >= 0 {
		rel = rel[i+1:]
	}
	return fmt.Sprintf("%s:%d", rel, p.Line)
}

// Parse parses the non-test files of pkgs.
func Parse(t testing.TB, pkgs []*Package) []*File {
	t.Helper()
	var out []*File
	for _, p := range pkgs {
		for _, path := range p.Files() {
			fset := token.NewFileSet()
			af, err := parser.ParseFile(fset, path, nil, parser.SkipObjectResolution)
			if err != nil {
				t.Fatalf("archtest: %s: %v", path, err)
			}
			out = append(out, &File{Path: path, Fset: fset, AST: af, Pkg: p})
		}
	}
	return out
}

// ImportName is the name f refers to the package path by ("" when f does
// not import it): its alias, or the path's last element.
func (f *File) ImportName(path string) string {
	for _, im := range f.AST.Imports {
		if strings.Trim(im.Path.Value, `"`) != path {
			continue
		}
		if im.Name != nil {
			return im.Name.Name
		}
		return path[strings.LastIndex(path, "/")+1:]
	}
	return ""
}

// Calls is every call in f of the form name.Sel(…) where name is the
// package imported from path, with sel among sels (any, when sels is
// empty).
func (f *File) Calls(path string, sels ...string) []*ast.CallExpr {
	name := f.ImportName(path)
	if name == "" || name == "_" || name == "." {
		return nil
	}
	var out []*ast.CallExpr
	ast.Inspect(f.AST, func(n ast.Node) bool {
		ce, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		se, ok := ce.Fun.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		if id, ok := se.X.(*ast.Ident); ok && id.Name == name && (len(sels) == 0 || slices.Contains(sels, se.Sel.Name)) {
			out = append(out, ce)
		}
		return true
	})
	return out
}

// Exceptions are the allowed breaks of one invariant, each under the
// finding (RV-…) that decides it. A key is a package path without the
// module, or "pkg -> import" for an import.
type Exceptions map[string]string

// Check fails t for each violation not in ex, and for each exception that
// no longer happens (the fix landed: remove it, and the finding's skip).
func Check(t testing.TB, rule string, violations map[string][]string, ex Exceptions) {
	t.Helper()
	keys := make([]string, 0, len(violations))
	for k := range violations {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys {
		if id, ok := ex[k]; ok {
			t.Logf("%s: %s is allowed under %s", rule, k, id)
			continue
		}
		t.Errorf("%s: %s\n\t%s", rule, k, strings.Join(violations[k], "\n\t"))
	}
	stale := make([]string, 0, len(ex))
	for k := range ex {
		if _, ok := violations[k]; !ok {
			stale = append(stale, k)
		}
	}
	slices.Sort(stale)
	for _, k := range stale {
		t.Errorf("%s: the exception %s (%s) no longer happens: remove it", rule, k, ex[k])
	}
}
