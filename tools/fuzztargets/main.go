// Command fuzztargets lists every fuzz target of the module, one
// "<import path> <name>" line each, sorted: what `make fuzz` runs.
// The list is read from the code, so a new
// target cannot be left out of `make fuzz`, as 19 once were.
// It reads the test files of every package `go list` gives for the
// patterns (by default the module's and its testdata/ generators');
// nothing is built or run. It fails when it finds no target, or when a
// test file declares a Fuzz function it cannot read as one
// (func FuzzX(f *testing.F)), so a target is never skipped in silence.
//
//	go run ./tools/fuzztargets [patterns…]
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

// DefaultPatterns are the packages make check builds (the Makefile's PKGS).
var DefaultPatterns = []string{"./...", "./testdata/..."}

// Target is one fuzz target.
type Target struct {
	Pkg  string // import path
	Dir  string // the package's folder
	Name string // FuzzX
}

func main() {
	patterns := os.Args[1:]
	if len(patterns) == 0 {
		patterns = DefaultPatterns
	}
	ts, err := List(patterns)
	if err != nil {
		fmt.Fprintln(os.Stderr, "fuzztargets:", err)
		os.Exit(1)
	}
	for _, t := range ts {
		fmt.Println(t.Pkg, t.Name)
	}
}

// List is every fuzz target in the packages of patterns, by package and
// name.
func List(patterns []string) ([]Target, error) {
	cmd := exec.Command("go", append([]string{"list", "-json"}, patterns...)...) //nolint:gosec // G204: go list of the operator's own package patterns
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("go list: %w: %s", err, strings.TrimSpace(stderr.String()))
	}
	var ts []Target
	var bad []string
	dec := json.NewDecoder(bytes.NewReader(out))
	for {
		var p struct {
			ImportPath, Dir           string
			TestGoFiles, XTestGoFiles []string
		}
		if err := dec.Decode(&p); errors.Is(err, io.EOF) {
			break
		} else if err != nil {
			return nil, err
		}
		for _, f := range append(p.TestGoFiles, p.XTestGoFiles...) {
			path := filepath.Join(p.Dir, f)
			names, odd, err := inFile(path)
			if err != nil {
				return nil, err
			}
			for _, n := range names {
				ts = append(ts, Target{Pkg: p.ImportPath, Dir: p.Dir, Name: n})
			}
			for _, n := range odd {
				bad = append(bad, path+": "+n)
			}
		}
	}
	if len(bad) > 0 {
		return nil, fmt.Errorf("not read as fuzz targets (want func FuzzX(f *testing.F)): %s", strings.Join(bad, "; "))
	}
	if len(ts) == 0 {
		return nil, errors.New("no fuzz targets found")
	}
	slices.SortFunc(ts, func(a, b Target) int {
		return strings.Compare(a.Pkg+" "+a.Name, b.Pkg+" "+b.Name)
	})
	return ts, nil
}

// inFile is the fuzz targets of one test file, and the functions named
// as one (Fuzz and an upper-case letter or digit, as go test reads them)
// whose shape is not func(*testing.F).
func inFile(path string) (names, odd []string, err error) {
	af, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.SkipObjectResolution)
	if err != nil {
		return nil, nil, err
	}
	testing := ""
	for _, im := range af.Imports {
		if strings.Trim(im.Path.Value, `"`) == "testing" {
			testing = "testing"
			if im.Name != nil {
				testing = im.Name.Name
			}
		}
	}
	for _, d := range af.Decls {
		fn, ok := d.(*ast.FuncDecl)
		if !ok || fn.Recv != nil || !isFuzzName(fn.Name.Name) {
			continue
		}
		if takesF(fn, testing) {
			names = append(names, fn.Name.Name)
		} else {
			odd = append(odd, fn.Name.Name)
		}
	}
	return names, odd, nil
}

// isFuzzName is go test's rule: "Fuzz", then nothing or a rune that is
// not lower case.
func isFuzzName(n string) bool {
	rest, ok := strings.CutPrefix(n, "Fuzz")
	if !ok {
		return false
	}
	if rest == "" {
		return true
	}
	r, _ := utf8.DecodeRuneInString(rest)
	return !unicode.IsLower(r)
}

func takesF(fn *ast.FuncDecl, testing string) bool {
	ps := fn.Type.Params.List
	if testing == "" || fn.Type.Results != nil || len(ps) != 1 || len(ps[0].Names) > 1 {
		return false
	}
	star, ok := ps[0].Type.(*ast.StarExpr)
	if !ok {
		return false
	}
	sel, ok := star.X.(*ast.SelectorExpr)
	if !ok || sel.Sel.Name != "F" {
		return false
	}
	id, ok := sel.X.(*ast.Ident)
	return ok && id.Name == testing
}
