package archtest

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// viewsForbidden are the packages a view (internal/tui/views/...) never
// imports: file and process I/O, the index and the stores, the engines
// and whatever starts or talks to a plugin or an agent (CLAUDE.md
// "Architecture invariants"; views draw what the App gives them).
var viewsForbidden = []string{
	"os", "os/exec", "io/fs", "net", "net/http", "database/sql", "syscall", "unsafe",
	"staticbench/internal/index", "staticbench/internal/corpus", "staticbench/internal/chaff",
	"staticbench/internal/cases", "staticbench/internal/recent", "staticbench/internal/config",
	"staticbench/internal/engine", "staticbench/internal/engine/adapters", "staticbench/internal/engine/yarax",
	"staticbench/internal/analyze", "staticbench/internal/scan", "staticbench/internal/probe",
	"staticbench/internal/rulesets", "staticbench/internal/ruletest", "staticbench/internal/publish",
	"staticbench/internal/upkeep", "staticbench/internal/derive", "staticbench/internal/llm",
	"staticbench/internal/llm/agentcli", "staticbench/internal/llm/llmstore", "staticbench/internal/llm/assist",
	"staticbench/internal/plugin/engines", "staticbench/internal/plugin/viewhost", "staticbench/internal/plugin/xform",
	"staticbench/internal/rpc", "staticbench/internal/buffer/mmap",
	"staticbench/internal/abdiff", "staticbench/internal/wizard/wizhome",
}

// TestViewsImports: a view imports no I/O, store, engine, plugin host or
// agent package directly.
func TestViewsImports(t *testing.T) {
	v := map[string][]string{}
	for _, p := range Under(Packages(t), "internal/tui/views") {
		for _, im := range p.Imports {
			if slices.Contains(viewsForbidden, im) {
				k := p.Rel() + " -> " + strings.TrimPrefix(im, Module+"/")
				v[k] = append(v[k], "imported")
			}
		}
	}
	// The views take row and report types from leaf packages (ADR 0003):
	// index/pivotrow, scan/plan, ruletest/report,
	// abdiff/report, publish/entry, chaff/verdict, rulesets/rulesrc.
	Check(t, "a view imports", v, nil)
}

// TestRVARCH003ViewsDoNotReachStorage: no view reaches the index, SQLite,
// the YARA-X binding or a store or engine package through any chain of
// imports, so a view is built and tested without cgo or a database, and
// the compiler stops a view from opening the index or publishing a rule
// (ADR 0003). The leaves the views take their types from hold the same.
func TestRVARCH003ViewsDoNotReachStorage(t *testing.T) {
	heavy := []string{"database/sql", "github.com/mattn/go-sqlite3", "github.com/VirusTotal/yara-x/go",
		"staticbench/internal/index", "staticbench/internal/engine/yarax", "staticbench/internal/rulesets",
		"staticbench/internal/scan", "staticbench/internal/ruletest", "staticbench/internal/abdiff",
		"staticbench/internal/publish", "staticbench/internal/chaff", "staticbench/internal/corpus",
		"staticbench/internal/wizard/wizhome", "staticbench/internal/analyze"}
	pkgs := Under(Packages(t), "internal/tui/views")
	for _, leaf := range []string{"internal/index/pivotrow", "internal/scan/plan", "internal/ruletest/report",
		"internal/abdiff/report", "internal/publish/entry", "internal/chaff/verdict", "internal/rulesets/rulesrc", "internal/wizard"} {
		l := Under(Packages(t), leaf)
		if len(l) == 0 {
			t.Errorf("no leaf package %s", leaf)
		}
		pkgs = append(pkgs, l[0])
	}
	for _, p := range pkgs {
		for _, d := range p.Deps {
			if slices.Contains(heavy, d) {
				t.Errorf("%s reaches %s", p.Rel(), d)
			}
		}
		if len(p.CgoFiles) > 0 {
			t.Errorf("%s has cgo files", p.Rel())
		}
	}
}

// TestProcessStarts: a child process is started only by the adapters
// that own one (FLOSS and yr behind the engine adapters, the agent CLIs,
// the plugin supervisor, git for rule sets, the clipboard tool) and by
// test helpers that build fixtures. capa and FLOSS are reached only
// through their adapters (CLAUDE.md "Hard constraints").
func TestProcessStarts(t *testing.T) {
	allowed := []string{
		"internal/engine/adapters",           // floss
		"internal/engine/yarax",              // yr dump, the pinned YARA-X CLI
		"internal/llm/agentcli",              // the agent CLIs
		"internal/plugin",                    // the plugin supervisor
		"internal/rulesets",                  // git
		"internal/tui",                       // clip.go: the system clipboard tool
		"internal/engine/adapters/flosstest", // test helpers: go build of a fixture
		"internal/llm/agentcli/agenttest",
		"internal/plugin/plugintest",
		"internal/worker/workertest", // the sandbox probe: /bin/echo, which the sandbox must refuse
		"tools/homestat",
		"tools/keylat",      // the R3 pty harness: the binary under test, ps and vmmap
		"internal/archtest", // go list, for these tests
		"tools/fuzztargets", // go list, for make fuzz's list
		"tools/checkpublic", // git ls-files, for make check-public
	}
	v := map[string][]string{}
	for _, f := range Parse(t, Packages(t)) {
		calls := f.Calls("os/exec", "Command", "CommandContext")
		calls = append(calls, f.Calls("os", "StartProcess")...)
		calls = append(calls, f.Calls("syscall", "Exec", "ForkExec", "StartProcess")...)
		if len(calls) == 0 || slices.Contains(allowed, f.Pkg.Rel()) {
			continue
		}
		for _, c := range calls {
			v[f.Pkg.Rel()] = append(v[f.Pkg.Rel()], f.Pos(c))
		}
	}
	Check(t, "a process is started in", v, nil)

	// In the TUI package, only clip.go starts one.
	for _, f := range Parse(t, Under(Packages(t), "internal/tui")) {
		if f.Pkg.Rel() == "internal/tui" && !strings.HasSuffix(f.Path, "/clip.go") && len(f.Calls("os/exec")) > 0 {
			t.Errorf("%s starts a process: only clip.go does, for the clipboard", f.Path)
		}
	}
}

// TestPluginStarts: a plugin is started only through internal/plugin, by
// the three hosts that put the plugins that are on to use (CLAUDE.md
// "Hard constraints"). plugin.Check is the Settings screen's [check],
// which starts a plugin that is on. internal/worker starts no plugin:
// it uses the supervisor for staticbench's own scan worker (a Program,
// ADR 0005).
func TestPluginStarts(t *testing.T) {
	hosts := []string{"internal/plugin", "internal/plugin/engines", "internal/plugin/viewhost", "internal/plugin/xform", "internal/plugin/plugintest", "internal/worker"}
	checkers := []string{"cmd/staticbench", "internal/tui"} // plugin.Check: the CLI's plugin check, Settings' [check]
	v := map[string][]string{}
	for _, f := range Parse(t, Packages(t)) {
		rel := f.Pkg.Rel()
		if slices.Contains(hosts, rel) {
			continue
		}
		for _, c := range f.Calls(Module+"/internal/plugin", "Start", "StartWASM") {
			v[rel] = append(v[rel], f.Pos(c)+" plugin.Start")
		}
		if !slices.Contains(checkers, rel) {
			for _, c := range f.Calls(Module+"/internal/plugin", "Check") {
				v[rel] = append(v[rel], f.Pos(c)+" plugin.Check")
			}
		}
	}
	Check(t, "a plugin is started in", v, nil)
}

// TestHomeFromCommand: the staticbench home and its config are found
// only by the command (config.Load reads STATICBENCH_HOME and $HOME) and
// passed down; no internal package reads them itself.
func TestHomeFromCommand(t *testing.T) {
	v := map[string][]string{}
	for _, f := range Parse(t, Under(Packages(t), "internal")) {
		rel := f.Pkg.Rel()
		if rel == "internal/config" || rel == "internal/archtest" {
			continue
		}
		for _, c := range f.Calls(Module+"/internal/config", "Load", "Home") {
			v[rel] = append(v[rel], f.Pos(c))
		}
		for _, c := range f.Calls("os", "Getenv", "LookupEnv") {
			if len(c.Args) == 1 {
				if lit, ok := c.Args[0].(*ast.BasicLit); ok && strings.Contains(lit.Value, "STATICBENCH") {
					v[rel] = append(v[rel], f.Pos(c))
				}
				if sel, ok := c.Args[0].(*ast.SelectorExpr); ok && sel.Sel.Name == "EnvHome" {
					v[rel] = append(v[rel], f.Pos(c))
				}
			}
		}
	}
	Check(t, "the home is found in", v, nil)
}

// evidenceMakers are the packages that make Evidence: the engines (the
// adapters, the format parsers they run, a plugin engine's emit), the
// triage open (data tables, constants and stack strings, through the
// code packages it calls), the result cache that replays them, and
// the Queue tests' stand-in YARA-X slot (an engine).
var evidenceMakers = []string{
	"internal/engine/adapters", "internal/parsers/obj", "internal/plugin",
	"internal/triage", "internal/code/hood", "internal/engine", "internal/queue/queuetest",
}

// TestEvidenceMakers: Evidence no engine sends is made by internal/triage
// (and the code packages it calls), so the CLI prints what the TUI holds
// (CLAUDE.md, TestTriageParity). Nothing in internal/tui makes Evidence.
func TestEvidenceMakers(t *testing.T) {
	v := map[string][]string{}
	for _, f := range Parse(t, Packages(t)) {
		rel := f.Pkg.Rel()
		if slices.Contains(evidenceMakers, rel) || rel == "internal/evidence" {
			continue
		}
		for _, c := range f.Calls(Module+"/internal/evidence", "New") {
			v[rel] = append(v[rel], f.Pos(c))
		}
		ast.Inspect(f.AST, func(n ast.Node) bool {
			cl, ok := n.(*ast.CompositeLit)
			if !ok {
				return true
			}
			if se, ok := cl.Type.(*ast.SelectorExpr); ok && se.Sel.Name == "Evidence" {
				if id, ok := se.X.(*ast.Ident); ok && id.Name == f.ImportName(Module+"/internal/evidence") && hasKey(cl) {
					v[rel] = append(v[rel], f.Pos(cl))
				}
			}
			return true
		})
	}
	// The agent's llm-injection-text strings are made by
	// triage.InjectionEvidence, which a turn calls.
	Check(t, "Evidence is made in", v, nil)
}

// hasKey reports whether a composite literal sets a Key: Evidence with
// an identity, not a scratch value made to compute spans with.
func hasKey(cl *ast.CompositeLit) bool {
	for _, e := range cl.Elts {
		if kv, ok := e.(*ast.KeyValueExpr); ok {
			if id, ok := kv.Key.(*ast.Ident); ok && id.Name == "Key" {
				return true
			}
		}
	}
	return false
}

// engineNames are the implementations behind the slots. A view knows
// slots (the Evidence panel's sections) and Kinds, never which adapter
// filled a slot.
var engineNames = []string{"floss", "strx", "capa", "yara-x", "yarax-dump", "dump", "hidden-pe", "llm"}

// TestViewsDoNotBranchOnEngine: no view compares an Evidence's or an
// engine status's Source, Engine or Impl with a name (CLAUDE.md "One
// Evidence type for every engine").
func TestViewsDoNotBranchOnEngine(t *testing.T) {
	v := map[string][]string{}
	for _, f := range Parse(t, Under(Packages(t), "internal/tui/views")) {
		for _, pos := range engineBranches(f) {
			v[f.Pkg.Rel()] = append(v[f.Pkg.Rel()], pos)
		}
	}
	Check(t, "a view branches on the engine in", v, nil)
}

// TestRVARCH005CoreDoesNotReadGapText: outside the engine adapters, no
// code compares a Gap's Detail text or an engine status's Impl: what a
// gap means is in its Reason (a new reason, if one is missing).
func TestRVARCH005CoreDoesNotReadGapText(t *testing.T) {
	for _, f := range Parse(t, Under(Packages(t), "internal")) {
		if strings.HasPrefix(f.Pkg.Rel(), "internal/engine") {
			continue
		}
		for _, pos := range engineBranches(f) {
			t.Errorf("%s compares an engine name", pos)
		}
		ast.Inspect(f.AST, func(n ast.Node) bool {
			if ce, ok := n.(*ast.CallExpr); ok && len(ce.Args) == 2 {
				if se, ok := ce.Args[0].(*ast.SelectorExpr); ok && se.Sel.Name == "Detail" {
					t.Errorf("%s reads a gap's Detail text", f.Pos(ce))
				}
			}
			return true
		})
	}
}

// engineBranches is each place in f that compares a .Source, .Engine or
// .Impl with one of engineNames, by == / != or a switch case.
func engineBranches(f *File) []string {
	var out []string
	named := func(e ast.Expr) bool {
		lit, ok := e.(*ast.BasicLit)
		if !ok || lit.Kind != token.STRING {
			return false
		}
		s, err := strconv.Unquote(lit.Value)
		return err == nil && slices.Contains(engineNames, s)
	}
	engineField := func(e ast.Expr) bool {
		se, ok := e.(*ast.SelectorExpr)
		return ok && (se.Sel.Name == "Source" || se.Sel.Name == "Engine" || se.Sel.Name == "Impl")
	}
	ast.Inspect(f.AST, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.BinaryExpr:
			if (x.Op == token.EQL || x.Op == token.NEQ) &&
				((engineField(x.X) && named(x.Y)) || (engineField(x.Y) && named(x.X))) {
				out = append(out, f.Pos(x))
			}
		case *ast.SwitchStmt:
			if x.Tag == nil || !engineField(x.Tag) {
				return true
			}
			for _, s := range x.Body.List {
				for _, e := range s.(*ast.CaseClause).List {
					if named(e) {
						out = append(out, f.Pos(e))
					}
				}
			}
		}
		return true
	})
	return out
}

// TestOneTOMLDecoder: TOML is decoded only by internal/tomlsafe, which
// bounds its nesting first (nested inline tables took 35.6 s
// for one 64 KiB manifest). Encoding is anyone's.
func TestOneTOMLDecoder(t *testing.T) {
	v := map[string][]string{}
	for _, f := range Parse(t, Packages(t)) {
		rel := f.Pkg.Rel()
		if rel == "internal/tomlsafe" || strings.HasSuffix(f.Path, "_test.go") {
			continue
		}
		for _, c := range f.Calls("github.com/BurntSushi/toml", "Decode", "DecodeFile", "DecodeFS", "Unmarshal", "NewDecoder") {
			v[rel] = append(v[rel], f.Pos(c))
		}
	}
	Check(t, "TOML is decoded outside internal/tomlsafe in", v, nil)
}

// TestRVCONC003TabJobsUseTheirContext: a job the TUI starts on the bus
// is given a context (its tab's, or the session's for the App's own
// jobs: ADR 0001), never the background's, and takes the context it is
// given instead of discarding it, so closing the tab stops it.
func TestRVCONC003TabJobsUseTheirContext(t *testing.T) {
	for _, f := range Parse(t, Under(Packages(t), "internal/tui")) {
		if f.Pkg.Rel() != "internal/tui" || strings.HasSuffix(f.Path, "_test.go") {
			continue
		}
		ast.Inspect(f.AST, func(n ast.Node) bool {
			ce, ok := n.(*ast.CallExpr)
			if !ok || len(ce.Args) != 3 {
				return true
			}
			if se, ok := ce.Fun.(*ast.SelectorExpr); !ok || se.Sel.Name != "Go" {
				return true
			}
			fl, ok := ce.Args[2].(*ast.FuncLit)
			if !ok || len(fl.Type.Params.List) == 0 {
				return true
			}
			if c, ok := ce.Args[0].(*ast.CallExpr); ok {
				if se, ok := c.Fun.(*ast.SelectorExpr); ok && (se.Sel.Name == "Background" || se.Sel.Name == "TODO") {
					t.Errorf("%s: the job runs under the background context", f.Pos(ce))
				}
			}
			p := fl.Type.Params.List[0]
			if len(p.Names) == 0 || p.Names[0].Name == "_" {
				t.Errorf("%s: the job discards its context", f.Pos(ce))
			}
			return true
		})
	}
}

// TestRVARCH001NoUIWriteOnUIGoroutine: the TUI reads and writes ui.toml
// in a job or in its one writer (ADR 0004), never in an Update (CLAUDE.md
// "Nothing on the UI goroutine does I/O"): config.WriteUI and ReadUI are
// called only inside a function literal (a tea.Cmd or a bus job) or by
// the writer's file operations (uiwriter.go's diskUI, run on the
// writer's goroutine).
func TestRVARCH001NoUIWriteOnUIGoroutine(t *testing.T) {
	for _, f := range Parse(t, Under(Packages(t), "internal/tui")) {
		for _, d := range f.AST.Decls {
			fd, ok := d.(*ast.FuncDecl)
			if !ok || fd.Body == nil {
				continue
			}
			if strings.HasSuffix(f.Path, "/internal/tui/uiwriter.go") && fd.Recv != nil && len(fd.Recv.List) == 1 {
				if id, ok := fd.Recv.List[0].Type.(*ast.Ident); ok && id.Name == "diskUI" {
					continue
				}
			}
			for _, pos := range directCalls(f, fd.Body, Module+"/internal/config", "WriteUI", "ReadUI") {
				t.Errorf("%s: %s reads or writes ui.toml where it is called", pos, fd.Name.Name)
			}
		}
	}
}

// directCalls is the calls of path.sel in body that are not inside a
// function literal.
func directCalls(f *File, body *ast.BlockStmt, path string, sels ...string) []string {
	name := f.ImportName(path)
	if name == "" {
		return nil
	}
	var out []string
	ast.Inspect(body, func(n ast.Node) bool {
		if _, ok := n.(*ast.FuncLit); ok {
			return false
		}
		ce, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		if se, ok := ce.Fun.(*ast.SelectorExpr); ok {
			if id, ok := se.X.(*ast.Ident); ok && id.Name == name && slices.Contains(sels, se.Sel.Name) {
				out = append(out, f.Pos(ce))
			}
		}
		return true
	})
	return out
}

// TestRVARCH002OneAtomicWrite: a file is written in place only through
// internal/fsutil (ADR 0004), which names its temporary file uniquely,
// syncs it before the rename (unless the store can be rebuilt: NoSync)
// and syncs the folder after; a move of what is already written (a
// draft installed, a build put in place, a rule switched off) is
// fsutil.Move or MoveIn. Nothing else renames, through os or an os.Root,
// and nothing writes to a fixed "path.tmp".
func TestRVARCH002OneAtomicWrite(t *testing.T) {
	helpers := []string{"internal/archtest", "internal/plugin/plugintest", "internal/engine/adapters/flosstest",
		"internal/llm/agentcli/agenttest", "internal/llm/llmtest", "internal/parsers/internal/parsetest", "internal/similarity/nn/nntest"}
	v := map[string][]string{}
	var pkgs []*Package
	pkgs = append(pkgs, Under(Packages(t), "internal")...)
	pkgs = append(pkgs, Under(Packages(t), "cmd")...)
	for _, f := range Parse(t, pkgs) {
		rel := f.Pkg.Rel()
		if rel == "internal/fsutil" || slices.Contains(helpers, rel) {
			continue
		}
		for _, c := range f.Calls("os", "Rename") {
			v[rel] = append(v[rel], f.Pos(c)+" os.Rename")
		}
		ast.Inspect(f.AST, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.CallExpr:
				// root.Rename(…) on an os.Root: a method named Rename with
				// two arguments, on anything but the os package.
				if se, ok := x.Fun.(*ast.SelectorExpr); ok && se.Sel.Name == "Rename" && len(x.Args) == 2 {
					if id, ok := se.X.(*ast.Ident); !ok || id.Name != f.ImportName("os") {
						v[rel] = append(v[rel], f.Pos(x)+" Rename")
					}
				}
			case *ast.BinaryExpr:
				// path + ".tmp": a fixed temporary name two writers share.
				if lit, ok := x.Y.(*ast.BasicLit); ok && x.Op == token.ADD && lit.Kind == token.STRING && lit.Value == `".tmp"` {
					v[rel] = append(v[rel], f.Pos(x)+` + ".tmp"`)
				}
			}
			return true
		})
	}
	Check(t, "a file is renamed into place outside internal/fsutil in", v, nil)
}

// TestRVARCH007PooledRulesAreThePools: a rulesets.Pool owns the Rules it
// is given (its Close destroys them once no scan uses them), so no
// function that hands Rules to a pool (NewPool, NewPoolWith,
// scan.FromCompiled) destroys Rules itself.
func TestRVARCH007PooledRulesAreThePools(t *testing.T) {
	v := map[string][]string{}
	var pkgs []*Package
	pkgs = append(pkgs, Under(Packages(t), "internal")...)
	pkgs = append(pkgs, Under(Packages(t), "cmd")...)
	for _, f := range Parse(t, pkgs) {
		if f.Pkg.Rel() == "internal/rulesets" {
			continue // the pool itself
		}
		for _, d := range f.AST.Decls {
			fd, ok := d.(*ast.FuncDecl)
			if !ok || fd.Body == nil {
				continue
			}
			var pools, destroys []string
			ast.Inspect(fd.Body, func(n ast.Node) bool {
				ce, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				se, ok := ce.Fun.(*ast.SelectorExpr)
				if !ok {
					return true
				}
				switch se.Sel.Name {
				case "NewPool", "NewPoolWith", "FromCompiled":
					pools = append(pools, f.Pos(ce))
				case "Destroy":
					if in, ok := se.X.(*ast.SelectorExpr); ok && in.Sel.Name == "Yara" {
						destroys = append(destroys, f.Pos(ce))
					}
				}
				return true
			})
			if len(pools) > 0 && len(destroys) > 0 {
				v[f.Pkg.Rel()] = append(v[f.Pkg.Rel()], fd.Name.Name+": "+strings.Join(destroys, ", "))
			}
		}
	}
	Check(t, "Rules a pool owns are destroyed in", v, nil)
}

// TestRVARCH008ViewsHaveNoSettingsVars: a view's settings are fields of
// its options, not package variables that tests set (parallel tests that
// set one would race): no view package declares an exported variable
// but an error value.
func TestRVARCH008ViewsHaveNoSettingsVars(t *testing.T) {
	v := map[string][]string{}
	for _, f := range Parse(t, Under(Packages(t), "internal/tui/views")) {
		for _, d := range f.AST.Decls {
			gd, ok := d.(*ast.GenDecl)
			if !ok || gd.Tok != token.VAR {
				continue
			}
			for _, s := range gd.Specs {
				for _, n := range s.(*ast.ValueSpec).Names {
					if n.IsExported() && !strings.HasPrefix(n.Name, "Err") {
						v[f.Pkg.Rel()] = append(v[f.Pkg.Rel()], f.Pos(n)+" var "+n.Name)
					}
				}
			}
		}
	}
	Check(t, "a view has a package variable in", v, nil)
}

// TestADR0002FeaturesThroughTheShell holds the App split (ADR 0002) as far
// as it has gone: a message type a feature owns (it has a feature()
// method) is not a case of App.update's type switch, since the App routes
// it to its owner; and a feature controller (a type named *Ctl) holds no
// *App, only the shell and the host methods it still needs.
func TestADR0002FeaturesThroughTheShell(t *testing.T) {
	files := Parse(t, Under(Packages(t), "internal/tui"))
	owned := map[string]bool{}
	for _, f := range files {
		if f.Pkg.Rel() != "internal/tui" {
			continue
		}
		for _, d := range f.AST.Decls {
			if fd, ok := d.(*ast.FuncDecl); ok && fd.Recv != nil && fd.Name.Name == "feature" {
				if id, ok := fd.Recv.List[0].Type.(*ast.Ident); ok {
					owned[id.Name] = true
				}
			}
		}
	}
	if !owned["finderMsg"] {
		t.Error("the finder's messages have no owner")
	}
	v := map[string][]string{}
	for _, f := range files {
		if f.Pkg.Rel() != "internal/tui" {
			continue
		}
		for _, d := range f.AST.Decls {
			switch d := d.(type) {
			case *ast.FuncDecl:
				if d.Name.Name != "update" || d.Recv == nil || d.Body == nil {
					continue
				}
				ast.Inspect(d.Body, func(n ast.Node) bool {
					ts, ok := n.(*ast.TypeSwitchStmt)
					if !ok {
						return true
					}
					for _, s := range ts.Body.List {
						for _, e := range s.(*ast.CaseClause).List {
							if id, ok := e.(*ast.Ident); ok && owned[id.Name] {
								v["update"] = append(v["update"], f.Pos(e)+" case "+id.Name)
							}
						}
					}
					return false // only the outer switch
				})
			case *ast.GenDecl:
				for _, s := range d.Specs {
					ts, ok := s.(*ast.TypeSpec)
					if !ok || !strings.HasSuffix(ts.Name.Name, "Ctl") {
						continue
					}
					st, ok := ts.Type.(*ast.StructType)
					if !ok {
						continue
					}
					for _, fl := range st.Fields.List {
						if se, ok := fl.Type.(*ast.StarExpr); ok {
							if id, ok := se.X.(*ast.Ident); ok && id.Name == "App" {
								v[ts.Name.Name] = append(v[ts.Name.Name], f.Pos(fl)+" holds *App")
							}
						}
					}
				}
			}
		}
	}
	Check(t, "the App split (ADR 0002) is broken in", v, nil)
}

// TestRVCONC001OneARM64Decoder: ARM64 is decoded by the patched copy of
// x/arch's arm64asm in third_party/arm64asm, never upstream's, whose
// Decode writes a package-level slice on every call and races when
// sections are decoded in parallel. Test files are held
// too, since the race detector runs them. When upstream drops the write,
// this test names the import to change back (third_party/arm64asm/PATCH.md).
func TestRVCONC001OneARM64Decoder(t *testing.T) {
	const upstream = "golang.org/x/arch/arm64/arm64asm"
	v := map[string][]string{}
	for _, p := range Packages(t) {
		if slices.Contains(p.Deps, upstream) {
			v[p.Rel()] = append(v[p.Rel()], "depends on "+upstream)
		}
		tests, _ := filepath.Glob(filepath.Join(p.Dir, "*_test.go"))
		for _, path := range tests {
			af, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.ImportsOnly)
			if err != nil {
				t.Fatal(err)
			}
			for _, im := range af.Imports {
				if strings.Trim(im.Path.Value, `"`) == upstream {
					v[p.Rel()] = append(v[p.Rel()], filepath.Base(path))
				}
			}
		}
	}
	Check(t, "upstream arm64asm is used in", v, nil)
}

// timeLayout finds Go's reference time in a string literal: a layout.
var timeLayout = regexp.MustCompile(`2006-01|2006/01|2006\.01|20060102|Jan _?2|0?2 Jan|15:04|150405|03:04`)

// timeLayoutConsts are the time package's own layouts.
var timeLayoutConsts = []string{"Layout", "ANSIC", "UnixDate", "RubyDate", "RFC822", "RFC822Z", "RFC850", "RFC1123", "RFC1123Z",
	"RFC3339", "RFC3339Nano", "Kitchen", "Stamp", "StampMilli", "StampMicro", "StampNano", "DateTime", "DateOnly", "TimeOnly"}

// TestOneTimeFormatter is the time pivots' rule: a sample's time is
// drawn by internal/evidence/stamp.go (evidence.Stamp) and nowhere else,
// in full, so a time cut to the minute or the day cannot come back. No
// other file has a time layout, as a literal or as one of the time
// package's. The exceptions are not a sample's times: the app's own
// clock (when a backup was made, when a line was said), a file's name,
// and the date in a rule's meta. Each is one layout in one file.
func TestOneTimeFormatter(t *testing.T) {
	const (
		clock = "the app's own clock, not a sample's time"
		name  = "a file or thread name"
		meta  = "the date in a rule's meta, which is a day"
	)
	ex := Exceptions{
		`cmd/staticbench/indexcmd.go "2006-01-02 15:04"`:           clock,
		`cmd/staticbench/llm_answers.go "2006-01-02 15:04"`:        clock,
		`cmd/staticbench/storage.go "2006-01-02 15:04"`:            clock,
		`internal/tui/settings.go "2006-01-02 15:04"`:              clock,
		`internal/tui/settings.go "15:04"`:                         clock,
		`internal/tui/storage.go "2006-01-02 15:04"`:               clock,
		`internal/tui/storage.go "15:04"`:                          clock,
		`internal/tui/settingsrules.go "15:04"`:                    clock,
		`internal/tui/uxcmds.go "15:04:05"`:                        clock,
		`internal/tui/askpage.go "2006-01-02"`:                     clock,
		`internal/tui/openpick.go "15:04"`:                         clock,
		`internal/tui/openpick.go "Jan 2"`:                         clock,
		`internal/tui/openpick.go "Jan 2 2006"`:                    clock,
		`internal/tui/wizard.go time.DateOnly`:                     meta,
		`internal/wizard/schema.go time.DateOnly`:                  meta,
		`internal/publish/details.go time.DateOnly`:                meta,
		`internal/publish/version.go time.DateOnly`:                meta,
		`internal/publish/export.go time.DateOnly`:                 meta,
		`internal/publish/publish.go time.DateOnly`:                meta,
		`internal/llm/llmstore/thread.go "20060102T150405"`:        name,
		`internal/llm/agentcli/run.go "20060102T150405.000000000"`: name,
		`internal/chaff/builds.go "20060102T150405Z"`:              name,
	}
	v := map[string][]string{}
	for _, f := range Parse(t, Packages(t)) {
		rel := f.Pos(f.AST)
		rel = rel[:strings.LastIndexByte(rel, ':')]
		if rel == "internal/evidence/stamp.go" {
			continue
		}
		tm := f.ImportName("time")
		ast.Inspect(f.AST, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.BasicLit:
				if x.Kind != token.STRING {
					return true
				}
				s, err := strconv.Unquote(x.Value)
				if err != nil || !timeLayout.MatchString(s) {
					return true
				}
				k := fmt.Sprintf("%s %q", rel, s)
				v[k] = append(v[k], f.Pos(x))
			case *ast.SelectorExpr:
				if id, ok := x.X.(*ast.Ident); ok && tm != "" && id.Name == tm && slices.Contains(timeLayoutConsts, x.Sel.Name) {
					k := rel + " time." + x.Sel.Name
					v[k] = append(v[k], f.Pos(x))
				}
			}
			return true
		})
	}
	Check(t, "a time layout outside internal/evidence/stamp.go (use evidence.Stamp) in", v, ex)
}
