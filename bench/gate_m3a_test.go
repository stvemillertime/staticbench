package bench

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"

	"staticbench/internal/abdiff"
	"staticbench/internal/buffer"
	"staticbench/internal/cart"
	"staticbench/internal/cases"
	"staticbench/internal/code"
	"staticbench/internal/code/boiler"
	"staticbench/internal/code/codesig"
	"staticbench/internal/code/cryptoconst"
	"staticbench/internal/code/descent"
	"staticbench/internal/code/funcmap"
	"staticbench/internal/code/hood"
	"staticbench/internal/code/region"
	"staticbench/internal/code/rustmeta"
	"staticbench/internal/code/stackstr"
	"staticbench/internal/code/xref"
	"staticbench/internal/config"
	"staticbench/internal/corpus"
	"staticbench/internal/disasm"
	"staticbench/internal/engine"
	"staticbench/internal/engine/adapters"
	"staticbench/internal/engine/yarax"
	"staticbench/internal/evidence"
	"staticbench/internal/index"
	"staticbench/internal/parsers"
	"staticbench/internal/parsers/obj"
	"staticbench/internal/probe"
	"staticbench/internal/rulesets"
	"staticbench/internal/ruletest"
	"staticbench/internal/tui"
	"staticbench/internal/tui/views/dis"
	"staticbench/internal/tui/views/inspect"
	"staticbench/internal/wizard/wizhome"
	"staticbench/testdata/gen"
)

// The M3a gate. The exit criterion, on
// real x64 PEs: selecting a YARA-X hit lands on its enclosing function,
// highlighted; an import's xrefs list its calling functions; a
// function's masked rule reports mal/good counts from an on-demand
// corpus scan. Two tests check it:
//
//   - TestGateM3aCode, the library pass, per real binary (any format,
//     STATICBENCH_GATE_CODE_FILES, else the gate file): parse, function
//     map, xref scan (+ Rust crates), neighborhoods, region classifier and
//     detectors, each timed against its budget (scaled by size
//     over 2 MB); recursive descent of up to STATICBENCH_GATE_FUNCS map
//     functions, timed against 20 ms, with no instruction outside its
//     function; up to 200 of them signed (16 ms) and 16 of those
//     compiled with YARA-X, each of which must match its own sample.
//   - TestGateM3aLoop, the App the way an analyst drives it, with the
//     real engines, index, store and wizard tester on the gate file
//     (STATICBENCH_GATE_FILE): every YARA-X hit (prod's, and up to eight
//     gate code rules cut from the file's own functions, since prod's
//     rules match strings) through g F to its function, highlighted; a
//     data hit through its referencing functions; every import's xref
//     section against the scan; and g c on one function
//     (STATICBENCH_GATE_FUNC, else picked) over both corpora, against the
//     wizard test's 4 min budget.
//
// Against the real home they run only with STATICBENCH_GATE_M3A=1
// (`make gate-m3a GATE_FILE=…`). The gate code rules are compiled in a
// temporary copy of the rule sets; the real prod repo is only read, and
// the code scan writes no postings or probes. TestGateM3aSynthetic runs
// both on a generated home in `make check`. Samples are mapped read-only
// and parsed or scanned; nothing is executed.
const (
	gateM3aEnv       = "STATICBENCH_GATE_M3A"        // "1": the M3a gate against $STATICBENCH_HOME (or ~/.staticbench)
	gateCodeFilesEnv = "STATICBENCH_GATE_CODE_FILES" // real binaries for the library pass, ':'-separated
	gateFuncEnv      = "STATICBENCH_GATE_FUNC"       // the function g c signs: a hex VA (default: picked)
	gateFuncsEnv     = "STATICBENCH_GATE_FUNCS"      // map functions descended per file (default 2000)
	gateHitsEnv      = "STATICBENCH_GATE_HITS"       // YARA-X hits opened (default 200)

	gateCodeSet  = "m3agate" // the gate code rules' set (a temporary rule sets dir)
	descentGate  = 20 * time.Millisecond
	mapBudget    = 100 * time.Millisecond // function map and seeds, 2 MB PE
	detectGate   = 100 * time.Millisecond // region classifier and quick detectors, 2 MB PE
	signedMax    = 200                    // functions signed per file
	selfMatchMax = 16                     // signatures compiled and scanned against their own sample
)

// m3aGate is one gate target.
type m3aGate struct {
	paths     config.Paths
	file      string   // the x64 PE the exit criteria open
	codeFiles []string // the library pass
	fn        uint64   // g c's function; 0 = picked
	mo        func(testing.TB) yarax.ModuleOutput
	runs      int // timed runs per library stage
	maxFuncs  int
	maxHits   int
	timeout   time.Duration // the code scan
	// want, in the synthetic run: the code scan's minimum malware count.
	wantMal int
}

func envInt(t *testing.T, name string, def int) int {
	t.Helper()
	v := os.Getenv(name)
	if v == "" {
		return def
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 1 {
		t.Fatalf("%s=%q", name, v)
	}
	return n
}

func realM3aGate(t *testing.T) m3aGate {
	t.Helper()
	if os.Getenv(gateM3aEnv) != "1" {
		t.Skip("set " + gateM3aEnv + "=1 and " + gateFileEnv + " to run the M3a gate on the real home")
	}
	file := gateFile(t)
	paths, err := config.Load()
	if err != nil {
		t.Fatal(err)
	}
	g := m3aGate{paths: paths, file: file, mo: moduleOutput, runs: envInt(t, gateRunsEnv, 5),
		maxFuncs: envInt(t, gateFuncsEnv, 2000), maxHits: envInt(t, gateHitsEnv, 200), timeout: 15 * time.Minute}
	for _, p := range filepath.SplitList(os.Getenv(gateCodeFilesEnv)) {
		if p = strings.TrimSpace(p); p != "" {
			g.codeFiles = append(g.codeFiles, p)
		}
	}
	if len(g.codeFiles) == 0 {
		g.codeFiles = []string{file}
	}
	if v := os.Getenv(gateFuncEnv); v != "" {
		if g.fn, err = strconv.ParseUint(strings.TrimPrefix(strings.ToLower(v), "0x"), 16, 64); err != nil {
			t.Fatalf("%s=%q: %v", gateFuncEnv, v, err)
		}
	}
	return g
}

// TestGateM3aCode: the library pass on real binaries (opt-in).
func TestGateM3aCode(t *testing.T) { realM3aGate(t).checkCode(t) }

// TestGateM3aLoop: the exit criteria through the App on the gate file
// (opt-in).
func TestGateM3aLoop(t *testing.T) { realM3aGate(t).loop(t) }

// scaled is a "2 MB" budget for a file of size bytes: linear above 2 MiB.
func scaled(budget time.Duration, size int) time.Duration {
	if size <= 2<<20 {
		return budget
	}
	return time.Duration(float64(budget) * float64(size) / float64(2<<20))
}

// mapped maps path read-only and parses it, under buffer.Guard.
func mapped(tb testing.TB, path string) ([]byte, *obj.File, func()) {
	tb.Helper()
	data, closeFn, err := buffer.Map(path)
	if err != nil {
		tb.Fatal(err)
	}
	var f *obj.File
	var perr error
	if gerr := buffer.Guard(func() { f, perr = parsers.Parse(data) }); gerr != nil {
		perr = gerr
	}
	if f == nil {
		_ = closeFn()
		tb.Fatalf("%s: no native parse: %v", path, perr)
	}
	return data, f, func() { _ = closeFn() }
}

// codeStages is the library work one file (or fat slice) gets, as the
// funcmap, xrefs, hood and detectors jobs do it.
type codeStages struct {
	// fns are the functions the App checks pick from (gateFuncs).
	fns []code.Func
	m   *code.Model
	x   *xref.Index
	rs  *rustmeta.Result
	bo  *boiler.Result
}

func runStages(data []byte, f *obj.File) (codeStages, error) {
	var s codeStages
	err := buffer.Guard(func() {
		var err error
		if s.m, err = funcmap.Build(context.Background(), data, f); err != nil {
			return
		}
		if s.x, err = xref.Scan(data, f, s.m); err != nil {
			return
		}
		if s.rs = rustmeta.Label(data, f, s.m, s.x); s.rs != nil {
			s.m = s.m.WithCrates(s.rs.Crates, s.rs.Info)
		}
		var deps map[string]bool
		if s.rs != nil {
			deps = s.rs.Deps()
		}
		s.bo = boiler.Classify(data, f, s.m, deps)
	})
	if err == nil && s.m == nil {
		err = errors.New("no function map")
	}
	return s, err
}

// checkCode is the library pass over every code file.
func (g m3aGate) checkCode(t *testing.T) {
	for _, path := range g.codeFiles {
		t.Run(filepath.Base(path), func(t *testing.T) {
			data, f, done := mapped(t, path)
			defer done()
			files := []*obj.File{f}
			if f.Slices != nil {
				files = f.Slices
			}
			t.Logf("GATE M3a file %s: %d bytes, %s %s, %d slices", path, len(data), f.Format, f.Arch, len(f.Slices))
			p := p95Of(t, g.runs, func() { _ = region.Classify(data, f) })
			rm := region.Classify(data, f)
			t.Logf("GATE M3a regions: %s, p95 %v", rm.Summary(), p)
			for i, sl := range files {
				name := sl.Arch
				if f.Slices != nil {
					name = fmt.Sprintf("slice %d %s", i, sl.Arch)
				}
				t.Run(name, func(t *testing.T) { g.checkFile(t, data, sl, len(data)) })
			}
		})
	}
}

// p95Of times fn n times after one warm-up.
func p95Of(t *testing.T, n int, fn func()) time.Duration {
	t.Helper()
	return p95(t, n, func() error { fn(); return nil })
}

func (g m3aGate) checkFile(t *testing.T, data []byte, f *obj.File, size int) {
	st, err := runStages(data, f)
	if err != nil {
		t.Logf("GATE M3a %s: no code model: %v", f.Arch, err)
		if !errors.Is(err, funcmap.ErrFat) {
			t.Errorf("code model: %v", err)
		}
		return
	}
	m, x := st.m, st.x
	exact := 0
	for _, fn := range m.Funcs {
		if fn.Source.Exact() {
			exact++
		}
	}
	t.Logf("GATE M3a map %s: %d functions (%d exact), %d seeds, %d import slots, %d anomalies, capped %v, go %v, rust %v",
		f.Arch, len(m.Funcs), exact, len(m.Seeds), len(m.Slots), len(m.Anomalies), m.Capped, m.Go != nil, m.Rust != nil)

	// Budgets, scaled above 2 MB.
	budget := func(what string, b time.Duration, fn func()) {
		got := p95Of(t, g.runs, fn)
		limit := scaled(b, size)
		t.Logf("GATE M3a budget %s: p95 %v (budget %v at %.1f MiB)", what, got.Round(10*time.Microsecond), limit.Round(time.Millisecond), float64(size)/(1<<20))
		if got > limit {
			t.Errorf("%s: p95 %v over %v", what, got, limit)
		}
	}
	budget("function map and seeds", mapBudget, func() { _, _ = funcmap.Build(context.Background(), data, f) })
	budget("xref scans + crate labels", xrefBudget, func() {
		xi, _ := xref.Scan(data, f, m)
		_ = rustmeta.Label(data, f, m, xi)
	})
	var hs *hood.Set
	budget("neighborhoods build + rank", hoodBudget, func() {
		hs = hood.Build(data, f, m, x)
		_ = hs.Rank(hood.Inputs{})
	})
	budget("quick detectors (stack strings, constants, boilerplate)", detectGate, func() {
		_ = stackstr.Find(data, f, m)
		_ = cryptoconst.Find(data, f, m, x)
		_ = boiler.Classify(data, f, m, nil)
	})
	ss, cc := stackstr.Find(data, f, m), cryptoconst.Find(data, f, m, x)
	called := 0
	for _, s := range m.Slots {
		for _, r := range x.To(s.VA, s.VA+8) {
			if r.InCode {
				called++
				break
			}
		}
	}
	ranked := hs.Rank(hood.Inputs{})
	t.Logf("GATE M3a xrefs: %s; %d of %d import slots referenced from code; %d neighborhoods, %d ranked; %d stack strings, %d constants; boilerplate %v",
		x.Summary(), called, len(m.Slots), len(hs.Hoods), len(ranked), len(ss.Strings), len(cc.Hits), st.bo.Info)

	g.checkDescent(t, data, f, m, x)
}

// checkDescent descends map functions spread over the map: no
// instruction outside the function, p95
// against 20 ms; signs some and checks their rules match the sample.
func (g m3aGate) checkDescent(t *testing.T, data []byte, f *obj.File, m *code.Model, x *xref.Index) {
	var fns []code.Func
	for _, fn := range m.Funcs {
		if fn.Source.Exact() && fn.End > fn.Start {
			if _, ok := funcmap.ExecSpan(f, fn.Offset); ok {
				fns = append(fns, fn)
			}
		}
	}
	if len(fns) == 0 {
		t.Logf("GATE M3a descent %s: no exact functions in executable code", f.Arch)
		return
	}
	stride := max(1, len(fns)/g.maxFuncs)
	dec, sp, err := disasm.ForFile(f, fns[0].Offset)
	if err != nil {
		t.Logf("GATE M3a descent %s: %v", f.Arch, err)
		return
	}
	in := descent.Input{Data: data, File: f, Space: sp, Dec: dec, Model: m}
	norm := codesig.Normalizer{Arch: dec.Arch(), Refs: codesig.RefsFrom(x), IsAddr: func(v uint64) bool { _, ok := sp.VAToOffset(v); return ok }}
	var times, signTimes []time.Duration
	var insts, capped, outside, sigLittle int
	errs := map[string]int{}
	var sigs []*codesig.Sig
	seen := map[string]bool{}
	for i := 0; i < len(fns); i += stride {
		fn := fns[i]
		start := time.Now()
		r, err := descent.At(context.Background(), in, fn.Start)
		times = append(times, time.Since(start))
		if err != nil {
			errs[err.Error()]++
			continue
		}
		insts += r.Graph.Insts
		if r.Graph.Capped {
			capped++
		}
		for _, ln := range r.Listing.Lines {
			if !inFunc(r.Graph.Func, ln.Addr, uint64(ln.Len)) {
				if outside < 10 {
					t.Errorf("%s: %#x %q (%d bytes) is outside [%#x,%#x) %v", fn.Label(), ln.Addr, ln.Text(), ln.Len, r.Graph.Func.Start, r.Graph.Func.End, r.Graph.Func.Chunks)
				}
				outside++
			}
		}
		if len(signTimes) < signedMax {
			ci := codesig.Input{Graph: r.Graph, Listing: &r.Listing, Format: f.Format, Norm: norm}
			start := time.Now()
			s, err := codesig.Build(ci)
			signTimes = append(signTimes, time.Since(start))
			switch {
			case errors.Is(err, codesig.ErrTooLittle):
				sigLittle++
			case err != nil:
				errs["sign: "+err.Error()]++
			case len(sigs) < selfMatchMax && !seen[s.Name] && s.Guard != "":
				seen[s.Name] = true
				sigs = append(sigs, s)
			}
		}
	}
	got := durP95(times)
	t.Logf("GATE M3a descent %s: %d of %d exact functions (every %d), %d instructions, %d capped, %d outside their function, p95 %v (max %v), errors %v",
		f.Arch, len(times), len(fns), stride, insts, capped, outside, got, slices.Max(times), errs)
	if got > descentGate {
		t.Errorf("descent p95 %v over %v", got, descentGate)
	}
	if outside > 0 {
		t.Errorf("%d instructions decoded outside their function", outside)
	}
	if len(signTimes) > 0 {
		sp95 := durP95(signTimes)
		t.Logf("GATE M3a sign %s: %d functions, %d too little to sign, p95 %v (budget %v)", f.Arch, len(signTimes), sigLittle, sp95, codeSigBudget)
		if sp95 > codeSigBudget {
			t.Errorf("signing p95 %v over %v", sp95, codeSigBudget)
		}
	}
	g.selfMatch(t, data, sigs)
}

// inFunc: [va, va+n) lies in fn's primary range or one chunk.
func inFunc(fn code.Func, va, n uint64) bool {
	if va >= fn.Start && va+n <= fn.End {
		return true
	}
	for _, c := range fn.Chunks {
		if va >= c.Start && va+n <= c.End {
			return true
		}
	}
	return false
}

// selfMatch compiles the signatures together with YARA-X and scans the
// sample: every masked rule must match the code it was cut from.
func (g m3aGate) selfMatch(t *testing.T, data []byte, sigs []*codesig.Sig) {
	if len(sigs) == 0 {
		return
	}
	var src strings.Builder
	for _, s := range sigs {
		src.WriteString(s.Rule)
		src.WriteString("\n")
	}
	c, err := rulesets.CompileText(rulesets.DraftsName, rulesets.DefaultPrelude, src.String())
	if err != nil {
		t.Fatalf("masked rules do not compile: %v", err)
	}
	pool := rulesets.NewPool(c.Yara, 1, time.Minute)
	defer pool.Close()
	ms, err := pool.ScanMatches(context.Background(), data)
	if err != nil {
		t.Fatal(err)
	}
	hit := map[string]bool{}
	for _, m := range ms {
		hit[m.Rule] = true
	}
	n := 0
	for _, s := range sigs {
		if hit[s.Name] {
			n++
		} else {
			t.Errorf("%s (%s) does not match its own sample:\n%s", s.Name, s.Summary(), s.Rule)
		}
	}
	t.Logf("GATE M3a masked rules: %d of %d match their own sample", n, len(sigs))
}

// ---- The App: the exit criteria. ----

// gateRules writes a temporary rule sets dir: a copy of prod (sources
// and prelude, not its git repo) and the gate code set, rules cut from up
// to eight of the gate file's own functions, so the hit check has YARA-X
// hits in code whatever prod matches. It returns the dir and the code
// rules' keys.
func (g m3aGate) gateRules(t *testing.T, data []byte, f *obj.File, cands []code.Func) (string, []string) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "rulesets")
	src := filepath.Join(g.paths.Rulesets, rulesets.ProdName)
	dst := filepath.Join(dir, rulesets.ProdName)
	if err := filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(src, p)
		if d.IsDir() {
			if d.Name() == ".git" {
				return filepath.SkipDir
			}
			return os.MkdirAll(filepath.Join(dst, rel), 0o700)
		}
		if !d.Type().IsRegular() {
			return nil
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		return os.WriteFile(filepath.Join(dst, rel), b, 0o600)
	}); err != nil && !errors.Is(err, fs.ErrNotExist) {
		t.Fatal(err)
	}
	var fns []code.Func
	for _, fn := range cands {
		if fn.End-fn.Start >= 16 {
			fns = append(fns, fn)
		}
	}
	var rules strings.Builder
	var keys []string
	stride := max(1, len(fns)/8)
	sp := f.Space()
	for i := 0; i < len(fns) && len(keys) < 8; i += stride {
		fn := fns[i]
		va := fn.Start + (fn.End-fn.Start)/2
		n := min(uint64(16), fn.End-va)
		off, ok := sp.VAToOffset(va)
		if !ok || n < 8 || off < 0 || off+int64(n) > int64(len(data)) {
			continue
		}
		name := fmt.Sprintf("SB_M3a_Code_%d", len(keys)+1)
		fmt.Fprintf(&rules, "rule %s {\n  meta:\n    description = \"M3a gate: 16 bytes inside %s\"\n  strings:\n    $c = { %X }\n  condition:\n    $c\n}\n", name, fn.Label(), data[off:off+int64(n)])
		keys = append(keys, "yara:"+gateCodeSet+"/"+name)
	}
	if err := os.MkdirAll(filepath.Join(dir, gateCodeSet), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, gateCodeSet, "code.yar"), []byte(rules.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir, keys
}

// options wires the App as `staticbench open` does, with the gate's rule
// sets dir for the YARA-X engine (prod's copy and the code set). The
// wizard home, tester and probes use the real home: the code scan reads
// its prelude, index and store.
func (g m3aGate) options(t *testing.T, rulesDir string) tui.Options {
	t.Helper()
	ctx := context.Background()
	db, err := index.Open(ctx, g.paths.Index)
	if err != nil {
		t.Fatal(err)
	}
	mo := g.mo(t)
	rs := engine.NewRuleSets(rulesDir, filepath.Join(t.TempDir(), "compiled"), 0, time.Minute)
	router, err := adapters.Default(rs, mo, adapters.NewFLOSS(adapters.FLOSSOptions{}), rulesets.ProdName, gateCodeSet)
	if err != nil {
		t.Fatal(err)
	}
	st, err := corpus.OpenStore(g.paths.Store)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		rs.Close()
		if c, ok := mo.(interface{ Close() error }); ok {
			_ = c.Close()
		}
		_ = db.Close()
	})
	profiles := tui.LoadProfiles(g.paths)
	return tui.Options{
		Engines:  &tui.Engines{Router: router, Lookup: db, SamplePath: st.Path},
		Cases:    cases.Open(filepath.Join(t.TempDir(), "cases")),
		Profiles: profiles,
		RuleSource: func(set, name string) (cart.RuleSource, error) {
			r, err := rulesets.FindRule(rulesDir, set, name)
			return cart.RuleSource{Text: r.Text, File: r.File, Line: r.Line}, err
		},
		Wizard:   &wizhome.Home{Rulesets: g.paths.Rulesets, Author: "m3a-gate"},
		RuleTest: abdiff.NewTester(ruletest.NewTester(db, st, g.paths.Home)),
		Probes:   probe.New(probe.Config{DB: db, Store: st}),
	}
}

// wait applies messages until cond holds; false after timeout.
func (d *driver) wait(timeout time.Duration, cond func() bool) bool {
	deadline := time.After(timeout)
	tick := time.NewTicker(20 * time.Millisecond)
	defer tick.Stop()
	for !cond() {
		select {
		case m := <-d.ch:
			d.update(m)
		case <-tick.C:
			_ = d.app().View()
		case <-deadline:
			return cond()
		}
	}
	return true
}

func (g m3aGate) loop(t *testing.T) {
	ctx := context.Background()
	data, f, done := mapped(t, g.file)
	defer done()
	if f.Slices != nil {
		t.Fatalf("%s is a fat Mach-O; the gate file is an x64 PE", g.file)
	}
	if f.Format != "pe" || f.Arch != "x86_64" {
		t.Logf("GATE M3a note: the exit criteria name x64 PEs; %s is %s %s", g.file, f.Format, f.Arch)
	}
	st, err := runStages(data, f)
	if err != nil {
		t.Fatal(err)
	}
	st.fns = gateFuncs(data, f, st)
	heur := 0
	for _, fn := range st.fns {
		if !fn.Source.Exact() {
			heur++
		}
	}
	t.Logf("GATE M3a functions to check: %d (%d heuristic, from recursive descent at code xref sites)", len(st.fns), heur)
	rulesDir, codeKeys := g.gateRules(t, data, f, st.fns)
	opts := g.options(t, rulesDir)

	start := time.Now()
	s, err := tui.OpenSamples(ctx, []string{g.file}, opts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	d := &driver{tb: t, s: s, ch: make(chan tea.Msg, 4096)}
	s.Bus.Attach(chanSender(d.ch))
	d.update(tea.WindowSizeMsg{Width: 160, Height: 48})
	d.until("the open settles", 5*time.Minute, func() bool { return d.app().Settled() && d.app().XrefsDone() })
	a := d.app()
	m := a.CodeModel()
	if m == nil || a.XrefIndex() == nil {
		t.Fatalf("no code model or xref index after the open (status %q)", a.Status())
	}
	t.Logf("GATE M3a open %s: settled with the code model and xrefs in %v; %d functions, %s; %d evidence entries; %d gate code rules",
		filepath.Base(g.file), time.Since(start).Round(time.Millisecond), len(m.Funcs), a.XrefIndex().Summary(), a.Evidence().Len(), len(codeKeys))

	t.Run("Hits", func(t *testing.T) { g.checkHits(t, d, f, codeKeys) })
	t.Run("Imports", func(t *testing.T) { g.checkImports(t, d) })
	t.Run("CodeScan", func(t *testing.T) { g.checkCodeScan(t, d, f, st) })
}

// fnView is the function view, its function and its hit; nil before the
// Dis tab exists (it is added on first use).
func fnView(a *tui.App) (*dis.View, *code.Graph, dis.Hit) {
	v := a.DisView()
	if v == nil {
		return nil, nil, dis.Hit{}
	}
	return v, v.Function(), v.HitSpan()
}

// hitReport counts one class of YARA-X hit.
type hitReport struct {
	rules, code, landed, highlighted, data, dataFuncs, dataOpened, dataNone int
	times                                                                   []time.Duration
	bad                                                                     []string
}

func (r *hitReport) fail(format string, a ...any) {
	if len(r.bad) < 10 {
		r.bad = append(r.bad, fmt.Sprintf(format, a...))
	}
}

// checkHits: every YARA-X rule's first hit, through jump.to and g F
// (dis.func from the Evidence panel), as an analyst selects it.
func (g m3aGate) checkHits(t *testing.T, d *driver, f *obj.File, codeKeys []string) {
	a := d.app()
	st := a.Evidence()
	buf, size := st.Buffer(), st.Size()
	sp := f.Space()
	reports := map[string]*hitReport{"prod": {}, gateCodeSet: {}}
	opened := 0
	for _, e := range st.Kind(evidence.KindYaraRule) {
		set := gateCodeSet
		if !strings.HasPrefix(e.Key, "yara:"+gateCodeSet+"/") {
			set = "prod"
		}
		r := reports[set]
		r.rules++
		ms := inspect.Matches(&e.Evidence, buf, size)
		if len(ms) == 0 || opened >= g.maxHits {
			continue
		}
		opened++
		hit := ms[0].Span
		d.command("jump.to", tui.Args{Key: e.Key})
		va, _ := sp.OffsetToVA(hit.Offset)
		if _, isCode := funcmap.ExecSpan(f, hit.Offset); isCode {
			r.code++
			begin := time.Now()
			d.command("dis.func", tui.Args{Panel: tui.PanelEvidence})
			ok := d.wait(30*time.Second, func() bool {
				_, gr, h := fnView(a)
				return gr != nil && h.Off == hit.Offset && h.Len > 0
			})
			r.times = append(r.times, time.Since(begin))
			if !ok {
				r.fail("%s @%#x: no function view with the hit (status %q)", e.Key, va, a.Status())
				continue
			}
			v, gr, h := fnView(a)
			if !gr.Func.Contains(va) {
				r.fail("%s @%#x: landed in %s [%#x,%#x)", e.Key, va, gr.Func.Label(), gr.Func.Start, gr.Func.End)
				continue
			}
			r.landed++
			ln, _ := v.Cursor()
			if ln.Addr <= va && va < ln.Addr+uint64(ln.Len) && h.Label != "" {
				r.highlighted++
			} else {
				r.fail("%s @%#x: cursor on %#x %q, hit %+v", e.Key, va, ln.Addr, ln.Text(), h)
			}
			if gr.Func.Source.Exact() {
				for _, l := range v.Listing().Lines {
					if !inFunc(gr.Func, l.Addr, uint64(l.Len)) {
						r.fail("%s: %#x %q is outside %s", e.Key, l.Addr, l.Text(), gr.Func.Label())
						break
					}
				}
			}
			continue
		}
		// A hit on data: g F lists the functions referencing it, and the
		// first opens on its referencing instruction.
		r.data++
		d.command("dis.func", tui.Args{Panel: tui.PanelEvidence})
		l := a.XrefList()
		if !l.Picked || len(l.To) == 0 {
			r.dataNone++
			continue
		}
		r.dataFuncs++
		_, _, before := fnView(a)
		d.run(a.OpenXref(0))
		if d.wait(30*time.Second, func() bool { _, gr, h := fnView(a); return gr != nil && h != before && h.Len > 0 }) {
			v, gr, _ := fnView(a)
			ln, _ := v.Cursor()
			if gr.Func.Contains(ln.Addr) || gr.Func.Source&code.SrcHeuristic != 0 {
				r.dataOpened++
				continue
			}
		}
		r.fail("%s @%#x (data): row %q did not open its function (status %q)", e.Key, va, l.To[0].Text, a.Status())
	}
	for _, set := range []string{"prod", gateCodeSet} {
		r := reports[set]
		p := time.Duration(0)
		if len(r.times) > 0 {
			p = durP95(r.times)
		}
		t.Logf("GATE M3a hits %s: %d rules; in code %d → landed in their function %d, highlighted %d (g F → listing p95 %v); on data %d → referenced %d, opened %d, unreferenced %d",
			set, r.rules, r.code, r.landed, r.highlighted, p, r.data, r.dataFuncs, r.dataOpened, r.dataNone)
		for _, b := range r.bad {
			t.Errorf("hits %s: %s", set, b)
		}
	}
	if len(codeKeys) > 0 && reports[gateCodeSet].rules == 0 {
		t.Errorf("none of the %d gate code rules matched the file", len(codeKeys))
	}
	c := reports["prod"].highlighted + reports[gateCodeSet].highlighted
	if c == 0 {
		t.Error("exit criterion: no YARA-X hit landed on its function, highlighted")
	}
	t.Logf("GATE M3a exit criterion 1 (a YARA-X hit lands on its function, highlighted): %d hits", c)
}

// checkImports: each import's xref section against the scan, and the
// first callers of a few opened through the section.
func (g m3aGate) checkImports(t *testing.T, d *driver) {
	a := d.app()
	x, m := a.XrefIndex(), a.CodeModel()
	var imports, listed, expected, missing, opened, tried int
	for _, e := range a.Evidence().Kind(evidence.KindFeature) {
		_, imp, ok := strings.Cut(e.Key, "imports=")
		if !ok || !strings.Contains(e.Key, ".imports=") {
			continue
		}
		imports++
		want := false
		for _, s := range m.Slots {
			if !strings.EqualFold(imp, s.Lib+"!"+s.Name) && imp != s.Name {
				continue
			}
			for _, r := range x.To(s.VA, s.VA+8) {
				want = want || r.InCode
			}
		}
		d.command("jump.to", tui.Args{Key: e.Key})
		l := a.XrefList()
		if want {
			expected++
		}
		if len(l.To) == 0 {
			if want {
				missing++
				if missing <= 10 {
					t.Errorf("%s: the scan has code references to its slot but the xref section lists none (%q)", e.Key, l.State)
				}
			}
			continue
		}
		listed++
		if tried >= 10 {
			continue
		}
		tried++
		_, _, before := fnView(a)
		d.run(a.OpenXref(0))
		if d.wait(30*time.Second, func() bool { _, gr, h := fnView(a); return gr != nil && h != before && h.Len > 0 }) {
			v, gr, _ := fnView(a)
			if ln, _ := v.Cursor(); gr.Func.Contains(ln.Addr) || gr.Func.Source&code.SrcHeuristic != 0 {
				opened++
				if opened == 1 {
					t.Logf("GATE M3a import %s: %d callers listed, first %q opens %s on %s", imp, len(l.To)+l.ToMore, l.To[0].Text, gr.Func.Label(), ln.Text())
				}
				continue
			}
		}
		t.Errorf("%s: row %q did not open a function (status %q)", e.Key, l.To[0].Text, a.Status())
	}
	t.Logf("GATE M3a imports: %d import entries, %d list callers (%d expected from the scan, %d missing), %d of %d first callers opened",
		imports, listed, expected, missing, opened, tried)
	if listed == 0 {
		t.Error("exit criterion: no import lists its calling functions")
	}
	t.Logf("GATE M3a exit criterion 2 (an import's xrefs list its calling functions): %d imports", listed)
}

// gateFuncs are the map's exact functions in executable code. With
// fewer than eight (a 32-bit PE has no .pdata), it adds the functions
// recursive descent finds around code reference sites (import calls
// first), heuristic boundaries included, as g F on such a site would.
func gateFuncs(data []byte, f *obj.File, st codeStages) []code.Func {
	var out []code.Func
	seen := map[uint64]bool{}
	for _, fn := range st.m.Funcs {
		if _, ok := funcmap.ExecSpan(f, fn.Offset); ok && fn.Source.Exact() && fn.End > fn.Start {
			out = append(out, fn)
			seen[fn.Start] = true
		}
	}
	if len(out) >= 8 {
		return out
	}
	off := int64(-1)
	for _, s := range f.Sections {
		if _, ok := funcmap.ExecSpan(f, s.Offset); ok && s.Size > 0 {
			off = s.Offset
			break
		}
	}
	dec, sp, err := disasm.ForFile(f, off)
	if err != nil {
		return out
	}
	in := descent.Input{Data: data, File: f, Space: sp, Dec: dec, Model: st.m}
	var sites []uint64
	for _, s := range st.m.Slots {
		for _, r := range st.x.To(s.VA, s.VA+8) {
			if r.InCode {
				sites = append(sites, r.From)
			}
		}
	}
	tried := 0
	for _, va := range sites {
		if tried >= 256 || len(out) >= 64 {
			break
		}
		if slices.ContainsFunc(out, func(fn code.Func) bool { return fn.Contains(va) }) {
			continue
		}
		tried++
		r, err := descent.Containing(context.Background(), in, va)
		if err != nil || seen[r.Graph.Func.Start] {
			continue
		}
		fn := r.Graph.Func
		if o, ok := sp.VAToOffset(fn.Start); ok {
			fn.Offset = o
		}
		seen[fn.Start] = true
		out = append(out, fn)
	}
	slices.SortFunc(out, func(a, b code.Func) int { return cmp.Compare(a.Start, b.Start) })
	return out
}

// pickFunc is g c's function: STATICBENCH_GATE_FUNC, else the largest
// non-boilerplate gateFuncs function of 256 B–8 KiB (else the largest).
func (g m3aGate) pickFunc(f *obj.File, st codeStages) (code.Func, bool) {
	if g.fn != 0 {
		if fn, ok := st.m.FuncAt(g.fn); ok {
			return fn, true
		}
		for _, fn := range st.fns {
			if fn.Contains(g.fn) {
				return fn, true
			}
		}
		return code.Func{Start: g.fn, End: g.fn + 1, Offset: -1}, true
	}
	var best, any code.Func
	for _, fn := range st.fns {
		n := fn.End - fn.Start
		if st.bo.Of(fn.Start) != boiler.None {
			continue
		}
		if n > any.End-any.Start {
			any = fn
		}
		if n >= 256 && n <= 8<<10 && n > best.End-best.Start {
			best = fn
		}
	}
	if best.End > 0 {
		return best, true
	}
	return any, any.End > 0
}

// checkCodeScan: g c on one function, over both corpora.
func (g m3aGate) checkCodeScan(t *testing.T, d *driver, f *obj.File, st codeStages) {
	a := d.app()
	fn, ok := g.pickFunc(f, st)
	if !ok {
		t.Fatal("no function to sign")
	}
	d.command("jump.to", tui.Args{HasFunc: true, Func: fn.Start, Offset: fn.Offset})
	if !d.wait(time.Minute, func() bool { _, gr, _ := fnView(a); return gr != nil && gr.Func.Start == fn.Start }) {
		t.Fatalf("fn:%s did not open (status %q)", fn.Label(), a.Status())
	}
	start := time.Now()
	d.command("code.find", tui.Args{})
	if _, ok := a.CodeScan(); !ok {
		t.Fatalf("g c started no scan: %q", a.Status())
	}
	if !d.wait(g.timeout, func() bool { cs, _ := a.CodeScan(); return cs.Done }) {
		cs, _ := a.CodeScan()
		t.Fatalf("the code scan did not finish in %v: %s", g.timeout, cs.Summary)
	}
	took := time.Since(start)
	cs, _ := a.CodeScan()
	t.Logf("GATE M3a code scan %s (%s, %d B): %s · %d Pivot rows · %v (budget %v)",
		cs.Rule, cs.Func, fn.End-fn.Start, cs.Summary, cs.Rows, took.Round(100*time.Millisecond), wizardBudget)
	if cs.Err != "" {
		t.Fatalf("code scan: %s", cs.Err)
	}
	rep := cs.Report
	if rep == nil || rep.Rule(cs.Rule) == nil {
		t.Fatalf("no report for %s", cs.Rule)
	}
	rr := rep.Rule(cs.Rule)
	mm := rr.Metrics
	t.Logf("GATE M3a code scan: TP %d · FP %d · stopped %q · corpus %v · sample matched %v",
		mm.TPFiles, mm.FPFiles, rep.Stopped, rep.Corpus, rr.Sample != nil && rr.Sample.Matched)
	if !rep.Corpus {
		t.Error("the scan did not reach the corpora")
	}
	if rr.Sample == nil || !rr.Sample.Matched {
		t.Error("the masked rule does not match its own sample")
	}
	if mm.TPFiles+mm.FPFiles > 0 && cs.Rows == 0 {
		t.Error("matched files but the Pivot view lists none")
	}
	if took > wizardBudget {
		t.Errorf("code scan %v over the %v budget", took, wizardBudget)
	}
	if mm.TPFiles < g.wantMal {
		t.Errorf("TP %d, want at least %d", mm.TPFiles, g.wantMal)
	}
	t.Logf("GATE M3a exit criterion 3 (a function's masked rule reports mal/good counts): %d mal / %d good", mm.TPFiles, mm.FPFiles)
}

// ---- The synthetic dry run. ----

// TestGateM3aSynthetic runs both gate tests on a generated home: four
// malware copies of gen.XrefPE (the same code, other overlays) plus the
// detectors and neighborhood fixtures, goodware of the PE32 twin, a prod
// rule on a string in .rdata (a data hit), and the library pass over PE,
// ELF (x86-64 Rust, AArch64) and Mach-O fixtures.
func TestGateM3aSynthetic(t *testing.T) {
	if testing.Short() {
		t.Skip("gate dry run")
	}
	empty := filepath.Join(t.TempDir(), "gitconfig")
	if err := os.WriteFile(empty, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GIT_CONFIG_GLOBAL", empty)
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	ctx := context.Background()
	home := filepath.Join(t.TempDir(), "home")
	paths := config.PathsFor(home)
	if err := paths.Ensure(); err != nil {
		t.Fatal(err)
	}
	cdir := filepath.Join(t.TempDir(), "corpus")
	write := func(rel string, b []byte) string {
		p := filepath.Join(cdir, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	x64, _ := gen.XrefPE(64)
	x32, _ := gen.XrefPE(32)
	det, _ := gen.DetectPE()
	hd, _ := gen.HoodPE()
	var file string
	for i := range 4 {
		p := write(fmt.Sprintf("mal/xref%d.exe", i), append(slices.Clone(x64), []byte(fmt.Sprintf("overlay %d", i))...))
		if i == 0 {
			file = p
		}
	}
	write("mal/detect.exe", det)
	write("mal/hood.exe", hd)
	write("good/xref32.exe", x32)
	write("good/random.bin", gen.Random(8192, 4))
	db, err := index.Open(ctx, paths.Index)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	for _, c := range []struct {
		name, dir string
		pol       index.Polarity
	}{{"malware", "mal", index.Mal}, {"goodware", "good", index.Good}} {
		if _, err := corpus.Add(ctx, db, paths, c.name, c.pol, filepath.Join(cdir, c.dir), now); err != nil {
			t.Fatal(err)
		}
		if _, err := corpus.Ingest(ctx, db, paths, c.name, corpus.Options{}); err != nil {
			t.Fatal(err)
		}
	}
	_ = db.Close()
	prod := filepath.Join(paths.Rulesets, rulesets.ProdName)
	if _, err := rulesets.EnsureProd(ctx, prod); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(prod, "gate.yar"), []byte(`rule SB_Gate_Krnl { strings: $s = "krnl32.dll" condition: is_pe and $s }
`), 0o600); err != nil {
		t.Fatal(err)
	}
	// The library pass: the gate file and other formats.
	arm, _ := gen.XrefARM64(gen.ELF)
	armMacho, _ := gen.XrefARM64(gen.MachO)
	rust, _ := gen.RustELF()
	codeFiles := []string{file, write("lib/detect.exe", det), write("lib/arm64.elf", arm), write("lib/arm64.macho", armMacho), write("lib/rust.elf", rust)}
	g := m3aGate{paths: paths, file: file, codeFiles: codeFiles, mo: func(testing.TB) yarax.ModuleOutput { return nil },
		runs: 3, maxFuncs: 2000, maxHits: 200, timeout: 2 * time.Minute, wantMal: 4}
	t.Run("Code", g.checkCode)
	t.Run("Loop", g.loop)
}
