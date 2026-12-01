package bench

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"

	"staticbench/internal/abdiff"
	"staticbench/internal/cart"
	"staticbench/internal/cases"
	"staticbench/internal/config"
	"staticbench/internal/corpus"
	"staticbench/internal/engine"
	"staticbench/internal/engine/adapters"
	"staticbench/internal/engine/yarax"
	"staticbench/internal/evidence"
	"staticbench/internal/index"
	"staticbench/internal/probe"
	"staticbench/internal/publish"
	"staticbench/internal/rulesets"
	"staticbench/internal/ruletest"
	"staticbench/internal/scan"
	"staticbench/internal/tui"
	"staticbench/internal/wizard"
	"staticbench/internal/wizard/wizhome"
	"staticbench/testdata/gen"
)

// The M2 gate: a cart becomes a rule tested
// on both corpora and committed to prod with its test. TestGateM2Loop
// drives the real App the way an analyst does, with the real engines,
// probes, wizard, tester and publisher of `staticbench open`:
//
//  1. open the sample and wait for its evidence;
//  2. put the cart file's evidence into the detection cart (jump.to, then
//     cart.toggle, as `c` does) and wait for every item's background
//     prevalence probe;
//  3. W opens the wizard; the cart file sets N, the name and the
//     description through the wizard's own commands and field editor;
//  4. T tests the rule (sample, malware, goodware), timed against the
//     4 min wizard-test budget, and must pass;
//  5. P promotes it: the gating test again, the commit to prod with its
//     test file, the index from the test's hits;
//  6. the gate then checks prod's file, test file and git commit, the
//     rule's index prevalence against the test, and the library's ✓.
//
// Against the real home it runs only with STATICBENCH_GATE_M2=1 and a
// cart file (STATICBENCH_GATE_CART), and it commits to the real prod rule
// set: that is the gate's deliverable. TestGateM2Synthetic runs the same
// loop on a generated home in `make check`. Samples are mapped read-only
// and scanned; nothing is executed.
const (
	gateM2Env     = "STATICBENCH_GATE_M2"   // "1": the M2 loop against $STATICBENCH_HOME (or ~/.staticbench)
	gateCartEnv   = "STATICBENCH_GATE_CART" // the cart file (see readGateCart)
	gateProbesEnv = "STATICBENCH_GATE_PROBE_WAIT"
	wizardBudget  = 4 * time.Minute // a wizard test over both corpora
)

// gateCart is a cart file: what the analyst puts in the cart and types in
// the wizard. One "field: value" per line, # comments:
//
//	sample: /path/to/store/file       the sample (else STATICBENCH_GATE_FILE)
//	str: \nttuser.txt                 a string entry whose text is exactly this
//	key: feature:pe.imphash=…         an evidence key
//	n: 3                              strings-n-of-m's N
//	guard: is_pe                      the file-type guard ("none" for none)
//	size: 2MB                         the filesize bound ("none" for none)
//	name: MAL_Win_UsbP_Worm           the rule name (default: the wizard's)
//	description: …                    the description (10–200 characters)
//	author: …                         when config.toml has no [wizard] author
type gateCart struct {
	sample, name, desc, author string
	guard, size                string   // "" keeps the wizard's
	sels                       []string // "str:…" or "key:…"
	n                          int
}

func readGateCart(path string) (gateCart, error) {
	var c gateCart
	f, err := os.Open(path)
	if err != nil {
		return c, err
	}
	defer func() { _ = f.Close() }()
	sc := bufio.NewScanner(f)
	for ln := 1; sc.Scan(); ln++ {
		l := strings.TrimSpace(sc.Text())
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		k, v, ok := strings.Cut(l, ":")
		if !ok {
			return c, fmt.Errorf("%s:%d: want field: value", path, ln)
		}
		v = strings.TrimSpace(v)
		switch strings.TrimSpace(k) {
		case "sample":
			c.sample = v
		case "str", "key":
			c.sels = append(c.sels, strings.TrimSpace(k)+":"+v)
		case "n":
			if c.n, err = strconv.Atoi(v); err != nil {
				return c, fmt.Errorf("%s:%d: n: %w", path, ln, err)
			}
		case "name":
			c.name = v
		case "guard":
			c.guard = v
		case "size":
			c.size = v
		case "description":
			c.desc = v
		case "author":
			c.author = v
		default:
			return c, fmt.Errorf("%s:%d: unknown field %q", path, ln, k)
		}
	}
	if err := sc.Err(); err != nil {
		return c, err
	}
	if len(c.sels) == 0 || c.desc == "" {
		return c, fmt.Errorf("%s: needs at least one str/key line and a description", path)
	}
	return c, nil
}

// m2Gate is one loop: a home, a sample and its cart.
type m2Gate struct {
	paths     config.Paths
	file      string
	cart      gateCart
	mo        func(testing.TB) yarax.ModuleOutput
	probeWait time.Duration // how long to wait for the cart's probes
	timeout   time.Duration // for the test and the promotion each
}

func realM2Gate(t *testing.T) m2Gate {
	t.Helper()
	if os.Getenv(gateM2Env) != "1" {
		t.Skip("set " + gateM2Env + "=1 and " + gateCartEnv + " to run the M2 loop on the real home (it commits to prod)")
	}
	c, err := readGateCart(os.Getenv(gateCartEnv))
	if err != nil {
		t.Fatal(err)
	}
	file := c.sample
	if file == "" {
		file = gateFile(t)
	}
	paths, err := config.Load()
	if err != nil {
		t.Fatal(err)
	}
	wait := 10 * time.Minute
	if v := os.Getenv(gateProbesEnv); v != "" {
		if wait, err = time.ParseDuration(v); err != nil {
			t.Fatalf("%s=%q: %v", gateProbesEnv, v, err)
		}
	}
	return m2Gate{paths: paths, file: file, cart: c, mo: moduleOutput, probeWait: wait, timeout: 15 * time.Minute}
}

// driver runs an App the way the Bubble Tea runtime does: bus messages
// and finished commands are applied on this goroutine, commands run on
// their own.
type driver struct {
	tb testing.TB
	s  *tui.Session
	ch chan tea.Msg
}

func (d *driver) app() *tui.App { return d.s.App }

func (d *driver) run(c tea.Cmd) {
	if c == nil {
		return
	}
	go func() {
		switch m := c().(type) {
		case nil:
		case tea.BatchMsg:
			for _, c := range m {
				d.run(c)
			}
		default:
			d.ch <- m
		}
	}()
}

func (d *driver) update(m tea.Msg) {
	_, c := d.app().Update(m)
	d.run(c)
}

func (d *driver) command(id tui.CommandID, args tui.Args) {
	d.run(d.app().Run(id, args))
	d.update(tea.WindowSizeMsg{Width: 160, Height: 48})
}

func (d *driver) keys(ks ...string) {
	for _, k := range ks {
		d.update(gateKey(k))
	}
}

func (d *driver) typeText(s string) {
	for _, r := range s {
		if r == ' ' {
			d.update(tea.KeyPressMsg{Code: tea.KeySpace, Text: " "})
			continue
		}
		d.update(tea.KeyPressMsg{Code: r, Text: string(r)})
	}
}

// retype types over the wizard's rule text where it is drawn
// (the name and the metadata are edited in the rule, and
// no box opens over the screen): the text changed by f, taken with a key,
// then Esc.
func (d *driver) retype(f func(text string) string) {
	d.tb.Helper()
	d.command("wizard.text", tui.Args{})
	ed, ok := d.app().TextEditing()
	if !ok {
		d.tb.Fatalf("the rule text is not being typed into (%q)", d.app().Status())
	}
	ed.Set(f(ed.Value()))
	d.keys("home", "esc")
}

// metaLine is rule text with a meta field set to lit (as written in a
// rule): its line changed, or a line added at the end of the meta section.
func metaLine(text, field, lit string) string {
	ls := strings.Split(text, "\n")
	end := -1
	for i, l := range ls {
		t := strings.TrimSpace(l)
		if strings.HasPrefix(t, field+" =") {
			ls[i] = "        " + field + " = " + lit
			return strings.Join(ls, "\n")
		}
		if end < 0 && (t == "strings:" || t == "condition:") {
			end = i
		}
	}
	return strings.Join(slices.Insert(ls, end, "        "+field+" = "+lit), "\n")
}

// until applies messages until cond holds, or fails after timeout.
func (d *driver) until(what string, timeout time.Duration, cond func() bool) {
	d.tb.Helper()
	deadline := time.After(timeout)
	tick := time.NewTicker(50 * time.Millisecond)
	defer tick.Stop()
	for !cond() {
		select {
		case m := <-d.ch:
			d.update(m)
		case <-tick.C:
			_ = d.app().View() // a frame, as the runtime draws: post-paint work starts after one
		case <-deadline:
			_ = d.app().View()
			d.tb.Fatalf("%s: not after %v (status %q)", what, timeout, d.app().Status())
		}
	}
	_ = d.app().View()
}

// gateKey is the KeyPressMsg for "enter", "ctrl+u" or a printable key.
func gateKey(k string) tea.KeyPressMsg {
	switch k {
	case "enter":
		return tea.KeyPressMsg{Code: tea.KeyEnter}
	case "esc":
		return tea.KeyPressMsg{Code: tea.KeyEscape}
	case "home":
		return tea.KeyPressMsg{Code: tea.KeyHome}
	case "ctrl+u":
		return tea.KeyPressMsg{Code: 'u', Mod: tea.ModCtrl}
	}
	r := []rune(k)[0]
	return tea.KeyPressMsg{Code: r, Text: k}
}

// options wires the App as `staticbench open` does (cmd/staticbench
// open.go): engines with the result cache, cases, profiles, rule sources,
// the wizard home, the tester, the publisher and the probes.
func (g m2Gate) options(tb testing.TB) (tui.Options, *index.DB, *publish.Home) {
	tb.Helper()
	ctx := context.Background()
	db, err := index.Open(ctx, g.paths.Index)
	if err != nil {
		tb.Fatal(err)
	}
	mo := g.mo(tb)
	rs := engine.NewRuleSets(g.paths.Rulesets, g.paths.Compiled, 0, time.Minute)
	router, err := adapters.Default(rs, mo, adapters.NewFLOSS(adapters.FLOSSOptions{}))
	if err != nil {
		tb.Fatal(err)
	}
	st, err := corpus.OpenStore(g.paths.Store)
	if err != nil {
		tb.Fatal(err)
	}
	tb.Cleanup(func() {
		rs.Close()
		if c, ok := mo.(interface{ Close() error }); ok {
			_ = c.Close()
		}
		_ = db.Close()
	})
	profiles := tui.LoadProfiles(g.paths)
	author := profiles.Config.Wizard.Author
	if author == "" {
		author = g.cart.author
	}
	pub := &publish.Home{Rulesets: g.paths.Rulesets, Compiled: g.paths.Compiled, Cache: g.paths.Cache, DB: db, Store: st, RuleSets: rs}
	opts := tui.Options{
		Engines:  &tui.Engines{Router: router, Cache: engine.NewResultCache(g.paths.Cache), Lookup: db, SamplePath: st.Path},
		Cases:    cases.Open(g.paths.Cases),
		Profiles: profiles,
		RuleSource: func(set, name string) (cart.RuleSource, error) {
			r, err := rulesets.FindRule(g.paths.Rulesets, set, name)
			return cart.RuleSource{Text: r.Text, File: r.File, Line: r.Line}, err
		},
		Wizard:   &wizhome.Home{Rulesets: g.paths.Rulesets, Author: author},
		RuleTest: abdiff.NewTester(ruletest.NewTester(db, st, g.paths.Home)),
		Publish:  pub,
		Probes:   probe.New(probe.Config{DB: db, Store: st}),
	}
	return opts, db, pub
}

// loop runs the gate loop and returns the published rule's name.
func (g m2Gate) loop(t *testing.T) string {
	ctx := context.Background()
	opts, db, pub := g.options(t)

	// 1. Open and settle.
	start := time.Now()
	s, err := tui.OpenSamples(ctx, []string{g.file}, opts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	d := &driver{tb: t, s: s, ch: make(chan tea.Msg, 4096)}
	s.Bus.Attach(chanSender(d.ch))
	d.update(tea.WindowSizeMsg{Width: 160, Height: 48})
	d.until("the open settles", 5*time.Minute, d.app().Settled)
	t.Logf("GATE M2 open %s: settled in %v, %d evidence entries", filepath.Base(g.file), time.Since(start).Round(time.Millisecond), d.app().Evidence().Len())

	// 2. The cart.
	for _, sel := range g.cart.sels {
		key := ""
		kind, v, _ := strings.Cut(sel, ":")
		for _, e := range allEntries(d.app().Evidence()) {
			if (kind == "key" && e.Key == v) || (kind == "str" && e.Kind == evidence.KindString && e.Value == v) {
				key = e.Key
				break
			}
		}
		if key == "" {
			t.Fatalf("cart %s: no such evidence in %s", sel, g.file)
		}
		before := len(d.app().CartItems())
		d.command("jump.to", tui.Args{Key: key})
		d.command("cart.toggle", tui.Args{Panel: tui.PanelInspector})
		d.until("cart "+sel, time.Minute, func() bool { return len(d.app().CartItems()) > before })
	}
	d.until("the cart renders", time.Minute, func() bool {
		for _, it := range d.app().CartItems() {
			if it.Pending != "" {
				return false
			}
		}
		return true
	})
	for _, it := range d.app().CartItems() {
		if it.Problem != "" {
			t.Fatalf("cart item %s: %s", it.Short, it.Problem)
		}
	}

	// Probes: every string, hex and blob item's prevalence over the corpora.
	probeStart := time.Now()
	finished := func() bool {
		for _, it := range d.app().CartItems() {
			ps, ok := d.app().ProbeStatus(it.ID)
			if probed(it) && (!ok || !ps.State.Finished()) {
				return false
			}
		}
		return true
	}
	d.until("the cart's probes", g.probeWait, finished)
	for _, it := range d.app().CartItems() {
		badge := "no probe"
		if ps, ok := d.app().ProbeStatus(it.ID); ok {
			badge = ps.Badge()
			if ps.Stored {
				badge += " (stored)"
			}
		}
		t.Logf("GATE M2 cart %s %s: %s", it.Var, it.Short, badge)
	}
	t.Logf("GATE M2 probes: finished in %v", time.Since(probeStart).Round(time.Millisecond))

	// 3. The wizard.
	d.command("wizard.open", tui.Args{})
	d.until("W opens the wizard", time.Minute, func() bool { dr, _, _ := d.app().Wizard(); return dr != nil })
	if g.cart.n > 0 {
		for range 64 {
			_, r, _ := d.app().Wizard()
			if r.N == g.cart.n {
				break
			}
			step := 1
			if r.N > g.cart.n {
				step = -1
			}
			d.command("wizard.n", tui.Args{Step: step})
		}
		if _, r, _ := d.app().Wizard(); r.N != g.cart.n {
			t.Fatalf("n: %d of %d, want %d", r.N, r.Counted, g.cart.n)
		}
	}
	cycle := func(what string, id tui.CommandID, want string, now func(*wizard.Draft) string) {
		if want == "" {
			return
		}
		if want == "none" {
			want = now(&wizard.Draft{Guard: "", GuardSet: true, Size: 0, SizeSet: true})
		}
		for range 16 {
			if dr, _, _ := d.app().Wizard(); now(dr) == want {
				return
			}
			d.command(id, tui.Args{Step: 1})
		}
		dr, _, _ := d.app().Wizard()
		t.Fatalf("%s: %q, want %q", what, now(dr), want)
	}
	cycle("guard", "wizard.guard", g.cart.guard, func(dr *wizard.Draft) string { return dr.GuardNow() })
	cycle("size", "wizard.size", g.cart.size, func(dr *wizard.Draft) string { return wizard.SizeLabel(dr.SizeNow()) })
	if g.cart.name != "" {
		_, r0, _ := d.app().Wizard()
		d.retype(func(s string) string { return strings.Replace(s, "rule "+r0.Name, "rule "+g.cart.name, 1) })
	}
	d.retype(func(s string) string { return metaLine(s, "description", strconv.Quote(g.cart.desc)) })
	dr, r, _ := d.app().Wizard()
	if dr.Hand != "" {
		t.Fatalf("typing the name and the description made the rule hand-written:\n%s", r.Text)
	}
	d.until("the lint", time.Minute, func() bool { _, _, l := d.app().Wizard(); return l.Compiles })
	t.Logf("GATE M2 wizard: template %s, rule %s\n%s", dr.Template, r.Name, r.Text)

	// 4. T: the wizard test, against the 4 min budget.
	testStart := time.Now()
	var malDone time.Duration
	d.command("wizard.test", tui.Args{})
	d.until("the wizard test", g.timeout, func() bool {
		if strings.Contains(d.app().Status(), "T again in a moment") { // the lint of the last edit is still running
			testStart = time.Now()
			d.command("wizard.test", tui.Args{})
		}
		rep, running := d.app().TestReport()
		if rep != nil && malDone == 0 {
			if ps := rep.Phases[scan.PhaseMal]; ps.Planned > 0 && ps.Done == ps.Planned {
				malDone = time.Since(testStart)
			}
		}
		return rep != nil && !running && rep.Stage == ruletest.StageDone
	})
	testTime := time.Since(testStart)
	rep, _ := d.app().TestReport()
	rr := rep.Rules[0]
	m := rr.Metrics
	mal, good := rep.Phases[scan.PhaseMal], rep.Phases[scan.PhaseGood]
	t.Logf("GATE M2 test %s: %s · TP %d · FP %d · near-miss %d/%d · malware done %v · total %v (budget %v)",
		rr.Rule, rr.Verdict, m.TPFiles, m.FPFiles, m.NearMisses[scan.PhaseMal], m.NearMisses[scan.PhaseGood],
		malDone.Round(100*time.Millisecond), testTime.Round(100*time.Millisecond), wizardBudget)
	t.Logf("GATE M2 test phases: malware %d/%d scanned (%d guard-skipped) %s, goodware %d/%d (%d guard-skipped) %s, workers %d",
		mal.Scanned, mal.Planned, mal.GuardSkipped, mib(mal.Bytes), good.Scanned, good.Planned, good.GuardSkipped, mib(good.Bytes), rep.Workers)
	for _, gr := range rr.Goals {
		t.Logf("GATE M2 goal %s: %s (%s)", gr.Goal, gr.State, gr.Have)
	}
	if testTime > wizardBudget {
		t.Errorf("wizard test %v over the %v budget", testTime, wizardBudget)
	}
	if rr.Verdict != ruletest.Pass {
		t.Fatalf("the test did not pass: %s %v", rr.Verdict, rr.Why)
	}

	// 5. P: promote.
	pubStart := time.Now()
	d.command("wizard.publish", tui.Args{})
	d.until("the promotion", g.timeout, func() bool {
		return d.app().PublishResult() != nil && !strings.HasPrefix(d.app().Status(), "publish: testing")
	})
	res := d.app().PublishResult()
	t.Logf("GATE M2 publish %s: published %v v%d → prod/%s · commit %s · %v · reuse %v (%s) · status %q",
		res.Rule, res.Published, res.Version, res.Prod, res.Commit, time.Since(pubStart).Round(100*time.Millisecond), res.Reuse.Reused, res.Reuse.Why, d.app().Status())
	if !res.Published {
		t.Fatalf("not published: %v %s", res.Blocked, res.IndexErr)
	}
	if res.Index != nil {
		t.Logf("GATE M2 index: reused %d, scanned %d, posted %d, indexed %v, prevalence %d mal / %d good",
			res.Index.Reused, res.Index.Scanned, res.Index.Posted, res.Index.Indexed, res.Index.Prev.MalFiles, res.Index.Prev.GoodFiles)
	}

	// 6. Checks: prod, git, index, library.
	g.checkPublished(t, db, pub, res)
	return res.Rule
}

// probed: string, hex and blob items get a background probe.
func probed(it cart.Item) bool {
	return it.Kind == cart.KindString || it.Kind == cart.KindHex || it.Kind == cart.KindBlob
}

func mib(b int64) string { return fmt.Sprintf("%.1f GiB", float64(b)/(1<<30)) }

func (g m2Gate) checkPublished(t *testing.T, db *index.DB, pub *publish.Home, res *publish.Result) {
	ctx := context.Background()
	prod := filepath.Join(g.paths.Rulesets, rulesets.ProdName)
	src, err := os.ReadFile(filepath.Join(prod, filepath.FromSlash(res.Prod)))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(src), `status = "published"`) {
		t.Errorf("prod/%s is not published:\n%s", res.Prod, src)
	}
	testFile := strings.TrimSuffix(res.Prod, ".yar") + ".test.toml"
	if _, err := os.Stat(filepath.Join(prod, filepath.FromSlash(testFile))); err != nil {
		t.Errorf("no test file: %v", err)
	}
	out, err := exec.Command("git", "-C", prod, "log", "-1", "--format=%h %s", "--", res.Prod, testFile).Output()
	if err != nil || !strings.Contains(string(out), "publish: "+res.Rule) {
		t.Errorf("prod git log: %q %v", out, err)
	}
	if st, err := exec.Command("git", "-C", prod, "status", "--porcelain", "--", res.Prod, testFile).Output(); err != nil || len(st) != 0 {
		t.Errorf("prod has uncommitted changes to the rule: %q %v", st, err)
	}
	t.Logf("GATE M2 prod: %s, %s, commit %s", res.Prod, testFile, strings.TrimSpace(string(out)))

	key := "yara:" + rulesets.ProdName + "/" + res.Rule
	prev, err := db.Prevalence(ctx, []string{key})
	if err != nil {
		t.Fatal(err)
	}
	p, ok := prev[key]
	m := res.Test.Rules[0].Metrics
	if !ok || p.MalFiles != m.TPFiles || p.GoodFiles != m.FPFiles {
		t.Errorf("%s: index prevalence %+v (%v), the test had TP %d FP %d", key, p, ok, m.TPFiles, m.FPFiles)
	}
	t.Logf("GATE M2 prevalence %s: %d mal / %d good", key, p.MalFiles, p.GoodFiles)

	lib, err := pub.Library(ctx)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, e := range lib.Entries {
		if e.Rule == res.Rule {
			found = true
			if e.State != publish.StatePass || !e.HasTest {
				t.Errorf("library: %s is %s (%s), test %v", e.Rule, e.State, e.StateWhy, e.HasTest)
			}
			t.Logf("GATE M2 library: %s v%s %s, refs %d, %d published rules", e.Rule, e.Version, e.State, len(e.Match), len(lib.Entries))
		}
	}
	if !found {
		t.Errorf("library has no %s", res.Rule)
	}
}

// TestGateM2Loop: the M2 exit criterion on the real home (opt-in, see
// realM2Gate). It commits the rule to prod.
func TestGateM2Loop(t *testing.T) { realM2Gate(t).loop(t) }

// TestGateM2Synthetic runs the loop on a generated home: gen.Corpus
// analyzed as for the M1 dry run, a bravo sample (PE64; no goodware copies
// of bravo, so fp_files == 0 can pass), and a cart of bravo's two shared
// strings, 2 of 2. Every bravo sample matches: TP 9.
func TestGateM2Synthetic(t *testing.T) {
	if testing.Short() {
		t.Skip("gate dry run")
	}
	empty := filepath.Join(t.TempDir(), "gitconfig")
	if err := os.WriteFile(empty, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GIT_CONFIG_GLOBAL", empty)
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	paths, m := syntheticHome(t)
	var file string
	for _, f := range m.Files {
		if f.Corpus == "mal" && f.Strain == "bravo" {
			file = filepath.Join(m.Dir, filepath.FromSlash(f.Path))
			break
		}
	}
	if file == "" {
		t.Fatal("no bravo sample")
	}
	g := m2Gate{
		paths: paths, file: file,
		mo:        func(testing.TB) yarax.ModuleOutput { return nil },
		probeWait: 2 * time.Minute, timeout: 2 * time.Minute,
		cart: gateCart{
			sels:   []string{"str:SBGEN-BRAVO-CFG", "str:sbgen/bravo/marker"},
			n:      2,
			guard:  "is_pe",
			size:   "none",
			name:   "MAL_Win_Bravo_Gate",
			desc:   "Synthetic gate: bravo's shared config marker and path",
			author: "gate",
		},
	}
	rule := g.loop(t)
	db, err := index.Open(context.Background(), paths.Index)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	prev, err := db.Prevalence(context.Background(), []string{"yara:prod/" + rule})
	if err != nil {
		t.Fatal(err)
	}
	if p := prev["yara:prod/"+rule]; p.MalFiles != 9 || p.GoodFiles != 0 {
		t.Errorf("%s: %+v, want 9 mal / 0 good", rule, p)
	}
}

// syntheticHome is the M1 dry run's generated home (syntheticGate) and
// its manifest.
func syntheticHome(t *testing.T) (config.Paths, *gen.Manifest) {
	t.Helper()
	g, m := syntheticGateManifest(t)
	return g.paths, m
}
