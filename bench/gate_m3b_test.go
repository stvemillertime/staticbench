package bench

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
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
	"staticbench/internal/analyze"
	"staticbench/internal/buffer"
	"staticbench/internal/cart"
	"staticbench/internal/cases"
	"staticbench/internal/chaff"
	"staticbench/internal/config"
	"staticbench/internal/corpus"
	"staticbench/internal/derive"
	"staticbench/internal/engine"
	"staticbench/internal/engine/adapters"
	"staticbench/internal/engine/yarax"
	"staticbench/internal/evidence"
	"staticbench/internal/finder"
	"staticbench/internal/index"
	"staticbench/internal/rulesets"
	"staticbench/internal/ruletest"
	"staticbench/internal/samplediff"
	"staticbench/internal/scan"
	"staticbench/internal/session"
	"staticbench/internal/tui"
	diffview "staticbench/internal/tui/views/diff"
	"staticbench/internal/wizard"
	"staticbench/internal/wizard/wizhome"
	"staticbench/testdata/gen"
)

// The M3b gate. The exit criterion: a
// derived buffer from a real packed sample is scanned and cited in a
// case; the finder produces a cluster rule from a real cluster,
// tested on both corpora. Two tests check it, each through the App the
// way an analyst drives it, with the real engines, index, store, chaff
// build and wizard tester:
//
//   - TestGateM3bDerived opens the packed sample (STATICBENCH_GATE_FILE),
//     selects the recipe's source span and types the rest of the recipe
//     (STATICBENCH_GATE_RECIPE, as TestGateM3bScout prints it) in the
//     recipe editor; Enter makes the derived buffer. It must be
//     auto-scanned, show its YARA-X hits under the parent's DERIVED
//     group (the hit of a gate rule cut from strings only the decoded
//     bytes hold counts as new there), jump both ways, and a cart item put in
//     it must be saved in its case with the lineage that cites it back
//     to the parent's source span.
//   - TestGateM3bCluster opens one member of a cluster
//     (STATICBENCH_GATE_CLUSTER_FILE), pivots on the key that names the
//     cluster (STATICBENCH_GATE_CLUSTER_KEY), diffs it against another
//     member (d), selects every row (a), runs the commonality finder
//     (g M) through its confirming goodware scan, marks the top rows,
//     puts them in the cart (c), opens the wizard (W), which must choose
//     cluster, and tests the rule over both corpora (T) against
//     the 4 min budget.
//
// Against the real home they run only with STATICBENCH_GATE_M3B=1
// (`make gate-m3b …`). Nothing is written to the home: the rule sets are
// a temporary copy (prod, the prelude and the gate's derived-buffer
// rule), cases and derived-buffer sidecars go to a temporary directory,
// there is no result cache, no probes and no publish. The case files,
// the rule and its test report are copied to STATICBENCH_GATE_OUT when
// it is set. TestGateM3bSynthetic runs both on a generated home in
// `make check`. Samples are mapped read-only and parsed or scanned;
// nothing is executed.
const (
	gateM3bEnv        = "STATICBENCH_GATE_M3B"          // "1": the M3b gate against $STATICBENCH_HOME (or ~/.staticbench)
	gateRecipeEnv     = "STATICBENCH_GATE_RECIPE"       // the derived buffer's recipe over the gate file
	gateClusterEnv    = "STATICBENCH_GATE_CLUSTER_FILE" // a member of the cluster
	gateClusterKeyEnv = "STATICBENCH_GATE_CLUSTER_KEY"  // the evidence key whose pivot is the cluster
	gateOutEnv        = "STATICBENCH_GATE_OUT"          // where the case files and the rule are copied ("" = nowhere)
	gateDiffOnlyEnv   = "STATICBENCH_GATE_DIFF_ONLY"    // "1": the cluster loop stops after its diff (other pairs of builds)

	gateDerivedSet  = "m3bgate" // the gate's derived-buffer rule (a temporary rule sets dir)
	gateDerivedRule = "SB_Gate_M3b_Derived"
)

type m3bGate struct {
	paths config.Paths
	chaff string // the chaff build's root ("" = none)
	mo    func(testing.TB) yarax.ModuleOutput
	out   string

	packed, recipe string
	cluster, key   string
	timeout        time.Duration // the confirming scan and the wizard test, each
	diffOnly       bool

	// What the synthetic run knows: the derived buffer, the least rows of
	// each kind the finder must list, and the rule's corpus counts.
	wantDerived     []byte
	wantStr, wantGr int
	wantTP          int
}

func realM3bGate(t *testing.T) m3bGate {
	t.Helper()
	if os.Getenv(gateM3bEnv) != "1" {
		t.Skip("set " + gateM3bEnv + "=1 to run the M3b gate on the real home")
	}
	paths, err := config.Load()
	if err != nil {
		t.Fatal(err)
	}
	return m3bGate{paths: paths, chaff: paths.Chaff, mo: moduleOutput, out: os.Getenv(gateOutEnv),
		packed: os.Getenv(gateFileEnv), recipe: os.Getenv(gateRecipeEnv),
		cluster: os.Getenv(gateClusterEnv), key: os.Getenv(gateClusterKeyEnv), timeout: 20 * time.Minute,
		diffOnly: os.Getenv(gateDiffOnlyEnv) == "1"}
}

// TestGateM3bDerived: exit criterion 1 on the real home (opt-in).
func TestGateM3bDerived(t *testing.T) {
	g := realM3bGate(t)
	if g.packed == "" || g.recipe == "" {
		t.Skip("set " + gateFileEnv + " and " + gateRecipeEnv + " (TestGateM3bScout lists candidates)")
	}
	g.derived(t)
}

// TestGateM3bCluster: exit criterion 2 on the real home (opt-in).
func TestGateM3bCluster(t *testing.T) {
	g := realM3bGate(t)
	if g.cluster == "" || g.key == "" {
		t.Skip("set " + gateClusterEnv + " and " + gateClusterKeyEnv)
	}
	g.clusterLoop(t)
}

// copyRulesets copies the home's rule sets without their git history, so
// the gate can add a set and the wizard can save drafts without touching
// the real ones.
func (g m3bGate) copyRulesets(t *testing.T) string {
	t.Helper()
	dst := filepath.Join(t.TempDir(), "rulesets")
	src := g.paths.Rulesets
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
	return dst
}

// m3bWorld is an App session's dependencies: what `staticbench open`
// wires, with the writable parts in temporary directories.
type m3bWorld struct {
	opts  tui.Options
	db    *index.DB
	store *corpus.Store
	kases *cases.Store
}

func (g m3bGate) world(t *testing.T, rulesDir string, sets ...string) m3bWorld {
	t.Helper()
	ctx := context.Background()
	db, err := index.Open(ctx, g.paths.Index)
	if err != nil {
		t.Fatal(err)
	}
	mo := g.mo(t)
	tmp := t.TempDir()
	rs := engine.NewRuleSets(rulesDir, filepath.Join(tmp, "compiled"), 0, time.Minute)
	router, err := adapters.Default(rs, mo, adapters.NewFLOSS(adapters.FLOSSOptions{}), append([]string{rulesets.ProdName}, sets...)...)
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
	kases := cases.Open(filepath.Join(tmp, "cases"))
	opts := tui.Options{
		Engines:  &tui.Engines{Router: router, Lookup: db, SamplePath: st.Path},
		Cases:    kases,
		Derived:  derive.Open(filepath.Join(tmp, "cache")),
		Profiles: tui.LoadProfiles(g.paths),
		RuleSource: func(set, name string) (cart.RuleSource, error) {
			r, err := rulesets.FindRule(rulesDir, set, name)
			return cart.RuleSource{Text: r.Text, File: r.File, Line: r.Line}, err
		},
		Wizard:   &wizhome.Home{Rulesets: rulesDir, Author: "m3b-gate"},
		RuleTest: abdiff.NewTester(ruletest.NewTester(db, st, tmp)),
	}
	if g.chaff != "" {
		f, err := chaff.OpenCurrent(g.chaff)
		switch {
		case err == nil:
			opts.Chaff = f // the session closes it
		case errors.Is(err, chaff.ErrNoBuild):
			t.Log("GATE M3b note: no chaff build; the finder's strings are checked by the confirming scan only")
		default:
			t.Fatal(err)
		}
	}
	return m3bWorld{opts: opts, db: db, store: st, kases: kases}
}

func (g m3bGate) open(t *testing.T, w m3bWorld, file string) *driver {
	t.Helper()
	start := time.Now()
	s, err := tui.OpenSamples(context.Background(), []string{file}, w.opts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	d := &driver{tb: t, s: s, ch: make(chan tea.Msg, 4096)}
	s.Bus.Attach(chanSender(d.ch))
	d.update(tea.WindowSizeMsg{Width: 160, Height: 48})
	d.until("the open settles", 5*time.Minute, d.app().Settled)
	b := d.app().Buffer()
	t.Logf("GATE M3b open %s: %s %s, %d bytes, settled in %v, %d evidence entries", b.ID, b.Format.Format, b.Format.Arch, b.Size,
		time.Since(start).Round(time.Millisecond), d.app().Evidence().Len())
	return d
}

// save copies a gate artifact to the out directory.
func (g m3bGate) save(t *testing.T, name string, data []byte) {
	t.Helper()
	if g.out == "" {
		return
	}
	if err := os.MkdirAll(g.out, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(g.out, name), data, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Logf("GATE M3b saved %s", filepath.Join(g.out, name))
}

// ---- Criterion 1: a derived buffer, scanned and cited. ----

// gateStrings picks up to three printable strings of out that are not in
// parent as plain bytes: what only decoding reveals. The characters are
// the ones a YARA-X text string holds without escapes.
func gateStrings(out, parent []byte) []string {
	plain := func(c byte) bool {
		return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte(" _.:/-%,()", c) >= 0
	}
	var picked []string
	seen := map[string]bool{}
	for i := 0; i < len(out) && len(picked) < 3; {
		j := i
		for j < len(out) && plain(out[j]) {
			j++
		}
		if s := strings.TrimSpace(string(out[i:j])); len(s) >= 12 && len(s) <= 64 && !seen[s] &&
			strings.ContainsAny(s, "abcdefghijklmnopqrstuvwxyz") && !bytes.Contains(parent, []byte(s)) {
			seen[s] = true
			picked = append(picked, s)
		}
		i = j + 1
	}
	return picked
}

func (g m3bGate) derived(t *testing.T) {
	ctx := context.Background()
	rec, err := derive.Parse(g.recipe)
	if err != nil {
		t.Fatalf("%s: %v", gateRecipeEnv, err)
	}
	recipe := rec.String()

	// What the recipe makes, by the library, before the App is asked: the
	// gate rule is cut from it and the App's buffer is checked against it.
	data, closeFn, err := buffer.Map(g.packed)
	if err != nil {
		t.Fatal(err)
	}
	var parentID evidence.BufferID
	var want *evidence.Buffer
	var strs []string
	if gerr := buffer.Guard(func() {
		if parentID, err = buffer.SHA256(data); err != nil {
			return
		}
		if want, err = derive.Make(context.Background(), evidence.NewBuffer(parentID, data, nil), rec); err == nil {
			fi := want.Format
			want = evidence.NewBuffer(want.ID, slices.Clone(want.Data), nil) // a slice aliases the mapping
			want.Format = fi
			strs = gateStrings(want.Data, data)
		}
	}); gerr != nil {
		err = gerr
	}
	parentSize := int64(len(data))
	_ = closeFn()
	if err != nil {
		t.Fatalf("recipe %s over %s: %v", recipe, g.packed, err)
	}
	off, n, err := rec.Lead(parentSize)
	if err != nil {
		t.Fatal(err)
	}
	if g.wantDerived != nil && !bytes.Equal(want.Data, g.wantDerived) {
		t.Fatal("the recipe does not make the fixture's inner file")
	}
	decoded := !rec.SliceOnly()
	rulesDir := g.copyRulesets(t)
	var rule strings.Builder
	fmt.Fprintf(&rule, "rule %s {\n  meta:\n    description = \"M3b gate: strings of the derived buffer %s\"\n  strings:\n", gateDerivedRule, recipe)
	for i, s := range strs {
		fmt.Fprintf(&rule, "    $s%d = %q\n", i+1, s)
	}
	cond := "all of them"
	if len(strs) == 0 || !decoded {
		// A carved (plain) object's strings are the parent's too: the
		// size keeps the rule on the object alone.
		cond = strings.TrimPrefix(cond+fmt.Sprintf(" and filesize == %d", len(want.Data)), "all of them and ")
		if len(strs) > 0 {
			cond = "all of them and " + cond
		}
	}
	fmt.Fprintf(&rule, "  condition:\n    %s\n}\n", cond)
	if len(strs) == 0 {
		rule.Reset()
		fmt.Fprintf(&rule, "rule %s {\n  condition:\n    filesize == %d\n}\n", gateDerivedRule, len(want.Data))
	}
	if err := os.MkdirAll(filepath.Join(rulesDir, gateDerivedSet), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(rulesDir, gateDerivedSet, "derived.yar"), []byte(rule.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	gateKeyName := "yara:" + gateDerivedSet + "/" + gateDerivedRule
	t.Logf("GATE M3b derived: recipe %s over %d bytes makes %d bytes (%s %s); gate rule on %d strings the parent does not hold as plain bytes: %q",
		recipe, parentSize, want.Size, want.Format.Format, want.Format.Arch, len(strs), strs)

	w := g.world(t, rulesDir, gateDerivedSet)
	d := g.open(t, w, g.packed)
	a := d.app()
	parentEvidence := a.Evidence().Len()
	if _, ok := a.Evidence().Key(gateKeyName); ok {
		t.Fatalf("%s matches the packed sample itself: it cannot show what the derived buffer adds", gateDerivedRule)
	}

	// 1. The source span, the recipe editor, Enter.
	center := tui.Args{Panel: tui.PanelCenter}
	d.command("jump.to", tui.Args{Offset: off, Length: n, HasOffset: true})
	d.command("panel.focus", center)
	start := time.Now()
	if tail := rec.Tail(); tail != "" {
		d.command("recipe.edit", center)
		if r, open := a.RecipeEditorOpen(); !open || r != derive.SliceRecipe(off, n) {
			t.Fatalf("the recipe editor: %q open %v (status %q)", r, open, a.Status())
		}
		d.typeText(tail)
		if r, _ := a.RecipeEditorOpen(); r != recipe {
			t.Fatalf("typed %q, the editor holds %q", tail, r)
		}
		d.keys("enter")
	} else {
		d.command("derive.open", center)
	}
	d.until("the derived buffer opens and is scanned", 10*time.Minute, func() bool {
		ds, ok := a.Derived()
		return ok && a.Tabs() == 2 && ds.Scanned && a.Settled()
	})
	ds, _ := a.Derived()
	b := a.Buffer()
	took := time.Since(start)
	if b.ID != want.ID || b.Size != want.Size {
		t.Fatalf("the derived buffer is %s (%d bytes), the recipe makes %s (%d bytes)", b.ID, b.Size, want.ID, want.Size)
	}
	src := evidence.Span{BufferID: parentID, Offset: off, Length: n}
	if ds.Recipe != recipe || ds.Parent != src {
		t.Errorf("lineage: recipe %q parent %+v, want %q %+v", ds.Recipe, ds.Parent, recipe, src)
	}
	kinds := map[evidence.Kind]int{}
	var rules []string
	for _, e := range allEntries(a.Evidence()) {
		kinds[e.Kind]++
		if e.Kind == evidence.KindYaraRule {
			rules = append(rules, strings.TrimPrefix(e.Key, "yara:"))
		}
	}
	t.Logf("GATE M3b derived buffer %s: %s %s, %d bytes, opened and scanned in %v; %s; evidence: %d YARA-X rules %v, %d features, %d strings, %d capa (the parent has %d entries)",
		b.ID, b.Format.Format, b.Format.Arch, b.Size, took.Round(time.Millisecond), cmpOr(ds.Corpus, "no corpus lookup"),
		kinds[evidence.KindYaraRule], rules, kinds[evidence.KindFeature], kinds[evidence.KindString], kinds[evidence.KindCapaRule], parentEvidence)
	hitEntry, ok := a.Evidence().Key(gateKeyName)
	if !ok {
		t.Fatalf("the auto-scan did not match %s in the derived buffer (rules %v)", gateDerivedRule, rules)
	}
	var hit *evidence.Span
	for _, c := range hitEntry.Children {
		if len(c.Spans) > 0 {
			hit = &c.Spans[0]
			break
		}
	}
	if len(strs) > 0 {
		if hit == nil || hit.BufferID != b.ID || hit.End() > b.Size || !slices.Contains(strs, string(b.Data[hit.Offset:hit.End()])) {
			t.Fatalf("the gate rule's hit %+v is not one of its strings in the derived buffer's own offsets", hit)
		}
	} else {
		hit = &evidence.Span{BufferID: b.ID, Offset: 0, Length: min(16, b.Size)}
	}
	if kinds[evidence.KindString] == 0 {
		t.Error("the derived buffer has no strings of its own")
	}

	// 2. The parent's Evidence panel: the DERIVED group.
	d.command("tab.select", tui.Args{View: 1})
	groups := a.DerivedGroups()
	if len(groups) != 1 || groups[0].Buffer != b.ID {
		t.Fatalf("the parent's derived groups: %+v", groups)
	}
	gr := groups[0]
	t.Logf("GATE M3b parent group: %q · %s · %d entries, %d new here", gr.Title, gr.Note, len(gr.Entries), len(gr.New))
	if !gr.New[gateKeyName] || !slices.ContainsFunc(gr.Entries, func(e *session.Entry) bool { return e.Key == gateKeyName }) {
		t.Errorf("the group does not list %s as new in the derived buffer", gateDerivedRule)
	}

	// 3. Jump-to from both sides.
	evPanel := tui.Args{Panel: tui.PanelEvidence}
	d.command("panel.focus", evPanel)
	d.command("view.bottom", evPanel)
	d.command("jump.to", tui.Args{Panel: tui.PanelEvidence, Cursor: true})
	d.until("enter on the group row opens the derived tab", time.Minute, func() bool { return a.ActiveTab() == 1 })
	d.command("jump.to", tui.Args{Key: gateKeyName})
	if got := int64(a.Hex().Cursor()); got != hit.Offset && len(strs) > 0 {
		t.Errorf("the derived tab's cursor is at %#x, the hit at %#x", got, hit.Offset)
	}
	d.command("panel.focus", center)
	d.command("derive.source", center)
	wantSrc, _ := derive.SourceSpan(b, hit.Offset, hit.Length)
	if a.ActiveTab() != 0 || int64(a.Hex().Cursor()) != wantSrc.Offset {
		t.Errorf("g p: tab %d, cursor %#x, want the parent at %#x (status %q)", a.ActiveTab(), a.Hex().Cursor(), wantSrc.Offset, a.Status())
	}
	t.Logf("GATE M3b jump-to: the group row opens the hit at derived+%#x; g p lands on the parent's source bytes at %#x", hit.Offset, wantSrc.Offset)

	// 4. A cart item in the derived buffer, saved in its case with the lineage.
	d.command("tab.select", tui.Args{View: 2})
	d.command("jump.to", tui.Args{Offset: hit.Offset, Length: hit.Length, HasOffset: true})
	d.command("panel.focus", center)
	d.keys("c")
	if len(a.CaseItems()) != 1 {
		t.Fatalf("cart items in the derived buffer: %d (status %q)", len(a.CaseItems()), a.Status())
	}
	if err := a.FlushCases(); err != nil {
		t.Fatal(err)
	}
	c, err := w.kases.Load(b.ID)
	if err != nil || c == nil {
		t.Fatalf("the derived buffer's case: %v %v", c, err)
	}
	if len(c.Items) != 1 || c.Items[0].Span == nil || c.Items[0].Span.BufferID != b.ID || c.Items[0].Span.Offset != hit.Offset {
		t.Fatalf("the saved cart item: %+v", c.Items)
	}
	if len(c.Lineage) != 1 || c.Lineage[0].Buffer != b.ID || c.Lineage[0].Parent != src || c.Lineage[0].Recipe != recipe {
		t.Fatalf("the saved lineage: %+v, want %s from %+v by %s", c.Lineage, b.ID, src, recipe)
	}
	fl := c.Items[0]
	t.Logf("GATE M3b case %s.case: cart item #%d on derived[%#x,+%d) %q · lineage: %s = %s over %s[%#x,+%#x)",
		b.ID, fl.ID, fl.Span.Offset, fl.Span.Length, string(b.Data[fl.Span.Offset:fl.Span.End()]), pivotShort(b.ID), recipe, pivotShort(parentID), off, n)
	if raw, err := os.ReadFile(w.kases.Path(b.ID)); err == nil {
		g.save(t, "m3b-derived-"+b.ID.String()+".case", raw)
	}
	_ = ctx
	t.Logf("GATE M3b exit criterion 1 (a derived buffer from a packed sample is scanned and cited in a case): scanned (%d rules, %d strings), %s new under the parent's group, cart item #%d cites %s[%#x,+%#x) through %q",
		kinds[evidence.KindYaraRule], kinds[evidence.KindString], gateDerivedRule, fl.ID, pivotShort(parentID), off, n, rec.Tail())
}

// ---- Criterion 2: the finder's rows become a cluster rule. ----

// pickRows chooses the Common rows the gate puts in the cart, as an
// analyst reading the list top down would: the first four strings and the
// first two masked n-grams that no goodware file has, and the cluster's
// imphash when every member carries it.
func pickRows(rows []finder.Item, n int) []int {
	var picks []int
	strs, grams, feat := 0, 0, false
	for i := range rows {
		it := &rows[i]
		if !it.GoodKnown || it.Good != 0 {
			continue
		}
		switch {
		case it.Kind == finder.KindString && strs < 4:
			strs++
		case it.Kind == finder.KindGram && grams < 2:
			grams++
		case !it.Kind.Scanned() && !feat && it.Cover == n && strings.HasPrefix(it.Key, "feature:pe.imphash="):
			feat = true
		default:
			continue
		}
		picks = append(picks, i)
	}
	return picks
}

func kindCounts(rows []finder.Item) (strs, grams, keys int) {
	for i := range rows {
		switch rows[i].Kind {
		case finder.KindString:
			strs++
		case finder.KindGram:
			grams++
		default:
			keys++
		}
	}
	return
}

func (g m3bGate) clusterLoop(t *testing.T) {
	rulesDir := g.copyRulesets(t)
	w := g.world(t, rulesDir)
	d := g.open(t, w, g.cluster)
	a := d.app()
	self := a.Buffer().ID
	center := tui.Args{Panel: tui.PanelCenter}

	// 1. The cluster: a pivot on its key.
	// The list is the Inspector pane's.
	side := tui.Args{Panel: tui.PanelInspector}
	d.command("pivot.open", tui.Args{Key: g.key})
	d.until("the pivot", 2*time.Minute, func() bool { r := a.PivotRows(); return !r.Loading && !r.SharedPending })
	pr := a.PivotRows()
	if pr.Err != nil || len(pr.Res.Rows) < 2 {
		t.Fatalf("pivot %s: %d rows (%v)", g.key, len(pr.Res.Rows), pr.Err)
	}
	var minSize, maxSize int64
	good := 0
	for i, r := range pr.Res.Rows {
		if i == 0 || r.Size < minSize {
			minSize = r.Size
		}
		maxSize = max(maxSize, r.Size)
		if r.Good {
			good++
		}
	}
	t.Logf("GATE M3b cluster: pivot %s: %d samples (%d goodware), sizes %d to %d bytes; the open sample shares %d to %d indexed keys with them",
		g.key, len(pr.Res.Rows), good, minSize, maxSize, minShared(pr.Shared, self), maxShared(pr.Shared, self))

	// 2. Diff against another member: d on a row.
	d.command("pivot.focus", tui.Args{})
	d.command("view.top", side)
	t.Run("Diff", func(t *testing.T) { g.checkDiff(t, d, self) })
	if g.diffOnly {
		return
	}
	d.command("pivot.open", tui.Args{Key: g.key})

	// 3. a selects every row; g M runs the finder.
	d.command("select.all", side)
	sel := a.Selection()
	if len(sel) < 2 {
		t.Fatalf("the selection after a: %d samples (status %q)", len(sel), a.Status())
	}
	start := time.Now()
	d.command("finder.open", tui.Args{})
	d.until("the finder", 10*time.Minute, func() bool { return a.Finder().Done })
	fs := a.Finder()
	if fs.Err != nil || fs.Result == nil {
		t.Fatalf("finder: %v (status %q)", fs.Err, fs.Status)
	}
	res := fs.Result
	s0, g0, k0 := kindCounts(fs.Rows)
	t.Logf("GATE M3b finder: %d samples (%d could not be read), need %d of them; first run %v (budget %v for N ≤ 20; wall %v); %d strings, %d n-grams and %d keys in common; rows before the confirming scan: %d strings, %d n-grams, %d keys; dropped: %d by the index's goodware counts, %d by the chaff filter, %d overlapping, %d strings that are not text",
		res.N, fs.Missing, res.Need, fs.Took.Round(time.Millisecond), finderBudget, time.Since(start).Round(time.Millisecond),
		res.Strings, res.Grams, res.Keys, s0, g0, k0, res.Dropped.Goodware, res.Dropped.Chaff, res.Dropped.Overlap, res.Dropped.Junk)
	if res.N != len(sel) {
		t.Errorf("the finder ran over %d samples, the selection has %d", res.N, len(sel))
	}
	if res.N <= 20 && fs.Took > finderBudget {
		t.Errorf("finder first run %v over the %v budget for N ≤ 20", fs.Took, finderBudget)
	}
	scanStart := time.Now()
	d.until("the confirming goodware scan", g.timeout, func() bool { f := a.Finder(); return f.Done && !f.Scanning })
	fs = a.Finder()
	res = fs.Result
	s1, g1, k1 := kindCounts(fs.Rows)
	t.Logf("GATE M3b finder confirming scan: %v; %q; dropped by the scan: %d (rows now: %d strings, %d n-grams, %d keys; before: %d, %d, %d); note %q",
		time.Since(scanStart).Round(100*time.Millisecond), fs.ScanNote, res.Dropped.Scanned, s1, g1, k1, s0, g0, k0, fs.Note)
	if strings.Contains(fs.ScanNote, "failed") || strings.Contains(fs.ScanNote, "not scanned") {
		t.Fatalf("the confirming scan: %s", fs.ScanNote)
	}
	// The ranking as the analyst reads it: the top of the list, then
	// where the first rows of each kind sit in it.
	shownKind := map[finder.Kind]int{}
	fullKeys := map[string]int{}
	for i := range fs.Rows {
		it := &fs.Rows[i]
		if !it.Kind.Scanned() && it.Cover == res.N {
			path, _, _ := strings.Cut(strings.TrimPrefix(it.Key, "feature:"), "=")
			fullKeys[path]++
		}
		k := it.Kind
		if !k.Scanned() {
			k = finder.KindRule // every key row counts as one kind here
		}
		if i >= 10 && shownKind[k] >= 8 {
			continue
		}
		shownKind[k]++
		t.Logf("GATE M3b finder row %3d: %-7s score %.2f cover %d/%d good %d (known %v) mal %d  %s", i+1, it.Kind, it.Score, it.Cover, res.N, it.Good, it.GoodKnown, it.Mal, clip(it.Label(), 110))
	}
	t.Logf("GATE M3b finder key rows every member has, by path: %s", topN(fullKeys, 20))
	if s1 < g.wantStr || g1 < g.wantGr || len(fs.Rows) == 0 {
		t.Fatalf("finder rows: %d strings, %d n-grams; want at least %d and %d", s1, g1, g.wantStr, g.wantGr)
	}

	// 4. Mark the top rows (Space) and put them in the cart (c).
	picks := pickRows(fs.Rows, res.N)
	if len(picks) < 2 {
		t.Fatalf("only %d rows to pick among %d", len(picks), len(fs.Rows))
	}
	v := a.CommonView()
	for _, i := range picks {
		d.command("view.top", center)
		if i > 0 {
			d.command("cursor.move", tui.Args{Panel: tui.PanelCenter, DY: i})
		}
		if it, ok := v.CursorItem(); !ok || it.ID != fs.Rows[i].ID {
			t.Fatalf("the Common view's row %d is not the finder's", i)
		}
		d.keys("space")
	}
	if got := len(v.Marked()); got != len(picks) {
		t.Fatalf("%d rows marked, want %d (status %q)", got, len(picks), a.Status())
	}
	d.keys("c")
	d.until("the marked rows reach the cart", 2*time.Minute, func() bool {
		items := a.CartItems()
		return len(items) > 0 && !slices.ContainsFunc(items, func(it cart.Item) bool { return it.Pending != "" })
	})
	items := a.CartItems()
	for _, it := range items {
		if it.Problem != "" {
			t.Errorf("cart item %s: %s", it.Short, it.Problem)
		}
		t.Logf("GATE M3b cart %s %s: %s", it.Var, it.Kind, clip(it.Short, 110))
	}
	kase := a.Case()
	if kase == nil || kase.Cluster == nil || len(kase.Pins) == 0 {
		t.Fatalf("the case holds no cluster or pins after c (status %q)", a.Status())
	}
	t.Logf("GATE M3b cart: %d of %d marked rows became items (%s); the case pins %d samples and records %d cluster members, %d rows",
		len(items), len(picks), a.Status(), len(kase.Pins), len(kase.Cluster.Members), len(kase.Cluster.Rows))
	if len(items) < 2 {
		t.Fatalf("%d cart items", len(items))
	}

	// 5. W: the wizard chooses cluster.
	d.command("wizard.open", tui.Args{})
	d.until("W opens the wizard", time.Minute, func() bool { dr, _, _ := a.Wizard(); return dr != nil })
	desc := "M3b gate: what the commonality finder found in the cluster of " + strings.TrimPrefix(g.key[strings.LastIndexAny(g.key, `\/=`)+1:], "=")
	d.retype(func(s string) string { return metaLine(s, "description", strconv.Quote(desc)) })
	d.until("the lint", 2*time.Minute, func() bool { _, _, l := a.Wizard(); return l.Compiles })
	dr, r, lint := a.Wizard()
	if dr.Template != wizard.FinderCluster {
		t.Fatalf("template %s, want cluster", dr.Template)
	}
	if !lint.Compiles || strings.Contains(r.Text, "import ") {
		t.Fatalf("the rule does not compile against the prelude, or carries an import: %+v\n%s", lint.Findings, r.Text)
	}
	t.Logf("GATE M3b wizard: template %s, rule %s\n%s", dr.Template, r.Name, r.Text)
	cv := r.Cover
	t.Logf("GATE M3b wizard cover: cluster of %d; %d of %d counted (tuned N %d, %d counted items not from the finder); guard %q, filesize < %s (from %d pinned); short %d, rows left out %d; hint %q; warning %q",
		cv.Members, r.N, r.Counted, cv.Tuned, cv.Unknown, r.Guard, wizard.SizeLabel(r.Size), r.Shape.Pinned, len(cv.Short), len(cv.Off), r.FinderHint(), r.FinderWarning())
	if cv.Members != res.N {
		t.Errorf("the wizard's cluster has %d members, the finder ran over %d", cv.Members, res.N)
	}
	if r.Counted == 0 || r.N == 0 || r.N != cv.Tuned || len(cv.Short) != 0 {
		t.Errorf("N %d of %d, tuned %d, short %d: the rule is not tuned to the cluster", r.N, r.Counted, cv.Tuned, len(cv.Short))
	}
	g.save(t, "m3b-cluster-"+r.Name+".yar", []byte(r.Text))

	// 6. T: the wizard test over both corpora.
	testStart := time.Now()
	var malDone time.Duration
	d.command("wizard.test", tui.Args{})
	d.until("the wizard test", g.timeout, func() bool {
		if strings.Contains(a.Status(), "T again in a moment") {
			testStart = time.Now()
			d.command("wizard.test", tui.Args{})
		}
		rep, running := a.TestReport()
		if rep != nil && malDone == 0 {
			if ps := rep.Phases[scan.PhaseMal]; ps.Planned > 0 && ps.Done == ps.Planned {
				malDone = time.Since(testStart)
			}
		}
		return rep != nil && !running && rep.Stage == ruletest.StageDone
	})
	testTime := time.Since(testStart)
	rep, _ := a.TestReport()
	rr := rep.Rule(r.Name)
	if rr == nil {
		t.Fatalf("no report for %s (status %q)", r.Name, a.Status())
	}
	m := rr.Metrics
	mal, goodPh := rep.Phases[scan.PhaseMal], rep.Phases[scan.PhaseGood]
	t.Logf("GATE M3b test %s: %s %v · TP %d · FP %d · near-miss %d/%d · malware done %v · total %v (budget %v)",
		rr.Rule, rr.Verdict, rr.Why, m.TPFiles, m.FPFiles, m.NearMisses[scan.PhaseMal], m.NearMisses[scan.PhaseGood],
		malDone.Round(100*time.Millisecond), testTime.Round(100*time.Millisecond), wizardBudget)
	if o := a.Overfit(); o != nil {
		t.Logf("GATE M3b widen hint: %s; build conditions: [%s] (w + adds the near-misses to the selection, w l leaves the conditions out)", o.Hint(), o.BuildNames())
	} else {
		t.Logf("GATE M3b widen hint: none")
	}
	t.Logf("GATE M3b test phases: malware %d/%d scanned (%d guard-skipped) %s, goodware %d/%d (%d guard-skipped) %s, workers %d, corpus scanned %v, stopped %q",
		mal.Scanned, mal.Planned, mal.GuardSkipped, mib(mal.Bytes), goodPh.Scanned, goodPh.Planned, goodPh.GuardSkipped, mib(goodPh.Bytes), rep.Workers, rep.Corpus, rep.Stopped)
	if !rep.Corpus {
		t.Error("the test did not reach the corpora")
	}
	if rr.Sample == nil || !rr.Sample.Matched {
		t.Error("the rule does not match the open sample")
	}
	// The unit test: the open sample and every pinned member.
	unitOK, refs := 0, map[string]bool{}
	for _, u := range rr.Units {
		refs[u.Ref.SHA256] = true
		if u.Match && u.Matched && u.Pass {
			unitOK++
		} else {
			t.Errorf("reference %s: match %v matched %v pass %v %v", u.Ref.SHA256, u.Match, u.Matched, u.Pass, u.Why)
		}
	}
	for _, id := range sel {
		if id != self && !refs[id.String()] {
			t.Errorf("selected member %s is not a match reference of the test", id)
		}
	}
	t.Logf("GATE M3b unit test: %d of %d match references pass (the open sample and the %d pinned members)", unitOK, len(rr.Units), len(kase.Pins))
	if testTime > wizardBudget {
		t.Errorf("wizard test %v over the %v budget", testTime, wizardBudget)
	}
	if rr.Verdict != ruletest.Pass {
		t.Errorf("the test did not pass: %s %v", rr.Verdict, rr.Why)
	}
	if m.TPFiles < g.wantTP || (g.wantTP > 0 && m.FPFiles != 0) {
		t.Errorf("TP %d, FP %d; want at least %d and no goodware", m.TPFiles, m.FPFiles, g.wantTP)
	}
	if err := a.FlushCases(); err != nil {
		t.Fatal(err)
	}
	if raw, err := os.ReadFile(w.kases.Path(self)); err == nil {
		g.save(t, "m3b-cluster-"+self.String()+".case", raw)
	}
	t.Logf("GATE M3b exit criterion 2 (the finder produces a cluster rule from a cluster, tested on both corpora): %s, %d of %d over a cluster of %d, %s: %d mal / %d good",
		r.Name, r.N, r.Counted, cv.Members, rr.Verdict, m.TPFiles, m.FPFiles)
}

func diffSection(s *samplediff.Section) string {
	name := s.Name
	if s.NameB != "" && s.NameB != s.Name {
		name += " → " + s.NameB
	}
	out := fmt.Sprintf("%-18s %-7s by %-6s A %d B, B %d B, TLSH %d", name, s.Where, s.By, s.A.Length, s.B.Length, s.Dist)
	if s.Where == samplediff.Changed {
		small, larger := samplediff.Mix(s.Ops)
		out += fmt.Sprintf(", %d ranges (read as instructions: %v; %d moved addresses, or by size at most %d bytes and the same length, %d others; the list is split: %v), %d B of A and %d B of B changed, capped %v",
			len(s.Ops), s.Insts, small, samplediff.SmallOp, larger, diffview.Split(s), s.BytesA, s.BytesB, s.Capped)
		if s.Insts {
			// The functions, and how many of their
			// changes are shifted stack offsets.
			changed, onlyA, onlyB := s.FuncMix()
			frame, other, frameOnly := 0, 0, 0
			for i := range s.Funcs {
				f, o := s.Funcs[i].FrameMix()
				frame, other = frame+f, other+o
				if s.Funcs[i].Where == samplediff.Changed && o == 0 {
					frameOnly++
				}
			}
			out += fmt.Sprintf("; functions: %d changed (%d only in their frame), %d only in A, %d only in B, %d the same (%d paired by instructions); their changes: %d of the code, %d shifted stack offsets; listed by function: %v",
				changed, frameOnly, onlyA, onlyB, s.FuncsSame, s.FuncsMoved, other, frame, diffview.ByFunc(s))
		}
	}
	return out
}

// checkDiff runs d on the first pivot row that is not the open sample
// and reports how the two builds' sections paired and what the byte
// diffs found.
func (g m3bGate) checkDiff(t *testing.T, d *driver, self evidence.BufferID) {
	a := d.app()
	rows := a.PivotRows().Res.Rows
	// The cursor row is B: the member whose size is furthest from the
	// open sample's, which is the build most likely to differ.
	size := a.Buffer().Size
	pick, far := -1, int64(-1)
	for i, r := range rows {
		if d := max(r.Size-size, size-r.Size); r.SHA256 != self && d > far {
			pick, far = i, d
		}
	}
	// The rows are in the list's order (newest build first), not the
	// index's: the cursor goes to the row of the sample picked.
	side := tui.Args{Panel: tui.PanelInspector}
	if pv := a.PivotList(); pv != nil && pick >= 0 {
		pv.Top()
		for i := range pv.Rows() {
			if id, ok := pv.RangeKey(i); ok && id == rows[pick].SHA256 {
				pv.Move(0, i)
			}
		}
	}
	d.command("diff.open", side)
	if st, ok := a.SampleDiff(); ok {
		d.until("the diff", 5*time.Minute, func() bool { st, _ = a.SampleDiff(); return st.Done })
		if st.Result != nil && pick >= 0 && st.Result.B != rows[pick].SHA256 {
			t.Logf("GATE M3b note: the Pivot view's cursor row was %s, not row %d of the result", pivotShort(st.Result.B), pick)
		}
	}
	if _, ok := a.SampleDiff(); !ok {
		t.Fatalf("d started no diff over %d rows (status %q)", len(rows), a.Status())
	}
	d.until("the diff", 5*time.Minute, func() bool { st, _ := a.SampleDiff(); return st.Done })
	st, _ := a.SampleDiff()
	if st.Err != nil || st.Result == nil {
		t.Fatalf("diff: %v (status %q)", st.Err, st.Status)
	}
	res := st.Result
	if res.A != self || res.B == self {
		t.Fatalf("diff of %s and %s, want the open sample and another", res.A, res.B)
	}
	groups := map[string]int{}
	for i := range res.Rows {
		groups[res.Rows[i].Group.String()]++
	}
	t.Logf("GATE M3b diff %s ↔ %s: %v; whole-file TLSH distance %d; %d section lines; rows A only %d, B only %d, both %d, changed %d; by group %v; %d changed ranges of the open sample drawn in Hex; notes %q",
		pivotShort(res.A), pivotShort(res.B), st.Took.Round(time.Millisecond), res.TLSH, len(res.Sections),
		res.Count[samplediff.OnlyA], res.Count[samplediff.OnlyB], res.Count[samplediff.Both], res.Count[samplediff.Changed], groups, st.Ranges, res.Notes)
	for i := range res.Sections {
		t.Logf("GATE M3b diff section %s", diffSection(&res.Sections[i]))
	}
}

func minShared(m map[evidence.BufferID]int, self evidence.BufferID) int {
	lo, first := 0, true
	for id, n := range m {
		if id != self && (first || n < lo) {
			lo, first = n, false
		}
	}
	return lo
}

func maxShared(m map[evidence.BufferID]int, self evidence.BufferID) int {
	hi := 0
	for id, n := range m {
		if id != self {
			hi = max(hi, n)
		}
	}
	return hi
}

func clip(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n]) + "…"
	}
	return s
}

func cmpOr(s, def string) string {
	if s == "" {
		return def
	}
	return s
}

func pivotShort(id evidence.BufferID) string {
	s := id.String()
	return s[:4] + "…" + s[len(s)-4:]
}

// ---- The synthetic dry run. ----

// TestGateM3bSynthetic runs both gate loops on a generated home: the
// cluster fixture's five builds, a second strain and goodware, ingested
// and analyzed by the real pipeline and a chaff build, and the staged loader of the transforms' fixture as
// the packed sample.
func TestGateM3bSynthetic(t *testing.T) {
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
	const n = 5
	c := gen.Cluster(n, 6<<10, 4<<10, 21)
	st := gen.Staged()
	cdir := t.TempDir()
	k := 0
	write := func(dir string, b []byte) string {
		k++
		p := filepath.Join(cdir, dir, fmt.Sprintf("f%03d", k))
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	for _, m := range c.Members {
		write("mal", m)
	}
	for _, m := range c.Other {
		write("mal", m)
	}
	packed := write("mal", st.Outer)
	for _, m := range c.Good {
		write("good", m)
	}
	db, err := index.Open(ctx, paths.Index)
	if err != nil {
		t.Fatal(err)
	}
	for _, cp := range []struct {
		name, dir string
		pol       index.Polarity
	}{{"malware", "mal", index.Mal}, {"goodware", "good", index.Good}} {
		if _, err := corpus.Add(ctx, db, paths, cp.name, cp.pol, filepath.Join(cdir, cp.dir), time.Now()); err != nil {
			t.Fatal(err)
		}
		if _, err := corpus.Ingest(ctx, db, paths, cp.name, corpus.Options{}); err != nil {
			t.Fatal(err)
		}
	}
	prod := filepath.Join(paths.Rulesets, rulesets.ProdName)
	if _, err := rulesets.EnsureProd(ctx, prod); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(prod, "gate.yar"), []byte(fmt.Sprintf("rule SB_Drift { strings: $a = %q wide condition: is_pe and $a }\n", c.Wide)), 0o600); err != nil {
		t.Fatal(err)
	}
	rs := engine.NewRuleSets(paths.Rulesets, paths.Compiled, 0, 0)
	var mo yarax.ModuleOutput
	if _, err := exec.LookPath("yr"); err == nil {
		dump, err := yarax.NewDump("")
		if err != nil {
			t.Fatal(err)
		}
		mo = dump
	}
	specs, err := analyze.Engines(nil, rs, mo, adapters.FeatureOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if stt, err := analyze.Run(ctx, db, paths, analyze.Options{Engines: specs, RuleSets: rs}); err != nil || !stt.Finished || stt.Missing != 0 {
		t.Fatalf("analyze: %+v %v", stt, err)
	}
	rs.Close()
	_ = db.Close()
	var sources []chaff.Source
	sysDir := t.TempDir()
	for i := range 2 {
		p := filepath.Join(sysDir, fmt.Sprintf("sys%d", i))
		if err := os.WriteFile(p, []byte("\x00"+c.GoodChaff+"\x00"), 0o600); err != nil {
			t.Fatal(err)
		}
		sources = append(sources, chaff.Source{Path: p, OS: []string{"win11"}})
	}
	if _, err := chaff.Build(ctx, sources, paths.Chaff, chaff.BuildOptions{}); err != nil {
		t.Fatal(err)
	}
	store, err := corpus.OpenStore(paths.Store)
	if err != nil {
		t.Fatal(err)
	}
	memberID, err := buffer.SHA256(c.Members[0])
	if err != nil {
		t.Fatal(err)
	}
	member := store.Path(memberID)
	// The Rich hash names the cluster's builds and nothing else.
	rich := ""
	{
		db, err := index.Open(ctx, paths.Index)
		if err != nil {
			t.Fatal(err)
		}
		se, err := db.SamplesEvidence(ctx, []evidence.BufferID{memberID}, nil)
		_ = db.Close()
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range se {
			for _, key := range e.Keys {
				if strings.HasPrefix(key, "feature:sb.pe.rich.hash=") {
					rich = key
				}
			}
		}
	}
	if rich == "" {
		t.Fatal("the cluster member has no Rich hash key in the index")
	}
	g := m3bGate{paths: paths, chaff: paths.Chaff, mo: func(testing.TB) yarax.ModuleOutput { return mo },
		packed: packed, recipe: derive.Join(st.Off, st.Len, st.Steps), cluster: member, key: rich, timeout: 3 * time.Minute,
		wantDerived: st.Inner, wantStr: 3, wantGr: 1, wantTP: n}
	t.Run("Derived", g.derived)
	t.Run("Cluster", g.clusterLoop)
}
