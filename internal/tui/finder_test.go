package tui

import (
	"context"
	"crypto/sha256"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"

	"staticbench/internal/abdiff"
	"staticbench/internal/analyze"
	"staticbench/internal/cart"
	"staticbench/internal/cases"
	"staticbench/internal/chaff"
	"staticbench/internal/config"
	"staticbench/internal/corpus"
	"staticbench/internal/engine"
	"staticbench/internal/engine/adapters"
	"staticbench/internal/engine/yarax"
	"staticbench/internal/evidence"
	"staticbench/internal/finder"
	"staticbench/internal/index"
	"staticbench/internal/parsers"
	"staticbench/internal/publish"
	"staticbench/internal/rulesets"
	"staticbench/internal/ruletest"
	"staticbench/internal/session"
	"staticbench/internal/theme"
	"staticbench/internal/tui/layout"
	"staticbench/internal/tui/views"
	"staticbench/internal/tui/views/common"
	"staticbench/internal/tui/views/pivot"
	"staticbench/internal/wizard/wizhome"
	"staticbench/testdata/gen"
)

// clusterWorld is a home with gen.Cluster ingested and analyzed by the
// real pipeline: the group's builds but the first (which the tests
// open) and the second group in a malware corpus; the goodware
// in a goodware corpus; and a chaff build that knows one of the two
// strings the goodware shares with them.
type clusterWorld struct {
	paths config.Paths
	db    *index.DB
	store *corpus.Store
	rs    *engine.RuleSets
	mo    yarax.ModuleOutput
	chaff string // the chaff build's directory
	kases *cases.Store
	// publish: app opens with the real wizard home and publisher.
	publish bool

	c     gen.ClusterInfo
	drift []evidence.BufferID // the group's builds in the corpus (members 1…)
	other []evidence.BufferID
	good  []evidence.BufferID
}

// worldSpec is what a world's corpora hold.
type worldSpec struct {
	// groups are the malware corpus's files, by the name the test asks
	// for their IDs under, in ingest order; good the goodware corpus's.
	groups []worldGroup
	good   [][]byte
	// rule is the prod rule set's one file; chaff a string the chaff
	// build knows.
	rule, chaff string
}

type worldGroup struct {
	name  string
	files [][]byte
}

func newClusterWorld(t *testing.T, n int) *clusterWorld {
	t.Helper()
	c := gen.Cluster(n, 6<<10, 4<<10, 21)
	// One published rule the group matches and nothing else does. The
	// chaff build is from system files that hold one of the goodware's
	// two strings; the other is in the goodware corpus only, where the
	// confirming scan finds it.
	w, ids := newWorld(t, worldSpec{
		groups: []worldGroup{{"drift", c.Members[1:]}, {"other", c.Other}}, good: c.Good,
		rule:  fmt.Sprintf("rule SB_Drift { strings: $a = %q wide condition: is_pe and $a }\n", c.Wide),
		chaff: c.GoodChaff,
	})
	w.c, w.drift, w.other, w.good = c, ids["drift"], ids["other"], ids[""]
	return w
}

// newWorld makes a home with spec's corpora ingested and analyzed by the
// real pipeline, and returns each group's sample IDs (the goodware's
// under "").
func newWorld(t *testing.T, spec worldSpec) (*clusterWorld, map[string][]evidence.BufferID) {
	t.Helper()
	empty := filepath.Join(t.TempDir(), "gitconfig")
	if err := os.WriteFile(empty, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GIT_CONFIG_GLOBAL", empty)
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	t.Setenv(config.EnvHome, t.TempDir())
	paths, err := config.Load()
	if err != nil {
		t.Fatal(err)
	}
	if err := paths.Ensure(); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	w := &clusterWorld{paths: paths, kases: cases.Open(filepath.Join(t.TempDir(), "cases"))}
	w.db, err = index.Open(ctx, paths.Index)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = w.db.Close() })
	src := t.TempDir()
	k := 0
	put := func(dir string, data []byte) evidence.BufferID {
		k++
		if err := os.MkdirAll(filepath.Join(src, dir), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(src, dir, fmt.Sprintf("f%03d", k)), data, 0o600); err != nil {
			t.Fatal(err)
		}
		return sha256.Sum256(data)
	}
	ids := map[string][]evidence.BufferID{}
	for _, f := range spec.groups {
		for _, d := range f.files {
			ids[f.name] = append(ids[f.name], put("mal", d))
		}
	}
	for _, d := range spec.good {
		ids[""] = append(ids[""], put("good", d))
	}
	for _, c := range []struct {
		name string
		pol  index.Polarity
		dir  string
	}{{"malware", index.Mal, "mal"}, {"goodware", index.Good, "good"}} {
		if _, err := corpus.Add(ctx, w.db, paths, c.name, c.pol, filepath.Join(src, c.dir), time.Now()); err != nil {
			t.Fatal(err)
		}
		if _, err := corpus.Ingest(ctx, w.db, paths, c.name, corpus.Options{}); err != nil {
			t.Fatal(err)
		}
	}
	prod := filepath.Join(paths.Rulesets, rulesets.ProdName)
	if _, err := rulesets.EnsureProd(ctx, prod); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(prod, "t.yar"), []byte(spec.rule), 0o600); err != nil {
		t.Fatal(err)
	}
	w.rs = engine.NewRuleSets(paths.Rulesets, paths.Compiled, 0, 0)
	t.Cleanup(w.rs.Close)
	if _, err := exec.LookPath("yr"); err == nil {
		d, err := yarax.NewDump("")
		if err != nil {
			t.Fatal(err)
		}
		w.mo = d
	}
	specs, err := analyze.Engines(nil, w.rs, w.mo, adapters.FeatureOptions{})
	if err != nil {
		t.Fatal(err)
	}
	st, err := analyze.Run(ctx, w.db, paths, analyze.Options{Engines: specs, RuleSets: w.rs})
	if err != nil || !st.Finished || st.Missing != 0 {
		t.Fatalf("analyze: %+v %v", st, err)
	}
	w.store, err = corpus.OpenStore(paths.Store)
	if err != nil {
		t.Fatal(err)
	}
	var sources []chaff.Source
	dir := t.TempDir()
	for i := range 2 {
		p := filepath.Join(dir, fmt.Sprintf("sys%d", i))
		if err := os.WriteFile(p, []byte("\x00"+spec.chaff+"\x00"), 0o600); err != nil {
			t.Fatal(err)
		}
		sources = append(sources, chaff.Source{Path: p, OS: []string{"win11"}})
	}
	res, err := chaff.Build(ctx, sources, filepath.Join(dir, "chaff"), chaff.BuildOptions{})
	if err != nil {
		t.Fatal(err)
	}
	w.chaff = res.Dir
	return w, ids
}

// app opens data in the TUI over the world: its index, store, engines,
// chaff build, cases and the wizard's corpus tester.
func (w *clusterWorld) app(t *testing.T, data []byte) *recipeHarness {
	t.Helper()
	router, err := adapters.DefaultWith(adapters.FeatureOptions{}, w.rs, w.mo, nil)
	if err != nil {
		t.Fatal(err)
	}
	f, err := chaff.OpenBuild(w.chaff)
	if err != nil {
		t.Fatal(err)
	}
	eng := &Engines{Router: router, Cache: engine.NewResultCache(w.paths.Cache), Lookup: w.db, SamplePath: w.store.Path}
	opts := Options{WizardView: unfoldedWizard, Theme: theme.MonoTheme(), Engines: eng, Chaff: f, Cases: w.kases,
		RuleTest: abdiff.NewTester(ruletest.NewTester(w.db, w.store, w.paths.Home))}
	if w.publish {
		// The real wizard home and publisher.
		opts.Wizard = &wizhome.Home{Rulesets: w.paths.Rulesets, Author: "sm"}
		opts.Publish = &publish.Home{Rulesets: w.paths.Rulesets, Compiled: w.paths.Compiled, Cache: w.paths.Cache, DB: w.db, Store: w.store, RuleSets: w.rs}
	}
	h := &recipeHarness{t: t, kases: w.kases}
	p := filepath.Join(t.TempDir(), "open.exe")
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := OpenSample(context.Background(), p, opts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	h.a = s.App
	h.a.Update(tea.WindowSizeMsg{Width: 160, Height: 48})
	h.ch = make(chan tea.Msg, 4096)
	s.Bus.Attach(chanSender(h.ch))
	h.settle()
	return h
}

// finderDone waits for the active tab's finder: the run and the
// confirming scan of the goodware corpus.
func finderDone(t *testing.T, h *recipeHarness) {
	t.Helper()
	deadline := time.After(60 * time.Second)
	for {
		_, c := h.a.Update(struct{}{})
		drain(h.a, c)
		f := &h.a.fnd
		key := finderKey{rev: f.rev, gen: h.a.gen, nkeys: h.a.selfKeys()}
		if f.done && !f.running && f.doneKey == key && f.scan == nil {
			h.a.Render()
			return
		}
		select {
		case m := <-h.ch:
			drain(h.a, func() tea.Msg { return m })
		case <-deadline:
			t.Fatalf("the finder did not finish: done %v running %v scan %v", f.done, f.running, f.scan != nil)
		case <-time.After(20 * time.Millisecond):
		}
	}
}

func commonRow(rows []finder.Item, id string) (int, *finder.Item) {
	for i := range rows {
		if rows[i].ID == id {
			return i, &rows[i]
		}
	}
	return -1, nil
}

// goodKey is an indexed key of the open sample that goodware carries.
func goodKey(t *testing.T, a *App) string {
	t.Helper()
	for _, e := range a.ev.All() {
		if session.Indexed(e.Kind) && e.Resolved && e.Prevalence != nil && e.Prevalence.GoodFiles == 3 && e.Prevalence.MalFiles >= 6 {
			return e.Key
		}
	}
	t.Fatal("no evidence key every corpus file carries")
	return ""
}

func sortedStrings(s []string) []string {
	out := slices.Clone(s)
	slices.Sort(out)
	return out
}

func sortedIDs(ids []evidence.BufferID) []string {
	out := make([]string, len(ids))
	for i, id := range ids {
		out[i] = id.String()
	}
	slices.Sort(out)
	return out
}

// TestCommonalityDoneWhen:
// on a synthetic cluster the planted shared string,
// masked n-gram and feature rank top and planted goodware items are
// dropped; the finder re-runs as the selection
// changes. Around it: pivot row selection, ∩ / ∪ composition, the
// shared-evidence column, the malware/goodware split, and c to the cart
// with pinned true positives. The corpora were ingested and analyzed by
// the real pipeline, the goodware scan is the real YARA-X scan, and the
// chaff filter a real build.
func TestCommonalityDoneWhen(t *testing.T) {
	const n = 5
	w := newClusterWorld(t, n)
	h := w.app(t, w.c.Members[0])
	a := h.a
	if !a.Settled() {
		t.Fatal("not settled")
	}
	tab := a.sampleTab
	rich := featureWith(t, a, "feature:sb.pe.rich.hash=").Key
	generic := goodKey(t, a)

	// --- the pivot: rows, the shared-evidence column, selection ---
	widePane(a) // the shared column and the chips need the room
	runQueued(a, "pivot.open", Args{Key: rich})
	_, c := a.Update(struct{}{}) // the shared-evidence counts follow the rows
	drain(a, c)
	r := a.pivotResult(tab)
	if r.Err != nil || r.Loading || len(r.Res.Rows) != n-1 {
		t.Fatalf("pivot on the Rich hash: %d rows (%v), want the group's %d corpus builds", len(r.Res.Rows), r.Err, n-1)
	}
	if r.SharedPending || len(r.Shared) != n-1 {
		t.Fatalf("shared-evidence column: %d counts (pending %v), want one per row", len(r.Shared), r.SharedPending)
	}
	for _, row := range r.Res.Rows {
		if r.Shared[row.SHA256] < 5 {
			t.Errorf("row %s shares %d keys with its own group's build", pivot.ShortHash(row.SHA256), r.Shared[row.SHA256])
		}
	}
	frame := ansi.Strip(a.Render())
	if !strings.Contains(frame, "shared") || !strings.Contains(frame, "[ ]") || !strings.Contains(frame, fmt.Sprintf("[all %d] [mal %d] [good 0]", n-1, n-1)) {
		t.Errorf("the Pivot view lacks the shared column, the checkboxes or the split chips:\n%s", frame)
	}
	// The open sample is in the selection from the start; Space picks
	// the row under the cursor and a every row.
	if got := tab.members(); len(got) != 1 || got[0] != a.buf.ID {
		t.Fatalf("selection before picking: %v", got)
	}
	pressDrain(a, "space")
	if len(tab.members()) != 2 || !strings.Contains(a.Status(), "1 selected + this sample") {
		t.Errorf("after space: %d members, status %q", len(tab.members()), a.Status())
	}
	pressDrain(a, "space")
	if len(tab.members()) != 1 {
		t.Errorf("space again did not unpick: %d members", len(tab.members()))
	}
	// A click on a row's checkbox does the same.
	if x, y, ok := findCellRightOf(a, PanelEvidence, "[ ]"); !ok { // a row's: not an Evidence section's checkbox
		t.Error("no checkbox on screen")
	} else {
		clickDrain(a, x, y, tea.MouseLeft)
		if len(tab.members()) != 2 {
			t.Errorf("a click on a checkbox picked %d members", len(tab.members())-1)
		}
		clickDrain(a, x, y, tea.MouseLeft)
		if len(tab.members()) != 1 {
			t.Error("a second click on the checkbox did not unpick")
		}
	}
	// The row's menu offers the selection too.
	a.Update(keyMsg("g"))
	a.Update(keyMsg("m"))
	if _, items := a.MenuOpen(); !slices.Contains(items, "Select for commonality (and more: shift+click, drag)") || !slices.Contains(items, "Select every row") || !slices.Contains(items, "Common (commonality finder)") {
		t.Errorf("the sample row's menu: %v", items)
	}
	a.Update(keyMsg("esc"))
	pressDrain(a, "a")
	if got := sortedIDs(tab.members()[1:]); !slices.Equal(got, sortedIDs(w.drift)) {
		t.Fatalf("a picked %v, want the group's corpus builds", got)
	}
	if frame := ansi.Strip(a.Render()); strings.Count(frame, "[x]") < n-1 || !strings.Contains(frame, fmt.Sprintf("%d ticked", n-1)) {
		t.Errorf("the picked rows are not drawn:\n%s", frame)
	}

	// --- the finder: the planted items rank top, goodware is dropped ---
	runQueued(a, "finder.open", Args{})
	finderDone(t, h)
	f := &tab.fnd
	if f.err != nil || f.res == nil {
		t.Fatalf("finder: %v", f.err)
	}
	if f.res.N != n || f.self != 0 {
		t.Fatalf("finder over %d samples, self %d", f.res.N, f.self)
	}
	rows := f.rows
	if len(rows) == 0 {
		t.Fatal("no rows")
	}
	// The planted strings are the first string rows: the group's own
	// two and the technique's, which every build of the group has too.
	var top []string
	for i := range rows {
		if it := &rows[i]; it.Kind == finder.KindString && len(top) < 3 {
			top = append(top, it.Text)
			if it.Cover != n || it.Good != 0 || !it.GoodKnown {
				t.Errorf("string row %s: cover %d, good %d (known %v)", it.Label(), it.Cover, it.Good, it.GoodKnown)
			}
		}
	}
	slices.Sort(top)
	if want := []string{w.c.String, w.c.Wide, w.c.TechString}; !slices.Equal(top, sortedStrings(want)) || rows[0].Kind != finder.KindString {
		t.Errorf("the first string rows are %q, want the planted %q", top, want)
	}
	if _, it := commonRow(rows, "s:"+w.c.Wide); it == nil || !it.Wide || it.ASCII {
		t.Errorf("the planted wide string: %+v", it)
	}
	// The planted feature, the Rich hash, is in the first tier of key
	// rows: no key row scores higher, and those beside it are the
	// group's other identity values (its imphash, a section's hashes).
	ri, rit := commonRow(rows, rich)
	if rit == nil || rit.Kind != finder.KindFeature || rit.Cover != n || rit.Good != 0 || !rit.GoodKnown || rit.Mal != n-1 {
		t.Fatalf("the planted feature: row %d %+v", ri, rit)
	}
	for i := range rows {
		it := &rows[i]
		if it.Kind.Scanned() {
			continue
		}
		if it.Score > rit.Score {
			t.Errorf("key row %s scores %.2f, above the planted feature's %.2f", it.Label(), it.Score, rit.Score)
		}
		if i < ri && !strings.Contains(it.Key, "hash=") && !strings.Contains(it.Key, "sha256=") && !strings.Contains(it.Key, "md5=") && !strings.Contains(it.Key, "tlsh=") {
			t.Errorf("key row %s is above the planted feature", it.Label())
		}
	}
	// The first n-gram rows are planted code, and the planted function's
	// row has wildcards over the operands that differ between builds.
	codeLo, codeHi := w.c.CodeAt[0], w.c.CodeAt[0]+int64(len(w.c.Code))
	var fn *finder.Item
	for i := range rows {
		it := &rows[i]
		if it.Kind != finder.KindGram {
			continue
		}
		_, sp, ok := a.finderLocate(tab, it)
		if !ok || !it.Pattern.Match(a.buf.Data[sp.Offset:]) {
			t.Fatalf("n-gram %s does not match the open sample where the finder says", it.Label())
		}
		if sp.Offset >= codeLo && sp.Offset+sp.Length <= codeHi {
			fn = it
			break
		}
		if !strings.Contains(fmt.Sprintf("% X", w.c.TechCode), strings.ReplaceAll(it.Pattern.Hex(), "?", "")) && !it.Pattern.Match(w.c.TechCode[indexOf(w.c.TechCode, it.Pattern.Bytes[:4]):]) {
			t.Errorf("n-gram %s, which is not planted code, is above the planted function's", it.Label())
		}
	}
	if fn == nil || fn.Cover != n || !strings.Contains(fn.Pattern.Hex(), "?") || fn.Good != 0 || !fn.GoodKnown {
		t.Fatalf("the planted function's n-gram: %+v", fn)
	}
	// Planted goodware items are dropped: the feature every file has by
	// the index, one string by the chaff filter, and the other string
	// and the runtime's code by the scan of the goodware corpus.
	d := f.res.Dropped
	if d.Goodware == 0 || d.Chaff != 1 || d.Scanned < 2 {
		t.Errorf("dropped %+v, want keys by the index, 1 string by the chaff filter and at least 2 items by the scan", d)
	}
	for _, id := range []string{generic, "s:" + w.c.GoodChaff, "s:" + w.c.GoodString} {
		if i, _ := commonRow(rows, id); i >= 0 {
			t.Errorf("%s is listed: goodware has it", id)
		}
	}
	for i := range rows {
		it := &rows[i]
		if it.Good != 0 {
			t.Errorf("row %s has %d goodware files", it.Label(), it.Good)
		}
		if it.Kind == finder.KindGram && indexPattern(w.c.Runtime, it) >= 0 {
			t.Errorf("n-gram %s is the runtime's code, which goodware has", it.Label())
		}
	}
	paneWidth(a, 26) // the center has its room back
	frame = ansi.Strip(a.Render())
	for _, want := range []string{"commonality", fmt.Sprintf("%d selected", n), "score", "cover", "string " + fmt.Sprintf("%q", w.c.String), "hex {", "sb.pe.rich.hash="} {
		if !strings.Contains(frame, want) {
			t.Errorf("the Common view lacks %q:\n%s", want, frame)
		}
	}
	if !strings.Contains(a.Status(), "goodware dropped") && !strings.Contains(frame, "goodware scan") {
		t.Errorf("neither the status nor the view says what goodware dropped: %q", a.Status())
	}

	// --- the finder re-runs as the selection changes ---
	// The partial string is in every build but the last: 4 of 5 now, and
	// 4 of 4 once the last build is unpicked.
	_, part := commonRow(rows, "s:"+w.c.Partial)
	if part == nil || part.Cover != n-1 {
		t.Fatalf("the partial string over %d: %+v", n, part)
	}
	last := sha256.Sum256(w.c.Members[n-1])
	extracts, rev := a.extracts.Len(), f.rowsRev
	if extracts != n {
		t.Errorf("%d extracts kept, want one per sample", extracts)
	}
	a.focusPivot()
	for range n {
		if id, _ := tab.pivotView.CursorSample(); id == last {
			break
		}
		pressDrain(a, "j")
	}
	pressDrain(a, "space")
	if tab.isPicked(last) {
		t.Fatal("the last build is still picked")
	}
	finderDone(t, h)
	if f.rowsRev == rev || f.res.N != n-1 {
		t.Fatalf("the finder did not run again: rev %d → %d, N %d", rev, f.rowsRev, f.res.N)
	}
	if _, part = commonRow(f.rows, "s:"+w.c.Partial); part == nil || part.Cover != n-1 || part.Score <= 0.9*f.rows[0].Score {
		t.Errorf("the partial string over %d: %+v", n-1, part)
	}
	if a.extracts.Len() != extracts {
		t.Errorf("%d extracts after the re-run, want the same %d (nothing read again)", a.extracts.Len(), extracts)
	}
	pressDrain(a, "space") // and back in
	finderDone(t, h)
	if f.res.N != n {
		t.Fatalf("after picking it again: N %d", f.res.N)
	}

	// --- composition and the malware/goodware split ---
	widePane(a)
	runQueued(a, "pivot.compose", Args{Name: "or", Key: generic})
	_, c = a.Update(struct{}{})
	drain(a, c)
	total := n - 1 + len(w.other) + len(w.good)
	if r = a.pivotResult(tab); len(r.Res.Rows) != total || tab.pivotKey != rich+" ∪ "+generic {
		t.Fatalf("Rich hash ∪ a key every file has: %d rows, key %q; want %d", len(r.Res.Rows), tab.pivotKey, total)
	}
	if !strings.Contains(ansi.Strip(a.Render()), fmt.Sprintf("[all %d] [mal %d] [good %d]", total, n-1+len(w.other), len(w.good))) {
		t.Errorf("the split chips after the union:\n%s", a.Render())
	}
	pressDrain(a, "t") // malware
	if got := tab.pivotView.Rows(); got != n-1+len(w.other) || tab.pivotView.Split() != pivot.SplitMal {
		t.Errorf("the malware side: %d rows", got)
	}
	pressDrain(a, "t") // goodware
	if got := sortedIDs(tab.pivotView.Samples()); !slices.Equal(got, sortedIDs(w.good)) {
		t.Errorf("the goodware side: %v", got)
	}
	// A click on the "all" chip goes back.
	if x, y, ok := findCell(a, fmt.Sprintf("all %d", total)); !ok {
		t.Error("no all chip on screen")
	} else {
		clickDrain(a, x, y, tea.MouseLeft)
		if tab.pivotView.Split() != pivot.SplitAll {
			t.Error("a click on the all chip did not show every row")
		}
	}
	// ∩ narrows the union back to the group: (rich ∪ generic) ∩ rich.
	runQueued(a, "pivot.compose", Args{Name: "and", Key: rich})
	if r = a.pivotResult(tab); len(r.Res.Rows) != n-1 || tab.pivotKey != rich+" ∪ "+generic+" ∩ "+rich {
		t.Fatalf("(Rich ∪ generic) ∩ Rich: %d rows, key %q", len(r.Res.Rows), tab.pivotKey)
	}
	// Back returns to the union: every pivot is a history entry.
	runQueued(a, "history.walk", Args{Step: -1})
	if tab.pivotKey != rich+" ∪ "+generic {
		t.Errorf("Back from the intersection: pivot %q", tab.pivotKey)
	}

	paneWidth(a, 26)
	// --- both groups selected ---
	// The union lists both groups: pick its malware. What every sample
	// has (the technique) covers them all; what one group has covers
	// its own builds only.
	a.focusPivot()
	tab.pivotView.SetSplit(pivot.SplitMal)
	pressDrain(a, "a")
	all := 1 + n - 1 + len(w.other)
	if len(tab.members()) != all {
		t.Fatalf("%d members after picking the union's malware", len(tab.members()))
	}
	runQueued(a, "finder.open", Args{})
	finderDone(t, h)
	if f.res == nil || f.res.N != all {
		t.Fatalf("finder over both groups: %+v", f.res)
	}
	rows = f.rows
	if _, it := commonRow(rows, "s:"+w.c.TechString); it == nil || it.Cover != all {
		t.Errorf("the technique's string over both groups: %+v", it)
	}
	if _, it := commonRow(rows, "s:"+w.c.String); it == nil || it.Cover != n {
		t.Errorf("the first group's own string over both groups: %+v, want it in its %d builds", it, n)
	}
	tech := false
	for i := range rows {
		it := &rows[i]
		tech = tech || it.Kind == finder.KindGram && indexPattern(w.c.TechCode, it) >= 0 && it.Cover == all
	}
	if !tech {
		t.Error("no n-gram of the technique's code over both groups")
	}

	// --- c: rows to the cart, their samples pinned ---
	// Back to the first group alone.
	for _, id := range w.other {
		tab.setPick(id, false)
	}
	finderDone(t, h)
	rows = f.rows
	v := f.view
	mark := func(id string) {
		t.Helper()
		i, _ := commonRow(rows, id)
		if i < 0 {
			t.Fatalf("no row %s", id)
		}
		runQueued(a, "view.top", Args{})
		for range i {
			pressDrain(a, "j")
		}
		pressDrain(a, "space")
	}
	a.focus = PanelCenter
	_, fn = commonRow(rows, fn.ID)
	if fn == nil {
		t.Fatal("the planted function's n-gram is gone from the group's rows")
	}
	// The imphash is the key row for the cart: a YARA-X module field (the
	// cart writes no condition for a value of staticbench's own parser,
	// such as the Rich hash).
	imphash := featureWith(t, a, "feature:pe.imphash=").Key
	mark("s:" + w.c.String)
	mark(fn.ID)
	mark(imphash)
	mark("s:" + w.c.Partial)
	if got := len(v.Marked()); got != 4 {
		t.Fatalf("%d rows marked", got)
	}
	pressDrain(a, "c")
	if !strings.Contains(a.Status(), "4 rows added to the cart") || !strings.Contains(a.Status(), "pinned as true positives") {
		t.Errorf("status after c: %q", a.Status())
	}
	items := a.CartItems()
	if len(items) != 4 {
		t.Fatalf("%d cart items, want 4: %+v", len(items), items)
	}
	var sawString, sawHex, sawFeature bool
	for _, it := range items {
		if it.Problem != "" || it.Pending != "" {
			t.Errorf("cart item %s: problem %q pending %q", it.Short, it.Problem, it.Pending)
		}
		switch {
		case it.Kind == cart.KindString && strings.Contains(it.Snippet, cart.Quote([]byte(w.c.String))):
			sawString = strings.Contains(it.Snippet, "ascii")
		case it.Kind == cart.KindHex:
			// The cart masks the instructions the n-gram was cut from
			// into the finder's own pattern.
			sawHex = strings.Contains(it.Snippet, fn.Pattern.Hex())
			if !sawHex {
				t.Errorf("the cart's masked hex %s is not the finder's {%s}", it.Snippet, fn.Pattern.Hex())
			}
		case it.Kind == cart.KindFeature:
			sawFeature = it.Key == imphash && strings.Contains(it.Snippet, "pe.imphash()")
		}
	}
	if !sawString || !sawHex || !sawFeature {
		t.Errorf("cart: string %v, masked hex %v, feature %v", sawString, sawHex, sawFeature)
	}
	// The pins: every corpus build of the group (the partial string's
	// row leaves out the last, the others have it), in the case and, once
	// the wizard opens, in its test as match references.
	if got := sortedIDs(tab.cs.kase.Pins); !slices.Equal(got, sortedIDs(w.drift)) {
		t.Errorf("pinned %v, want the group's corpus builds", got)
	}
	if frame := ansi.Strip(a.Render()); !strings.Contains(frame, "· in cart") {
		t.Errorf("the Common view does not mark the rows in the cart:\n%s", frame)
	}
	pressDrain(a, "c") // the cursor's row again: nothing new
	if !strings.Contains(a.Status(), "already there") || len(a.CartItems()) != 4 {
		t.Errorf("c on a row in the cart: %q, %d items", a.Status(), len(a.CartItems()))
	}
	runQueued(a, "wizard.open", Args{})
	h.settle()
	spec := a.TestSpec()
	var refs []string
	for _, m := range spec.Match {
		refs = append(refs, m.SHA256)
	}
	slices.Sort(refs)
	if want := sortedIDs(append([]evidence.BufferID{a.buf.ID}, w.drift...)); !slices.Equal(refs, want) {
		t.Errorf("the wizard's match references %v, want the sample and the pinned builds %v", refs, want)
	}
	// The case on disk has the pins.
	h.settle()
	kase, err := w.kases.Load(a.buf.ID)
	if err != nil || kase == nil || len(kase.Pins) != len(w.drift) {
		t.Errorf("the saved case: %v, pins %v", err, kase)
	}

	// Enter on a row goes to it in the open sample.
	runQueued(a, "finder.open", Args{})
	a.focus = PanelCenter
	i, _ := commonRow(f.rows, "s:"+w.c.String)
	runQueued(a, "view.top", Args{})
	for range i {
		pressDrain(a, "j")
	}
	pressDrain(a, "enter")
	if want := int64(strings.Index(string(a.buf.Data), w.c.String)); int64(a.hexView.Cursor()) != want {
		t.Errorf("Enter on the string row: cursor %#x, want %#x", a.hexView.Cursor(), want)
	}
}

// indexOf is where sub starts in b, or 0 (so a slice from it is valid).
func indexOf(b, sub []byte) int {
	return max(strings.Index(string(b), string(sub)), 0)
}

// indexPattern is where the row's pattern matches in data, or -1.
func indexPattern(data []byte, it *finder.Item) int {
	p := it.Pattern
	for i := 0; i+p.Len() <= len(data); i++ {
		if p.Match(data[i:]) {
			return i
		}
	}
	return -1
}

// findCell is the screen cell where s starts in the current frame.
// findCellRightOf is findCell past the right edge of panel id.
func findCellRightOf(a *App, id layout.ID, s string) (x, y int, ok bool) {
	r, _ := a.Layout().Rect(id)
	for row, line := range strings.Split(ansi.Strip(a.Render()), "\n") {
		cells := []rune(line)
		if len(cells) <= r.X+r.W {
			continue
		}
		if i := strings.Index(string(cells[r.X+r.W:]), s); i >= 0 {
			return r.X + r.W + len([]rune(string(cells[r.X+r.W:])[:i])), row, true
		}
	}
	return 0, 0, false
}

func findCell(a *App, s string) (x, y int, ok bool) {
	for row, line := range strings.Split(ansi.Strip(a.Render()), "\n") {
		if i := strings.Index(line, s); i >= 0 {
			return len([]rune(line[:i])), row, true
		}
	}
	return 0, 0, false
}

// TestCommonView: the view's own rows and marks, without a corpus.
func TestCommonView(t *testing.T) {
	rows := []finder.Item{
		{Kind: finder.KindString, ID: "s:a", Text: "alpha-string", ASCII: true, Cover: 4, GoodKnown: true, Score: 0.96},
		{Kind: finder.KindString, ID: "s:b", Text: "wide-string", Wide: true, Cover: 3, Score: 0.61},
		{Kind: finder.KindFeature, ID: "feature:pe.imphash=ab", Key: "feature:pe.imphash=ab", Cover: 4, Good: 2, GoodKnown: true, Score: 0.2},
	}
	st := common.State{Rows: rows, Rev: 1, N: 4, Picked: 4}
	v := common.New(func() common.State { return st })
	tk := theme.Resolve(theme.MonoTheme())
	frame := ansi.Strip(v.Render(views.Context{W: 100, H: 10, Tokens: tk, Focused: true}))
	for _, want := range []string{"commonality  4 selected · 3 rows", "score", `string "alpha-string"`, `string "wide-string"  (wide)`,
		"feature pe.imphash=ab", "4/4", "3/4", "?"} {
		if !strings.Contains(frame, want) {
			t.Errorf("frame lacks %q:\n%s", want, frame)
		}
	}
	if v.Hit(views.Point{X: 1, Y: 2}) != views.ZoneFold || v.Hit(views.Point{X: 20, Y: 2}) != views.ZoneData {
		t.Error("the checkbox and the row are not their zones")
	}
	if !v.ToggleMark(&views.Point{X: 1, Y: 3}) || len(v.Marked()) != 1 || v.Marked()[0].ID != "s:b" {
		t.Errorf("marking the second row: %+v", v.Marked())
	}
	if n := v.MarkAll(); n != 3 {
		t.Errorf("MarkAll marked %d", n)
	}
	if n := v.MarkAll(); n != 0 {
		t.Errorf("MarkAll again left %d marked", n)
	}
	// New rows: the cursor follows its item, and marks of rows that are
	// gone are dropped.
	v.ToggleMark(&views.Point{X: 1, Y: 2})
	v.ToggleMark(&views.Point{X: 1, Y: 4})
	st = common.State{Rows: []finder.Item{rows[2], rows[1]}, Rev: 2, N: 4, Picked: 4}
	if it, _ := v.CursorItem(); it == nil || it.ID != rows[2].ID || v.CursorIndex() != 0 {
		t.Errorf("the cursor did not follow its item: %+v", it)
	}
	if m := v.Marked(); len(m) != 1 || m[0].ID != rows[2].ID {
		t.Errorf("marks after the rows changed: %+v", m)
	}
	// A narrow panel keeps the rows.
	if frame := ansi.Strip(v.Render(views.Context{W: 30, H: 6, Tokens: tk})); !strings.Contains(frame, "0.20") {
		t.Errorf("at 30 columns:\n%s", frame)
	}
	st = common.State{Rev: 3, Picked: 1, Empty: "pick samples"}
	if frame := ansi.Strip(v.Render(views.Context{W: 80, H: 6, Tokens: tk})); !strings.Contains(frame, "pick samples") {
		t.Errorf("empty:\n%s", frame)
	}
}

// goldenFinderResult is a finder run over gen.Cluster with a fixed
// index and scan: what the Common view's golden frames show.
func goldenFinderResult(t *testing.T) *finder.Result {
	t.Helper()
	c := gen.Cluster(4, 6<<10, 4<<10, 7)
	const (
		rich = "feature:sb.pe.rich.hash=51e0aa3b51e0aa3b51e0aa3b51e0aa3b"
		capa = "capa:encrypt data using RC4 KSA"
		rule = "yara:prod/MAL_Win_Drift_Loader"
	)
	var ms []finder.Member
	for i, d := range c.Members {
		file, _ := parsers.Parse(d)
		x, err := finder.Sample(context.Background(), d, file)
		if err != nil {
			t.Fatal(err)
		}
		keys := []string{rich, rule}
		if i < 3 {
			keys = append(keys, capa)
		}
		ms = append(ms, finder.Member{ID: sha256.Sum256(d), X: x, Data: d, Keys: keys})
	}
	res, err := finder.Run(context.Background(), ms, finder.Options{}, finder.Env{
		Prevalence: func(_ context.Context, keys []string) (map[string]evidence.Prevalence, error) {
			out := map[string]evidence.Prevalence{}
			for _, k := range keys {
				out[k] = evidence.Prevalence{MalFiles: 4}
			}
			return out, nil
		}})
	if err != nil {
		t.Fatal(err)
	}
	// The scan: what the goodware files hold is dropped.
	good := map[string]int{}
	for _, it := range res.Unconfirmed() {
		n := 0
		for _, g := range c.Good {
			if it.Kind == finder.KindString && strings.Contains(string(g), it.Text) || it.Kind == finder.KindGram && indexPattern(g, &it) >= 0 {
				n++
			}
		}
		good[it.ID] = n
	}
	res.Confirm(good)
	return res
}

// TestGoldenCommon: the Common view over a finished run, with two rows
// marked.
func TestGoldenCommon(t *testing.T) {
	res := goldenFinderResult(t)
	for _, sz := range goldenSizes {
		pw := newPivotWorld(t, sz[0], sz[1])
		a := pw.a
		pressDrain(a, "n", "n", "p")
		pressDrain(a, "a")
		a.cmdFinder(Args{})
		tab := a.sampleTab
		f := &tab.fnd
		// The run's answer, as applyFinder leaves it.
		f.res, f.rows, f.done, f.self = res, res.Rows(), true, -1
		f.doneKey = finderKey{rev: f.rev, gen: a.gen, nkeys: tab.selfKeys()}
		f.rowsRev++
		f.scanNote = fmt.Sprintf("goodware scan: %d dropped", res.Dropped.Scanned)
		a.status = ""
		a.Render()
		f.view.ToggleMark(nil)
		f.view.Move(0, 2)
		f.view.ToggleMark(nil)
		checkGolden(t, "common", sz[0], sz[1], a.Render())
	}
}
