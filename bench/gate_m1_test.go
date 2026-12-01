package bench

import (
	"context"
	"database/sql"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"
	_ "github.com/mattn/go-sqlite3" // read-only index checks

	"staticbench/internal/analyze"
	"staticbench/internal/chaff"
	"staticbench/internal/config"
	"staticbench/internal/corpus"
	"staticbench/internal/engine"
	"staticbench/internal/engine/adapters"
	"staticbench/internal/engine/yarax"
	"staticbench/internal/evidence"
	"staticbench/internal/index"
	"staticbench/internal/profile"
	"staticbench/internal/rulesets"
	"staticbench/internal/session"
	"staticbench/internal/tui"
	"staticbench/internal/tui/views/inspect"
	"staticbench/internal/tui/views/pivot"
	"staticbench/testdata/gen"
)

// The M1 gate: on a real PE, with the real
// engines, index and store,
//
//   - YARA-X, features and their prevalence arrive in under 1 s
//     (TestGateM1Open, with and without the result cache);
//   - every enabled Evidence kind shows prevalence (rules and features:
//     index counts; strings: the chaff verdict; regions: not indexed) and
//     jumps to its spans (TestGateM1Evidence);
//   - a pivot opens any matched corpus file (TestGateM1Pivot): every
//     posted sample has its store file, and pivot rows open in a tab;
//   - the default and rare-mal profiles filter real prevalence
//     (TestGateM1Profiles).
//
// Against the real home these run only when STATICBENCH_GATE_HOME=1 and
// STATICBENCH_GATE_FILE name it (`make gate GATE_FILE=…`), so `make check`
// never reads a real sample or the corpus index. TestGateM1Synthetic runs
// the same checks on a generated home every time. Samples are mapped
// read-only and parsed; nothing is executed.
const (
	gateHomeEnv = "STATICBENCH_GATE_HOME" // "1": the M1 gate against $STATICBENCH_HOME (or ~/.staticbench)
	gateRunsEnv = "STATICBENCH_GATE_RUNS" // timed opens per mode (default 10)
	m1Budget    = time.Second             // M1 exit: YARA-X + features + prevalence on a real PE
)

// m1Gate is one gate target: a home (index, store, rule sets, cache) and
// a sample to open.
type m1Gate struct {
	paths config.Paths
	file  string
	mo    func(testing.TB) yarax.ModuleOutput
	chaff bool // load the current chaff build (strings get their verdict)
	runs  int
}

// realGate is the analyst's home and STATICBENCH_GATE_FILE, or a skip.
func realGate(t *testing.T) m1Gate {
	t.Helper()
	if os.Getenv(gateHomeEnv) != "1" {
		t.Skip("set " + gateHomeEnv + "=1 and " + gateFileEnv + " to run the M1 gate on the real home")
	}
	file := gateFile(t)
	paths, err := config.Load()
	if err != nil {
		t.Fatal(err)
	}
	runs := 10
	if v := os.Getenv(gateRunsEnv); v != "" {
		if _, err := fmt.Sscan(v, &runs); err != nil || runs < 1 {
			t.Fatalf("%s=%q", gateRunsEnv, v)
		}
	}
	return m1Gate{paths: paths, file: file, mo: moduleOutput, chaff: os.Getenv(gateChaffEnv) == "1", runs: runs}
}

// engines builds the engine pool `staticbench open` builds (cmd/staticbench
// openEngines): prod rules, module features (yr dump or the capi fork,
// else native), FLOSS falling back to strx, capa not enabled, index.db
// for prevalence and the store for pivot samples. withCache adds the
// per-sample result cache, as `open` does; without it every engine runs.
func (g m1Gate) engines(tb testing.TB, withCache bool) (*tui.Engines, *index.DB, func()) {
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
	store, err := corpus.OpenStore(g.paths.Store)
	if err != nil {
		tb.Fatal(err)
	}
	eng := &tui.Engines{Router: router, Lookup: db, SamplePath: store.Path}
	if withCache {
		eng.Cache = engine.NewResultCache(g.paths.Cache)
	}
	return eng, db, func() {
		rs.Close()
		if c, ok := mo.(interface{ Close() error }); ok {
			_ = c.Close()
		}
		_ = db.Close()
	}
}

func (g m1Gate) options(tb testing.TB, eng *tui.Engines) tui.Options {
	tb.Helper()
	opts := tui.Options{Engines: eng, Profiles: tui.LoadProfiles(g.paths)}
	if g.chaff {
		f, err := chaff.OpenCurrent(g.paths.Chaff)
		if err != nil {
			tb.Fatalf("%s=1 but: %v", gateChaffEnv, err)
		}
		opts.Chaff = f
	}
	return opts
}

// indexed reports whether a kind's keys live in the corpus index.
func indexed(k evidence.Kind) bool { return k == evidence.KindYaraRule || k == evidence.KindFeature }

// evidenceTimes is one open: until each engine slot finished, and until
// every rule and feature key had its prevalence.
type evidenceTimes struct {
	yara, features, prevalence time.Duration
	keys                       int
}

// evidenceReady: both indexed slots are done and every indexed key has
// been answered by the resolver.
func evidenceReady(st *session.Store, t *evidenceTimes, start time.Time) (bool, error) {
	if st == nil {
		return false, nil
	}
	done := true
	for _, s := range []struct {
		slot string
		at   *time.Duration
	}{{adapters.SlotYara, &t.yara}, {adapters.SlotFeatures, &t.features}} {
		es, ok := st.Status(s.slot)
		if !ok || !es.Done {
			done = false
			continue
		}
		if es.Err != nil {
			return false, fmt.Errorf("%s failed: %w", s.slot, es.Err)
		}
		if *s.at == 0 {
			*s.at = time.Since(start)
		}
	}
	if !done {
		return false, nil
	}
	n := 0
	for _, k := range []evidence.Kind{evidence.KindYaraRule, evidence.KindFeature} {
		for _, e := range st.Kind(k) {
			if !e.Resolved {
				return false, nil
			}
			n++
		}
	}
	t.prevalence, t.keys = time.Since(start), n
	return true, nil
}

// openToEvidence opens path and applies bus messages until YARA-X,
// features and their prevalence are all in (the M1 exit criterion), at
// 160×48. Strings and the structure parse keep running; they are not
// waited for.
func openToEvidence(ctx context.Context, path string, opts tui.Options) (*tui.Session, evidenceTimes, error) {
	var t evidenceTimes
	start := time.Now()
	s, err := tui.OpenSamples(ctx, []string{path}, opts)
	if err != nil {
		return nil, t, err
	}
	ch := make(chan tea.Msg, 1024)
	s.Bus.Attach(chanSender(ch))
	s.App.Update(tea.WindowSizeMsg{Width: 160, Height: 48})
	deadline := time.After(30 * time.Second)
	for {
		ok, err := evidenceReady(s.App.Evidence(), &t, start)
		if err != nil || ok {
			_ = s.App.View()
			return s, t, err
		}
		select {
		case m := <-ch:
			s.App.Update(m)
		case <-deadline:
			_ = s.Close()
			return nil, t, fmt.Errorf("no YARA-X + features + prevalence after 30 s (%+v)", t)
		}
	}
}

func durP95(ds []time.Duration) time.Duration {
	s := slices.Clone(ds)
	slices.Sort(s)
	return s[(len(s)*95+99)/100-1]
}

func (g m1Gate) checkOpen(t *testing.T) {
	ctx := context.Background()
	for _, mode := range []struct {
		name  string
		cache bool
	}{{"engines run (no result cache)", false}, {"reopen (result cache)", true}} {
		var total, yara, feats []time.Duration
		var keys int
		for i := 0; i <= g.runs; i++ { // run 0 warms the page cache and the compiled rules
			eng, _, closeEng := g.engines(t, mode.cache)
			s, tm, err := openToEvidence(ctx, g.file, g.options(t, eng))
			if err != nil {
				closeEng()
				t.Fatalf("%s: %v", mode.name, err)
			}
			_ = s.Close()
			closeEng()
			if i == 0 {
				t.Logf("GATE M1 %s: first run %v (yara-x %v, features %v)", mode.name, tm.prevalence, tm.yara, tm.features)
				continue
			}
			total, yara, feats = append(total, tm.prevalence), append(yara, tm.yara), append(feats, tm.features)
			keys = tm.keys
		}
		got := durP95(total)
		t.Logf("GATE M1 %s: YARA-X + features + prevalence p95 %v over %d runs (yara-x done p95 %v, features %v), %d indexed keys",
			mode.name, got, len(total), durP95(yara), durP95(feats), keys)
		if got > m1Budget {
			t.Errorf("%s: p95 %v misses the M1 exit criterion (%v)", mode.name, got, m1Budget)
		}
	}
}

// settled opens the gate file with the real engines (result cache on) and
// waits for everything the open started.
func (g m1Gate) settled(t *testing.T) (*tui.Session, *index.DB) {
	t.Helper()
	eng, db, closeEng := g.engines(t, true)
	t.Cleanup(closeEng)
	s := openedAppsAt(t, []string{g.file}, g.options(t, eng))
	return s, db
}

type kindReport struct {
	entries, prevalence, spans, jumped, steps, fileLevel int
	bad                                                  []string
}

func (r *kindReport) fail(format string, a ...any) {
	if len(r.bad) < 10 {
		r.bad = append(r.bad, fmt.Sprintf(format, a...))
	} else if len(r.bad) == 10 {
		r.bad = append(r.bad, "…")
	}
}

// maxStringJumps caps the strings walked through jump.to (a real PE has
// tens of thousands); they are spread over the whole list.
const maxStringJumps = 2000

func (g m1Gate) checkEvidence(t *testing.T) {
	s, _ := g.settled(t)
	a := s.App
	st := a.Evidence()
	buf, size := st.Buffer(), st.Size()
	reports := map[evidence.Kind]*kindReport{}
	stride := map[evidence.Kind]int{}
	if n := len(st.StringEntries()); n > maxStringJumps {
		stride[evidence.KindString] = n / maxStringJumps
	}
	seen := map[evidence.Kind]int{}
	for _, e := range allEntries(st) {
		r := reports[e.Kind]
		if r == nil {
			r = &kindReport{}
			reports[e.Kind] = r
		}
		r.entries++
		switch {
		case indexed(e.Kind):
			if e.Resolved && e.Prevalence != nil {
				r.prevalence++
			} else {
				r.fail("%s: no prevalence", e.Key)
			}
		case e.Kind == evidence.KindString:
			if e.Chaff != nil {
				r.prevalence++ // a string's prevalence is its chaff verdict (M1 decision 3)
			} else if g.chaff {
				r.fail("%s %q: no chaff verdict", e.Key, e.Value)
			}
		case e.Kind == evidence.KindRegion:
			if e.Prevalence != nil {
				r.fail("%s: a region has prevalence; regions are not indexed", e.Key)
			}
		}
		seen[e.Kind]++
		if k := stride[e.Kind]; k > 1 && seen[e.Kind]%k != 0 {
			continue
		}
		ms := inspect.Matches(&e.Evidence, buf, size)
		a.Run("jump.to", tui.Args{Key: e.Key})
		if len(ms) == 0 {
			r.fileLevel++
			if e.Kind == evidence.KindYaraRule && !strings.Contains(a.Status(), "file-level") {
				r.fail("%s: no spans and no file-level message (%q)", e.Key, a.Status())
			}
			continue
		}
		r.spans++
		if got := int64(a.Hex().Cursor()); got != ms[0].Span.Offset {
			r.fail("%s: jump landed at %#x, first match %#x", e.Key, got, ms[0].Span.Offset)
			continue
		}
		r.jumped++
		for i := 1; i < min(len(ms), 4); i++ { // Tab through the next matches
			a.Run("match.step", tui.Args{Step: 1})
			if got := int64(a.Hex().Cursor()); got != ms[i].Span.Offset {
				r.fail("%s: match %d at %#x, want %#x", e.Key, i+1, got, ms[i].Span.Offset)
				break
			}
			r.steps++
		}
	}
	for _, slot := range []string{adapters.SlotYara, adapters.SlotFeatures, adapters.SlotStrings, adapters.SlotCapa} {
		es, ok := st.Status(slot)
		if !ok {
			t.Logf("GATE M1 slot %s: not routed", slot)
			continue
		}
		var gaps []string
		for _, gp := range es.Gaps {
			gaps = append(gaps, gp.String())
		}
		t.Logf("GATE M1 slot %s: %s %s, %d evidence, cached %v, err %v, gaps %v", slot, es.Impl, es.Version, es.Count, es.Cached, es.Err, gaps)
	}
	kinds := make([]evidence.Kind, 0, len(reports))
	for k := range reports {
		kinds = append(kinds, k)
	}
	slices.Sort(kinds)
	for _, k := range kinds {
		r := reports[k]
		t.Logf("GATE M1 kind %s: %d entries, %d with prevalence, %d jumped to their first span (%d with spans checked), %d Tab steps, %d file-level",
			k, r.entries, r.prevalence, r.jumped, r.spans, r.steps, r.fileLevel)
		for _, b := range r.bad {
			t.Errorf("kind %s: %s", k, b)
		}
	}
	for _, k := range []evidence.Kind{evidence.KindYaraRule, evidence.KindFeature} {
		if reports[k] == nil {
			t.Errorf("no %s evidence on the gate file", k)
		}
	}
	if es, ok := st.Status(adapters.SlotCapa); !ok || !gapSays(es, "not enabled") {
		t.Errorf("capa should say not enabled: %+v", es)
	}
}

func gapSays(es session.EngineStatus, text string) bool {
	for _, g := range es.Gaps {
		if strings.Contains(g.String(), text) {
			return true
		}
	}
	return false
}

// runCommand runs a command as a key would, then the commands it queued
// (Run hands some to the next Update, as pivotApp relies on), as the
// runtime would. A pivot query and a sample open both land this way.
func runCommand(a *tui.App, id tui.CommandID, args tui.Args) {
	runCmds(a, a.Run(id, args))
	_, cmd := a.Update(tea.WindowSizeMsg{Width: 160, Height: 48})
	runCmds(a, cmd)
}

// centerPivot is the active tab's Pivot view, if it has one.
func centerPivot(a *tui.App) *pivot.View { return a.PivotList() }

// pivotKeys picks the gate file's indexed keys to pivot on: every rule
// that some corpus sample carries, then the rarest and the most common
// features.
func pivotKeys(st *session.Store) []*session.Entry {
	var rules, feats []*session.Entry
	for _, e := range allEntries(st) {
		if !indexed(e.Kind) || e.Prevalence == nil || e.Prevalence.MalFiles+e.Prevalence.GoodFiles == 0 {
			continue
		}
		if e.Kind == evidence.KindYaraRule {
			rules = append(rules, e)
		} else {
			feats = append(feats, e)
		}
	}
	files := func(e *session.Entry) int { return e.Prevalence.MalFiles + e.Prevalence.GoodFiles }
	sort.SliceStable(feats, func(i, j int) bool { return files(feats[i]) < files(feats[j]) })
	if len(feats) > 13 {
		feats = append(feats[:10], feats[len(feats)-3:]...)
	}
	return append(rules, feats...)
}

func (g m1Gate) checkPivot(t *testing.T) {
	ctx := context.Background()
	s, db := g.settled(t)
	a := s.App
	store, err := corpus.OpenStore(g.paths.Store)
	if err != nil {
		t.Fatal(err)
	}

	// Every sample with a posting has its bytes in the store, at its size:
	// whatever a pivot lists can be opened.
	ro, err := sql.Open("sqlite3", "file:"+g.paths.Index+"?mode=ro")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ro.Close() }()
	start := time.Now()
	rows, err := ro.QueryContext(ctx, `SELECT s.sha256, s.size FROM sample s WHERE EXISTS (SELECT 1 FROM posting p WHERE p.sample_id = s.id)`)
	if err != nil {
		t.Fatal(err)
	}
	var posted, missing, wrongSize int
	var bad []string
	for rows.Next() {
		var h []byte
		var size int64
		if err := rows.Scan(&h, &size); err != nil {
			t.Fatal(err)
		}
		var id evidence.BufferID
		copy(id[:], h)
		posted++
		fi, err := os.Stat(store.Path(id))
		switch {
		case err != nil:
			missing++
		case fi.Size() != size:
			wrongSize++
		default:
			continue
		}
		if len(bad) < 5 {
			bad = append(bad, id.String())
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	_ = rows.Close()
	t.Logf("GATE M1 store: %d posted samples checked in %v: %d missing, %d wrong size", posted, time.Since(start).Round(time.Millisecond), missing, wrongSize)
	if posted == 0 || missing+wrongSize > 0 {
		t.Errorf("posted samples without a store file: %d missing, %d wrong size %v", missing, wrongSize, bad)
	}

	keys := pivotKeys(a.Evidence())
	if len(keys) == 0 {
		t.Fatal("the gate file has no indexed key that any corpus sample carries")
	}
	rng := rand.New(rand.NewPCG(1, 2))
	opened, tried := 0, 0
	for _, e := range keys {
		qs := time.Now()
		res, err := db.Pivot(ctx, e.Key, index.PivotOptions{})
		if err != nil {
			t.Fatalf("pivot %s: %v", e.Key, err)
		}
		q := time.Since(qs)
		p := e.Prevalence
		if res.Total < max(p.MalFiles, p.GoodFiles) || res.Total > p.MalFiles+p.GoodFiles {
			t.Errorf("pivot %s: %d samples, prevalence %d mal / %d good", e.Key, res.Total, p.MalFiles, p.GoodFiles)
		}
		t.Logf("GATE M1 pivot %s: %d samples (%d listed) in %v; prevalence %d mal / %d good",
			e.Key, res.Total, len(res.Rows), q.Round(time.Microsecond), p.MalFiles, p.GoodFiles)
		if tried >= 6 || res.Total < 2 { // a few pivots that list other samples; the store check covers the rest
			continue
		}
		tried++
		// Through the TUI: p on the key, then O on rows of the pivot list
		// (the Inspector pane's, which p gives the keys).
		runCommand(a, "pivot.open", tui.Args{Key: e.Key})
		pv := centerPivot(a)
		if pv == nil || pv.Rows() == 0 {
			t.Errorf("pivot %s: no Pivot view rows (%q)", e.Key, a.Status())
			continue
		}
		for _, i := range []int{0, pv.Rows() - 1, rng.IntN(pv.Rows())} {
			pv.Top()
			pv.Move(0, i)
			id, ok := pv.CursorSample()
			if !ok {
				t.Errorf("pivot %s: no sample on row %d", e.Key, i)
				continue
			}
			if id == a.Evidence().Buffer() {
				continue // the open sample itself
			}
			tabs := a.Tabs()
			runCommand(a, "sample.open", tui.Args{Panel: tui.PanelInspector, NewTab: true})
			switch {
			case a.Tabs() == tabs+1 && a.Evidence() != nil && a.Evidence().Buffer() == id:
				opened++
			case strings.Contains(a.Status(), "already open"):
			default:
				t.Errorf("pivot %s row %d: %s did not open in a new tab (%q)", e.Key, i, id, a.Status())
			}
			runCommand(a, "tab.select", tui.Args{View: 1}) // back to the gate file
		}
	}
	t.Logf("GATE M1 pivot: %d keys, %d corpus samples opened in new tabs from the Pivot view", len(keys), opened)
	if opened == 0 {
		t.Error("no pivot sample opened")
	}
}

func (g m1Gate) checkProfiles(t *testing.T) {
	s, _ := g.settled(t)
	a := s.App
	st := a.Evidence()
	env := &profile.Env{Buffer: st.Buffer()}
	// Each section has a lens of its own. The
	// strings have none: their filter is the STRINGS chip, in the panel
	// and in the Strings view.
	lenses := map[evidence.Kind]string{evidence.KindYaraRule: "evidence.yara", evidence.KindFeature: "evidence.features"}
	for _, id := range []string{"default", "rare-mal"} {
		for _, k := range []evidence.Kind{evidence.KindYaraRule, evidence.KindFeature} {
			runCommand(a, "profile.use", tui.Args{Name: id, Lens: lenses[k]})
			lens := a.ProfileLens(lenses[k])
			if lens == nil || lens.Profile().ID != id {
				t.Fatalf("profile %s not active for %s (%q)", id, k, a.Status())
			}
			ents := st.Kind(k)
			start := time.Now()
			kept, hidden := lens.Apply(ents, env)
			d := time.Since(start)
			var top []string
			for _, e := range kept[:min(len(kept), 5)] {
				badge := ""
				if e.Prevalence != nil {
					badge = fmt.Sprintf(" %dm %dg", e.Prevalence.MalFiles, e.Prevalence.GoodFiles)
				}
				top = append(top, e.Value+badge)
			}
			t.Logf("GATE M1 profile %s %s: %d shown, %d hidden of %d in %v; first: %s",
				id, k, len(kept), len(hidden), len(ents), d.Round(time.Microsecond), strings.Join(top, " · "))
			if len(kept)+len(hidden) != len(ents) {
				t.Errorf("profile %s %s: %d + %d != %d", id, k, len(kept), len(hidden), len(ents))
			}
			if id != "rare-mal" || !indexed(k) {
				continue
			}
			for _, e := range kept { // rare-mal: good == 0 and mal <= 50
				if p := e.Prevalence; p == nil || p.GoodFiles != 0 || p.MalFiles > 50 {
					t.Errorf("rare-mal kept %s with %+v", e.Key, p)
				}
			}
		}
		_ = a.View()
	}
}

// TestGateM1Open, …Evidence, …Pivot, …Profiles: the M1 gate on the real
// home (opt-in, see realGate).
func TestGateM1Open(t *testing.T)     { realGate(t).checkOpen(t) }
func TestGateM1Evidence(t *testing.T) { realGate(t).checkEvidence(t) }
func TestGateM1Pivot(t *testing.T)    { realGate(t).checkPivot(t) }
func TestGateM1Profiles(t *testing.T) { realGate(t).checkProfiles(t) }

// TestGateM1Synthetic runs every M1 gate check on a generated home:
// gen.Corpus ingested as malware and goodware, analyzed
// with a pattern rule, a multi-pattern rule and a file-level rule plus
// native features, and opened on one of its malware PEs. It keeps the
// gate tooling working without a corpus.
func TestGateM1Synthetic(t *testing.T) {
	if testing.Short() {
		t.Skip("gate dry run")
	}
	g := syntheticGate(t)
	t.Run("Open", g.checkOpen)
	t.Run("Evidence", g.checkEvidence)
	t.Run("Pivot", g.checkPivot)
	t.Run("Profiles", g.checkProfiles)
}

func syntheticGate(t *testing.T) m1Gate {
	t.Helper()
	g, _ := syntheticGateManifest(t)
	return g
}

// syntheticGateManifest is syntheticGate and the generated corpus's
// manifest.
func syntheticGateManifest(t *testing.T) (m1Gate, *gen.Manifest) {
	t.Helper()
	ctx := context.Background()
	home := filepath.Join(t.TempDir(), "home")
	paths := config.PathsFor(home)
	if err := paths.Ensure(); err != nil {
		t.Fatal(err)
	}
	m, err := gen.Corpus(filepath.Join(t.TempDir(), "corpus"), 7)
	if err != nil {
		t.Fatal(err)
	}
	db, err := index.Open(ctx, paths.Index)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	now := time.Now()
	for _, c := range []struct {
		name, dir string
		pol       index.Polarity
	}{{"malware", "mal", index.Mal}, {"goodware", "good", index.Good}} {
		if _, err := corpus.Add(ctx, db, paths, c.name, c.pol, filepath.Join(m.Dir, c.dir), now); err != nil {
			t.Fatal(err)
		}
		if _, err := corpus.Ingest(ctx, db, paths, c.name, corpus.Options{}); err != nil {
			t.Fatal(err)
		}
	}
	prod := filepath.Join(paths.Rulesets, rulesets.ProdName)
	if _, err := rulesets.EnsureProd(ctx, prod); err != nil {
		t.Fatal(err)
	}
	rules := `rule SB_Gate_MZ { strings: $mz = { 4D 5A } condition: $mz at 0 }
rule SB_Gate_Text { strings: $t = ".text" $r = ".rdata" condition: is_pe and any of them }
rule SB_Gate_FileLevel { condition: is_pe }
`
	if err := os.WriteFile(filepath.Join(prod, "gate.yar"), []byte(rules), 0o600); err != nil {
		t.Fatal(err)
	}
	rs := engine.NewRuleSets(paths.Rulesets, paths.Compiled, 0, time.Minute)
	defer rs.Close()
	specs, err := analyze.Engines(nil, rs, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := analyze.Run(ctx, db, paths, analyze.Options{Engines: specs, RuleSets: rs, Cache: engine.NewResultCache(paths.Cache)}); err != nil {
		t.Fatal(err)
	}
	var file string
	for _, f := range m.Files {
		p := filepath.Join(m.Dir, filepath.FromSlash(f.Path))
		if b, err := os.ReadFile(p); f.Corpus == "mal" && f.Strain != "" && err == nil && strings.HasPrefix(string(b), "MZ") {
			file = p
			break
		}
	}
	if file == "" {
		t.Fatal("no strain build that is a PE in the synthetic corpus")
	}
	native := func(testing.TB) yarax.ModuleOutput { return nil }
	return m1Gate{paths: paths, file: file, mo: native, runs: 5}, m
}
