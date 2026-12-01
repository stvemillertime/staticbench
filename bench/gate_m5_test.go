package bench

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"
	"golang.org/x/crypto/xtea" //nolint:staticcheck // the reference the example plugin's XTEA is checked against; nothing is protected with it

	"staticbench/internal/cases"
	"staticbench/internal/chaff"
	"staticbench/internal/config"
	"staticbench/internal/corpus"
	"staticbench/internal/derive"
	"staticbench/internal/engine"
	"staticbench/internal/engine/adapters"
	"staticbench/internal/evidence"
	"staticbench/internal/index"
	"staticbench/internal/plugin"
	"staticbench/internal/plugin/engines"
	"staticbench/internal/plugin/viewhost"
	"staticbench/internal/plugin/xform"
	"staticbench/internal/rulesets"
	"staticbench/internal/similarity"
	"staticbench/internal/theme"
	"staticbench/internal/triage"
	"staticbench/internal/tui"
)

// The M5 gate. The exit criterion: a
// third-party view plugin loads, and staticbench triage --json prints the
// same evidence records, prevalence and gaps the TUI holds for the same
// file.
//
// The third party is examples/plugins: a view (entropy-map), an engine
// (hidden-pe) and a WebAssembly transform (xtea), each a Go module of its
// own that imports nothing of staticbench and was written from
// docs/PLUGINS.md. The gate builds each with `go build` in its own
// folder, installs it the way its README says (the folder, with
// plugin.toml and the program, under plugins/), switches the three on in
// ui.toml and then:
//
//   - asks the built staticbench binary for `plugin check` of each and
//     for `triage <file> --json --no-cache`;
//   - opens the same file in the App, wired as `staticbench open` wires
//     it, and compares every record its store holds (whole records, with
//     prevalence and chaff verdicts) and every engine slot (engine,
//     count, gaps, error) with what the binary printed. The engine
//     plugin's slot and records are part of both;
//   - shows the view plugin's tab: its rows are the file's blocks, the
//     entropy it states is the one computed here, hover and Explain say
//     what its words mean from its manifest, a click on an offset jumps
//     in Hex and Back returns, and Enter on [coarser] is answered by the
//     plugin with other rows;
//   - runs the WebAssembly transform as a recipe step over the file's
//     bytes and compares the derived buffer with x/crypto's XTEA.
//
// Against the real home it runs only with STATICBENCH_GATE_M5=1 (`make
// gate-m5 GATE_FILE=…`). The real home is not written to: the gate's
// home is a temporary folder whose index.db (with its WAL), rule sets,
// chaff build, profiles and config.toml are clones of the real ones and
// whose store, corpora, plugins, ui.toml, cache and cases are its own
// (overlayHome: nothing in it is a link into the real home). TestGateM5Synthetic
// runs the same on a generated home in `make check`. Samples are mapped
// read-only and parsed or scanned, and their bytes are read by the three
// example plugins through the host; nothing is executed but the plugins.
const (
	gateM5Env = "STATICBENCH_GATE_M5" // "1": the M5 gate on the real home

	gateView      = "entropy-map"
	gateEngine    = "hidden-pe"
	gateTransform = "xtea"
	gateXTEAKey   = "000102030405060708090a0b0c0d0e0f"
	// gateXTEALen is how many bytes the transform is given: more than the
	// 64 a derived buffer needs to be scanned without being asked.
	gateXTEALen = 128
)

type m5Gate struct {
	paths config.Paths // the gate's home: what the binary and the App both read
	file  string
	floss string // the FLOSS executable both sides are given
	out   string

	// What the synthetic run knows of its file: where the DOS stub
	// message is as Base64 and as hex digits, and where gateXTEALen
	// bytes of XTEA ciphertext are and what they decrypt to. On a real
	// file its first bytes are decrypted.
	b64, hexAt [2]int64 // start, end
	xteaAt     int64
	xteaPlain  []byte
	synthetic  bool
}

// TestGateM5 is the M5 exit criterion on the real home (opt-in).
func TestGateM5(t *testing.T) {
	if os.Getenv(gateM5Env) != "1" {
		t.Skip("set " + gateM5Env + "=1 and " + gateFileEnv + " to run the M5 gate on the real home")
	}
	file := os.Getenv(gateFileEnv)
	if fi, err := os.Stat(file); err != nil || !fi.Mode().IsRegular() || fi.Size() < gateXTEALen {
		t.Fatalf("%s=%q: a regular file of 128 bytes or more (%v)", gateFileEnv, file, err)
	}
	real, err := config.Load()
	if err != nil {
		t.Fatal(err)
	}
	if from, to, _, pending := index.PendingUpgrade(context.Background(), real.Index); pending {
		t.Fatalf("the index is at schema %d and this build's is %d: opening it would upgrade it. Run a staticbench command first; the gate does not change the home", from, to)
	}
	g := m5Gate{paths: overlayHome(t, real), file: file, floss: "floss", out: os.Getenv(gateOutEnv)}
	g.run(t)
}

// --- the third party --------------------------------------------------------

func repoRoot(tb testing.TB) string {
	tb.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		tb.Fatal("no caller")
	}
	return filepath.Dir(filepath.Dir(file))
}

// goBuild runs `go build -o out .` in dir, a module of its own.
func goBuild(tb testing.TB, dir, out string, env ...string) {
	tb.Helper()
	cmd := exec.Command("go", "build", "-o", out, ".")
	cmd.Dir = dir
	cmd.Env = append(append(os.Environ(), "GOWORK=off", "GOFLAGS="), env...)
	if b, err := cmd.CombinedOutput(); err != nil {
		tb.Fatalf("go build in %s: %v\n%s", dir, err, b)
	}
}

// installExamples builds examples/plugins/<name> in its own module and
// puts plugin.toml and the program in <plugins>/<name>: what a person
// who downloaded the folder does.
func installExamples(tb testing.TB, plugins string) {
	tb.Helper()
	for _, name := range []string{gateView, gateEngine, gateTransform} {
		src := filepath.Join(repoRoot(tb), "examples", "plugins", name)
		dst := filepath.Join(plugins, name)
		if err := os.MkdirAll(dst, 0o700); err != nil {
			tb.Fatal(err)
		}
		toml, err := os.ReadFile(filepath.Join(src, "plugin.toml"))
		if err != nil {
			tb.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dst, "plugin.toml"), toml, 0o600); err != nil {
			tb.Fatal(err)
		}
		m, err := plugin.Parse(name, toml)
		if err != nil {
			tb.Fatalf("%s/plugin.toml: %v", name, err)
		}
		if m.Runtime == "wasm" {
			goBuild(tb, src, filepath.Join(dst, m.Entry), "GOOS=wasip1", "GOARCH=wasm", "CGO_ENABLED=0")
		} else {
			goBuild(tb, src, filepath.Join(dst, m.Entry))
		}
	}
}

// builtCLI is the staticbench binary, built from this tree.
func builtCLI(tb testing.TB) string {
	tb.Helper()
	out := filepath.Join(tb.TempDir(), "staticbench")
	cmd := exec.Command("go", "build", "-o", out, "./cmd/staticbench")
	cmd.Dir = repoRoot(tb)
	if b, err := cmd.CombinedOutput(); err != nil {
		tb.Fatalf("go build ./cmd/staticbench: %v\n%s", err, b)
	}
	return out
}

func (g m5Gate) cli(tb testing.TB, bin string, args ...string) (stdout, stderr string) {
	tb.Helper()
	cmd := exec.Command(bin, args...)
	cmd.Env = append(os.Environ(), config.EnvHome+"="+g.paths.Home)
	var o, e bytes.Buffer
	cmd.Stdout, cmd.Stderr = &o, &e
	if err := cmd.Run(); err != nil {
		tb.Fatalf("staticbench %s: %v\n%s%s", strings.Join(args, " "), err, o.String(), e.String())
	}
	return o.String(), e.String()
}

func (g m5Gate) save(t *testing.T, name string, data []byte) {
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
}

// --- the App, as `staticbench open` wires it --------------------------------

// open is cmd/staticbench's open for one file: the engine pool of
// buildEngines (the rule sets that are on, module features, strings, the
// engine plugins that are on as slots, the result cache, index.db), the
// transform plugins as recipe steps, the view host, cases, derived
// buffers, profiles and the chaff build.
func (g m5Gate) open(t *testing.T) *driver {
	t.Helper()
	return openApp(t, g.paths, []string{g.file}, g.floss, nil)
}

// openApp is open for the files given (a sample tab each, the first
// shown), with edit's changes to the options (the M4 gate's agent).
func openApp(t *testing.T, paths config.Paths, files []string, floss string, edit func(*tui.Options)) *driver {
	t.Helper()
	ctx := context.Background()
	ui, err := config.ReadUI(paths.UIPath())
	if err != nil {
		t.Fatal(err)
	}
	list := plugin.List(paths.Plugins)
	var on []*plugin.Manifest
	for _, e := range list {
		if e.Err == nil && slices.Contains(ui.Plugins, e.Name) {
			on = append(on, e.Manifest)
		}
	}
	db, err := index.Open(ctx, paths.Index)
	if err != nil {
		t.Fatal(err)
	}
	mo := moduleOutput(t)
	rs := engine.NewRuleSets(paths.Rulesets, paths.Compiled, 0, time.Minute)
	sets := []string{rulesets.ProdName}
	var fo adapters.FeatureOptions
	if cfg, _, err := config.ReadFile(paths.Config); err == nil {
		fo.Similarity = similarity.Options{SSDeep: cfg.Similarity.SSDeep}
	}
	router, err := adapters.DefaultRouter(fo, adapters.NewRules(rs, sets...), mo, adapters.NewFLOSS(adapters.FLOSSOptions{Binary: floss}))
	if err != nil {
		t.Fatal(err)
	}
	plugs := engines.New(engines.Options{})
	for _, r := range plugs.Use(on) {
		if r.Err != nil {
			t.Fatalf("an engine plugin is not run: %v", r.Err)
		}
	}
	if err := plugs.Bind(router); err != nil {
		t.Fatal(err)
	}
	xf := xform.New(xform.Options{CacheDir: filepath.Join(paths.Cache, "wasm")})
	xf.Use(on)
	vh := viewhost.New(viewhost.Options{})
	eng := &tui.Engines{Router: router, Cache: engine.NewResultCache(paths.Cache), Lookup: db}
	if st, err := corpus.OpenStore(paths.Store); err == nil {
		eng.SamplePath = st.Path
	}
	opts := tui.Options{
		Theme:   theme.MonoTheme(),
		Engines: eng,
		Settings: tui.SettingsOptions{UI: ui, Home: paths, Plugins: list, SweepEvery: -1, Views: vh,
			SetTransforms: func(on []*plugin.Manifest) { xf.Use(on) }, PluginCheck: xf.Check},
		Cases:    cases.Open(paths.Cases),
		Derived:  derive.Open(paths.Cache),
		Profiles: tui.LoadProfiles(paths),
	}
	switch f, err := chaff.OpenCurrent(paths.Chaff); {
	case err == nil:
		opts.Chaff = f // the session closes it
	case !errors.Is(err, chaff.ErrNoBuild):
		t.Fatal(err)
	}
	if edit != nil {
		edit(&opts)
	}
	s, err := tui.OpenSamples(ctx, files, opts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = s.Close()
		vh.Close()
		xf.Close()
		plugs.Close()
		rs.Close()
		if c, ok := mo.(interface{ Close() error }); ok {
			_ = c.Close()
		}
		_ = db.Close()
	})
	d := &driver{tb: t, s: s, ch: make(chan tea.Msg, 4096)}
	s.Bus.Attach(chanSender(d.ch))
	d.update(tea.WindowSizeMsg{Width: 160, Height: 48})
	return d
}

// quiet waits until every job of the open has landed: settled, the xref
// scan and the detectors done, and still so after the last messages.
func (d *driver) quiet(timeout time.Duration) {
	d.tb.Helper()
	a := d.app()
	deadline := time.After(timeout)
	for n := 0; n < 3; {
		select {
		case m := <-d.ch:
			d.update(m)
			n = 0
		case <-time.After(50 * time.Millisecond):
			_ = a.View()
			if a.Settled() && a.XrefsDone() && a.DetectorsDone() {
				n++
			}
		case <-deadline:
			d.tb.Fatalf("the open did not settle in %v (status %q)", timeout, a.Status())
		}
	}
}

func (d *driver) frame() []string { return strings.Split(ansi.Strip(d.app().Render()), "\n") }

func (d *driver) click(x, y int) {
	d.update(tea.MouseClickMsg{X: x, Y: y, Button: tea.MouseLeft})
	d.update(tea.MouseReleaseMsg{X: x, Y: y, Button: tea.MouseLeft})
	_ = d.app().Render()
}

// cellOf is the screen cell where the first match of re starts.
func (d *driver) cellOf(re *regexp.Regexp) (x, y int, text string) {
	d.tb.Helper()
	lines := d.frame()
	for i, l := range lines {
		if loc := re.FindStringIndex(l); loc != nil {
			return len([]rune(l[:loc[0]])), i, l[loc[0]:loc[1]]
		}
	}
	d.tb.Fatalf("%s is not on screen:\n%s", re, strings.Join(lines, "\n"))
	return 0, 0, ""
}

func (d *driver) hover(re *regexp.Regexp) (title, text string) {
	d.tb.Helper()
	x, y, _ := d.cellOf(re)
	d.update(tea.MouseMotionMsg{X: x, Y: y})
	_ = d.app().Render()
	return d.app().Tip()
}

// --- the gate ---------------------------------------------------------------

func recordsByKey(t *testing.T, recs []triage.Record) map[string]string {
	t.Helper()
	out := map[string]string{}
	for _, r := range recs {
		b, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		if _, dup := out[r.Key]; dup {
			t.Errorf("key %s listed twice", r.Key)
		}
		out[r.Key] = string(b)
	}
	return out
}

func shannon(data []byte) float64 {
	var counts [256]int
	for _, c := range data {
		counts[c]++
	}
	h := 0.0
	for _, c := range counts {
		if c > 0 {
			p := float64(c) / float64(len(data))
			h -= p * math.Log2(p)
		}
	}
	return h
}

func (g m5Gate) run(t *testing.T) {
	installExamples(t, g.paths.Plugins)
	ui, err := config.ReadUI(g.paths.UIPath())
	if err != nil {
		t.Fatal(err)
	}
	ui.Plugins = []string{gateView, gateEngine, gateTransform}
	if err := config.WriteUI(g.paths.UIPath(), ui); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(g.file)
	if err != nil {
		t.Fatal(err)
	}
	bin := builtCLI(t)

	// 1. The three load: read, started and shaken hands with by the
	// binary (a module is compiled).
	for _, name := range []string{gateView, gateEngine, gateTransform} {
		out, _ := g.cli(t, bin, "plugin", "check", name)
		var said []string
		for _, l := range strings.Split(out, "\n") {
			f := strings.Fields(l)
			if len(f) > 1 && slices.Contains([]string{"adds", "answers", "loads", "tab", "evidence", "in"}, f[0]) {
				said = append(said, strings.Join(f, " "))
			}
		}
		t.Logf("GATE M5 plugin check %s: %s", name, strings.Join(said, " · "))
		if !strings.Contains(out, "answers") && !strings.Contains(out, "loads") {
			t.Errorf("plugin check %s neither started it nor compiled it:\n%s", name, out)
		}
	}

	// 2. The binary's triage, with no cache: every engine runs in it.
	start := time.Now()
	args := []string{"triage", g.file, "--json", "--no-cache", "--floss", g.floss}
	out, warn := g.cli(t, bin, args...)
	cliTook := time.Since(start)
	var rep triage.Report
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatalf("triage --json: %v\n%s", err, clip(out, 400))
	}
	g.save(t, "m5-triage-"+rep.Sample.String()+".json", []byte(out))
	if w := strings.TrimSpace(warn); w != "" {
		t.Logf("GATE M5 triage said: %s", clip(w, 300))
	}

	// 3. The App on the same file; its engines run too (the binary wrote
	// no cache).
	start = time.Now()
	d := g.open(t)
	a := d.app()
	d.quiet(10 * time.Minute)
	tuiTook := time.Since(start)
	buf := a.Buffer()
	if buf.ID != rep.Sample {
		t.Fatalf("the App opened %s and triage printed %s", buf.ID, rep.Sample)
	}
	recs, _ := triage.Records(a.Evidence(), triage.View{})
	engs := triage.EngineReports(a.Evidence())
	t.Logf("GATE M5 file %s: %s %s, %d bytes; triage --json --no-cache in %v, the App settled in %v",
		buf.ID, buf.Format.Format, buf.Format.Arch, buf.Size, cliTook.Round(time.Millisecond), tuiTook.Round(time.Millisecond))

	// 4. Parity: whole records, prevalence, slots.
	held, printed := recordsByKey(t, recs), recordsByKey(t, rep.Evidence)
	if len(held) == 0 {
		t.Fatal("the App holds no evidence")
	}
	differ := 0
	for k, h := range held {
		p, ok := printed[k]
		switch {
		case !ok:
			differ++
			t.Errorf("the App holds %s and triage does not print it", k)
		case p != h:
			differ++
			t.Errorf("%s differs\n app:    %s\n triage: %s", k, clip(h, 600), clip(p, 600))
		}
	}
	for k := range printed {
		if _, ok := held[k]; !ok {
			differ++
			t.Errorf("triage prints %s and the App does not hold it", k)
		}
	}
	kinds := map[evidence.Kind]int{}
	withPrev, withCounts, withChaff := 0, 0, 0
	for _, r := range rep.Evidence {
		kinds[r.Kind]++
		idx := r.Kind == evidence.KindYaraRule || r.Kind == evidence.KindCapaRule || r.Kind == evidence.KindFeature
		if idx != (r.Prevalence != nil) {
			t.Errorf("%s: indexed kind %v, prevalence %v", r.Key, idx, r.Prevalence)
		}
		if r.Prevalence != nil {
			withPrev++
			if r.Prevalence.MalFiles+r.Prevalence.GoodFiles > 0 {
				withCounts++
			}
		}
		if r.Chaff != nil {
			withChaff++
		}
	}
	if withCounts == 0 {
		t.Error("no record has corpus counts: the gate file shares no key with the corpora")
	}
	var kindLine []string
	for k, n := range kinds {
		kindLine = append(kindLine, fmt.Sprintf("%d %s", n, k))
	}
	slices.Sort(kindLine)
	t.Logf("GATE M5 parity records: %d in the App, %d printed, %d differ (%s); prevalence on %d, %d of them with corpus counts; chaff verdicts on %d",
		len(held), len(printed), differ, strings.Join(kindLine, ", "), withPrev, withCounts, withChaff)

	slot := func(ers []triage.EngineReport) map[string]triage.EngineReport {
		m := map[string]triage.EngineReport{}
		for _, er := range ers {
			er.Cached = false
			m[er.Slot] = er
		}
		return m
	}
	hs, ps := slot(engs), slot(rep.Engines)
	if len(hs) != len(ps) {
		t.Errorf("slots: the App %d, triage %d", len(hs), len(ps))
	}
	gaps := 0
	var slotLine []string
	for _, er := range rep.Engines {
		h, p := hs[er.Slot], ps[er.Slot]
		hb, _ := json.Marshal(h)
		pb, _ := json.Marshal(p)
		if string(hb) != string(pb) {
			t.Errorf("slot %s differs\n app:    %s\n triage: %s", er.Slot, hb, pb)
		}
		gaps += len(p.Gaps)
		s := fmt.Sprintf("%s %d", er.Slot, p.Count)
		for _, gp := range p.Gaps {
			s += " (" + clip(gp.String(), 60) + ")"
		}
		if p.Error != "" {
			s += " ERROR " + clip(p.Error, 80)
		}
		slotLine = append(slotLine, s)
	}
	if gaps == 0 {
		t.Error("no gap on either side: capa should be not enabled")
	}
	t.Logf("GATE M5 parity slots: %d, %d gaps: %s", len(ps), gaps, strings.Join(slotLine, " · "))

	// 5. The engine plugin: a slot of its own on both sides, no error,
	// and what it found is among the records compared above.
	es, ok := ps["plugin."+gateEngine]
	if !ok || es.Error != "" || len(es.Gaps) != 0 {
		t.Fatalf("the engine plugin's slot: %+v (there: %v)", es, ok)
	}
	var found []string
	for _, r := range rep.Evidence {
		if !strings.HasPrefix(r.Key, "feature:plugin.hidden_pe.") {
			continue
		}
		if r.Source != "plugin."+gateEngine || r.Prevalence == nil {
			t.Errorf("%s: source %q, prevalence %v", r.Key, r.Source, r.Prevalence)
		}
		for _, sp := range r.Spans {
			if sp.Offset < 0 || sp.End() > buf.Size {
				t.Errorf("%s: a span outside the file: %+v", r.Key, sp)
			}
		}
		found = append(found, fmt.Sprintf("%s (%d places, first 0x%x)", r.Key, len(r.Spans), r.Spans[0].Offset))
	}
	t.Logf("GATE M5 engine plugin %s %s: %d records: %s", gateEngine, es.Version, len(found), strings.Join(found, ", "))
	if g.synthetic {
		for how, at := range map[string][2]int64{"base64": g.b64, "hex": g.hexAt} {
			e, ok := a.Evidence().Key("feature:plugin.hidden_pe.dos_stub=" + how)
			if !ok || len(e.Spans) != 1 || e.Spans[0].Offset < at[0] || e.Spans[0].End() > at[1] {
				t.Errorf("dos_stub=%s: %+v (there: %v), want one span in [0x%x, 0x%x)", how, e, ok, at[0], at[1])
			}
		}
		if _, ok := a.Evidence().Key("feature:plugin.hidden_pe.dos_stub=reversed"); ok {
			t.Error("dos_stub=reversed: the file has none")
		}
	}

	// 6. The view plugin's tab.
	g.view(t, d, data)

	// 7. The WebAssembly transform as a recipe step.
	g.transform(t, d, data)
}

var (
	reBlockRow = regexp.MustCompile(`0x[0-9a-f]{8}  \d\.\d\d  `)
	reHeading  = regexp.MustCompile(`\bH  MAP\b`)
)

func (g m5Gate) view(t *testing.T, d *driver, data []byte) {
	a := d.app()
	center := tui.Args{Panel: tui.PanelCenter}
	if ok, why := a.Can("plugin.view", tui.Args{Name: gateView}); !ok {
		t.Fatalf("plugin.view %s: %s", gateView, why)
	}
	start := time.Now()
	d.command("plugin.view", tui.Args{Name: gateView})
	d.command("panel.focus", center)
	drawn := func() bool {
		v, ok := a.PluginView(gateView)
		return ok && v.Rows() > 0 && a.PluginViewIdle(gateView)
	}
	d.until("the view plugin's rows", time.Minute, drawn)
	took := time.Since(start)
	pv, _ := a.PluginView(gateView)

	// The rows are the file's blocks, and the entropy is the file's.
	block := int64(4096)
	for int64(len(data))/block > 2000 {
		block *= 2
	}
	blocks := (int64(len(data)) + block - 1) / block
	if pv.Rows() != int(blocks)+2 {
		t.Errorf("the view has %d rows, want %d blocks of %d bytes and two rows over them", pv.Rows(), blocks, block)
	}
	frame := strings.Join(d.frame(), "\n")
	g.save(t, "m5-view.txt", []byte(frame))
	whole := fmt.Sprintf("file H %.2f", shannon(data))
	for _, want := range []string{"Entropy", "plugin " + gateView + " 0.1.0", "[draw again]", "[finer]  [coarser]",
		fmt.Sprintf("block %d bytes · %d blocks", block, blocks), whole, "OFFSET", "MAP", "WHAT",
		fmt.Sprintf("0x%08x  %4.2f  ", 0, shannon(data[:min(int64(len(data)), block)]))} {
		if !strings.Contains(frame, want) {
			t.Errorf("the view has no %q:\n%s", want, frame)
		}
	}
	if t.Failed() {
		t.FailNow()
	}
	t.Logf("GATE M5 view plugin %s: tab Entropy, %d rows (%d blocks of %d bytes, %s) %v after the tab was asked for; %d grids",
		gateView, pv.Rows(), blocks, block, whole, took.Round(time.Millisecond), a.PluginViewGrids(gateView))

	// Hover and Explain say what its words mean, from its plugin.toml.
	if _, text := d.hover(reHeading); !strings.Contains(text, "Shannon entropy of the block") {
		t.Errorf("hover on H: %q", text)
	}
	if _, text := d.hover(regexp.MustCompile(`\[coarser\]`)); !strings.Contains(text, "Doubles the block size") {
		t.Errorf("hover on [coarser]: %q", text)
	}
	d.keys("esc")
	d.command("explain.view", center)
	open, lines := a.Explain()
	all := strings.Join(lines, "\n")
	if !open || !strings.Contains(all, "Lists the file's blocks with their Shannon entropy") || !strings.Contains(all, "The entropy as a bar from 0 to 8") {
		t.Errorf("Explain (open %v):\n%s", open, all)
	}
	d.keys("esc")

	// A click on an offset jumps in Hex; Back returns to the tab.
	x, y, row := d.cellOf(reBlockRow)
	for _, l := range d.frame() { // the second block's row, when there is one
		if loc := reBlockRow.FindStringIndex(l); loc != nil && !strings.HasPrefix(l[loc[0]:], "0x00000000") {
			x, y, row = d.cellOf(regexp.MustCompile(regexp.QuoteMeta(l[loc[0]:loc[1]])))
			break
		}
	}
	off, err := strconv.ParseInt(row[2:10], 16, 64)
	if err != nil {
		t.Fatal(err)
	}
	d.click(x, y)
	d.until("the jump lands in Hex", 10*time.Second, func() bool { return int64(a.Hex().Cursor()) == off })
	if strings.Contains(strings.Join(d.frame(), "\n"), "plugin "+gateView+" 0.1.0") {
		t.Error("after the jump the plugin's tab is still what the center panel shows")
	}
	d.command("history.walk", tui.Args{Step: -1})
	d.until("Back returns to the plugin's tab", 10*time.Second, func() bool {
		return strings.Contains(strings.Join(d.frame(), "\n"), "plugin "+gateView+" 0.1.0")
	})
	t.Logf("GATE M5 view plugin: hover and Explain answer from its plugin.toml; a click on %s jumped to 0x%x in Hex and Back returned", strings.TrimSpace(row), off)

	// Enter on [coarser]: the plugin is asked (view.event) and draws
	// half the rows.
	if blocks > 1 {
		d.command("panel.focus", center)
		pv.Top()
		grids := a.PluginViewGrids(gateView)
		d.keys("l", "enter")
		half := (int64(len(data)) + 2*block - 1) / (2 * block)
		d.until("the plugin's answer to [coarser]", time.Minute, func() bool {
			return a.PluginViewIdle(gateView) && pv.Rows() == int(half)+2
		})
		t.Logf("GATE M5 view plugin: Enter on [coarser] was answered (view.event) and the rows were drawn again: %d rows, %d more grid", pv.Rows(), a.PluginViewGrids(gateView)-grids)
	}
}

func (g m5Gate) transform(t *testing.T, d *driver, data []byte) {
	a := d.app()
	off, n := g.xteaAt, int64(gateXTEALen)
	key, _ := hex.DecodeString(gateXTEAKey)
	c, err := xtea.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	want := make([]byte, n)
	for i := int64(0); i < n; i += 8 {
		c.Decrypt(want[i:], data[off+i:off+i+8])
	}
	if g.xteaPlain != nil && !bytes.Equal(want, g.xteaPlain) {
		t.Fatal("the fixture's ciphertext does not decrypt to its plaintext")
	}
	tail := " | plugin.xtea(key=0x" + gateXTEAKey + ", big_endian=true)"
	rec, err := derive.Parse(derive.SliceRecipe(off, n) + tail)
	if err != nil {
		t.Fatalf("the recipe does not parse (is plugin.xtea a step?): %v", err)
	}
	center := tui.Args{Panel: tui.PanelCenter}
	d.command("jump.to", tui.Args{Offset: off, Length: n, HasOffset: true})
	d.command("panel.focus", center)
	start := time.Now()
	d.command("recipe.edit", center)
	if r, open := a.RecipeEditorOpen(); !open || r != derive.SliceRecipe(off, n) {
		t.Fatalf("the recipe editor: %q open %v (status %q)", r, open, a.Status())
	}
	d.typeText(rec.Tail())
	if r, _ := a.RecipeEditorOpen(); r != rec.String() {
		t.Fatalf("typed %q, the editor holds %q", rec.Tail(), r)
	}
	d.keys("enter")
	d.until("the derived buffer opens and is scanned", 2*time.Minute, func() bool {
		ds, ok := a.Derived()
		return ok && a.Tabs() == 2 && ds.Scanned && a.Settled()
	})
	ds, _ := a.Derived()
	b := a.Buffer()
	if !bytes.Equal(b.Data, want) {
		t.Fatalf("plugin.xtea made %x, x/crypto's XTEA makes %x", b.Data, want)
	}
	if ds.Recipe != rec.String() {
		t.Errorf("lineage %q, want %q", ds.Recipe, rec.String())
	}
	t.Logf("GATE M5 wasm transform %s: %s over [0x%x,+%d) made %s, the %d bytes x/crypto's XTEA makes, opened and scanned in %v",
		gateTransform, ds.Recipe, off, n, b.ID, len(b.Data), time.Since(start).Round(time.Millisecond))
}

// TestGateM5Synthetic runs the gate on a generated home: the synthetic
// corpus ingested and analyzed, and one of its malware PEs with an
// overlay that holds the DOS stub message as Base64 and as hex digits
// (the engine plugin's evidence) and 128 bytes under XTEA (the
// transform's input).
func TestGateM5Synthetic(t *testing.T) {
	if testing.Short() {
		t.Skip("gate dry run")
	}
	m1, _ := syntheticGateManifest(t)
	pe, err := os.ReadFile(m1.file)
	if err != nil {
		t.Fatal(err)
	}
	g := m5Gate{paths: m1.paths, floss: "/nonexistent/floss", synthetic: true}
	const stub = "\x0e\x1f\xba\x0e\x00\xb4\x09\xcd\x21\xb8\x01\x4c\xcd\x21This program cannot be run in DOS mode.\r\r\n$"
	file := append([]byte{}, pe...)
	file = append(file, "\n-----BEGIN-----\n"...)
	g.b64[0] = int64(len(file))
	file = append(file, base64.StdEncoding.EncodeToString([]byte("MZ"+stub))...)
	g.b64[1] = int64(len(file))
	file = append(file, "\n-----HEX-----\n"...)
	g.hexAt[0] = int64(len(file))
	file = append(file, hex.EncodeToString([]byte(stub))...)
	g.hexAt[1] = int64(len(file))
	file = append(file, "\n-----XTEA-----\n"...)
	g.xteaAt = int64(len(file))
	g.xteaPlain = bytes.Repeat([]byte("staticbench M5 gate: sixty-four bytes that were under XTEA. ----"), 2)
	if len(g.xteaPlain) != gateXTEALen {
		t.Fatalf("the plaintext is %d bytes", len(g.xteaPlain))
	}
	key, _ := hex.DecodeString(gateXTEAKey)
	c, err := xtea.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	ct := make([]byte, gateXTEALen)
	for i := 0; i < gateXTEALen; i += 8 {
		c.Encrypt(ct[i:], g.xteaPlain[i:])
	}
	file = append(file, ct...)
	g.file = filepath.Join(t.TempDir(), "gate.dat")
	if err := os.WriteFile(g.file, file, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(repoRoot(t), "examples", "plugins")); errors.Is(err, fs.ErrNotExist) {
		t.Fatal("examples/plugins is gone")
	}
	g.run(t)
}
