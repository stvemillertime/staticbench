package bench

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"staticbench/internal/buffer"
	"staticbench/internal/config"
	"staticbench/internal/engine"
	"staticbench/internal/engine/adapters"
	"staticbench/internal/evidence"
	"staticbench/internal/index"
	"staticbench/internal/llm"
	"staticbench/internal/llm/agentcli"
	"staticbench/internal/llm/agentcli/agenttest"
	"staticbench/internal/llm/assist"
	"staticbench/internal/llm/llmstore"
	"staticbench/internal/plugin"
	"staticbench/internal/rulesets"
	"staticbench/internal/triage"
	"staticbench/internal/tui"
	setview "staticbench/internal/tui/views/settings"
	"staticbench/internal/tui/views/structure"
	"staticbench/testdata/gen"
)

// The M4 gate. The exit criterion: on a
// real sample, a string, a hex selection, a blob and a whole function
// are each asked about from the menu and from a button; each answer
// validates and a hypothesis becomes a cart item only through its [cart]; a
// challenge gives a revised answer; a kept answer shows on the same
// function in another sample with no new request; an edited prompt is
// used; a drafted rule, recipe and plugin each land unapplied where they
// are edited.
//
// The gate opens two files in the App, wired as `staticbench open` wires
// it, with the agent CLI as the App runs it (internal/llm/agentcli: the
// arguments, the prompt on standard input, the stream, the supervisor).
// The files share a function: the gate finds the largest one whose
// func: key both have, and that is the function asked about, kept in
// the first and looked for in the second. Everything is done through the
// App's commands, menus, toolbar and Agent page, as the analyst would:
//
//  1. the string under the Strings cursor, a 64-byte Hex selection at
//     the function's start, a Structure node (a blob) and the function
//     in Dis, each asked from the context menu ("Ask the LLM…") and then
//     from the toolbar's Ask: each answer passes the schema and its
//     checks; the button's ask of the same subject is a replay;
//  2. no cart item comes from an answer until [cart] is clicked on H1;
//  3. a challenge of H1 with a reason is a second, revised turn;
//  4. the function's thread is kept, and the second file's Agent page
//     opens it on that function with no request, as does Q there;
//  5. the function prompt edited in Settings' drawer and saved is in the
//     next ask's prompt, which is sent, not replayed; then reset;
//  6. rule help drafts a rule that opens as a draft rule tab (prod is
//     not written), recipe help a recipe that opens unapplied in the
//     recipe editor, plugin help a plugin written under plugins/_drafts,
//     not listed or started until it is installed, and installed off.
//
// The CLI is the fake (testdata/fakeagent) by default, as "claude" and as
// "codex" (Codex is not offered to the analyst until its cart items are
// checked, agentcli.Verified; the fake is run with AllowUnverified so its
// adapter is exercised). With STATICBENCH_GATE_AGENT=claude or codex the
// CLI is the analyst's own, as config.toml names it: the live run, which
// sends the packets to the model and costs what the CLI reports. The
// fake's answers are known, so its run checks their words too; a live
// answer is checked against the schema and the criterion alone.
//
// Against the real home it runs only with STATICBENCH_GATE_M4=1 (`make
// gate-m4 GATE_FILE=… GATE_FILE2=… [GATE_AGENT=claude]`), in a home of
// the gate's own made from the real one (overlayHome: clones, no links): the replay
// cache, kept answers, prompts, plugins, cases and ui.toml are the
// gate's, so nothing is written to the real home. TestGateM4Synthetic
// runs the same on a generated home in `make check`. Samples are mapped
// read-only and parsed; their bytes reach the CLI only inside the fenced
// prompt; nothing is executed but the CLI.
const (
	gateM4Env     = "STATICBENCH_GATE_M4"          // "1": the M4 gate on the real home
	gateFile2Env  = "STATICBENCH_GATE_FILE2"       // the second file, sharing a function with the first
	gateAgentEnv  = "STATICBENCH_GATE_AGENT"       // "claude" or "codex": the live CLI in place of the fake
	gateDecodeEnv = "STATICBENCH_GATE_DECODE_FILE" // optional: a sample with encoded data, for recipe help
	gateStepEnv   = "STATICBENCH_GATE_STEP"        // "plugin": plugin help alone (a live retry of one step)

	gateM4Marker = "M4-GATE-EDITED-PROMPT: answer as the gate's edited prompt asks."
	gateM4Words  = "a parser for the format of this file"
)

type m4Gate struct {
	paths config.Paths
	files [2]string
	// decode is a third file, opened in a tab of its own, that recipe
	// help is asked in: one that carries encoded data (a live model
	// rightly proposes no recipe for plain code). "": the first file.
	decode string
	step   string // "plugin": plugin help alone
	floss  string
	out    string
	kind   string           // claude or codex
	llm    config.LLMConfig // the CLI as config.toml has it
	live   bool             // the analyst's CLI, not the fake
	log    string           // the fake's log of its runs
	fn     sharedFunc
}

// sharedFunc is the function both files have.
type sharedFunc struct {
	key      string
	va, va2  uint64
	off      int64
	insts    int
	nShared  int
	n1, n2   int
	readTime time.Duration
}

// TestGateM4 is the M4 exit criterion on the real home (opt-in).
func TestGateM4(t *testing.T) {
	if os.Getenv(gateM4Env) != "1" {
		t.Skip("set " + gateM4Env + "=1, " + gateFileEnv + " and " + gateFile2Env + " to run the M4 gate on the real home")
	}
	var files [2]string
	for i, env := range []string{gateFileEnv, gateFile2Env} {
		files[i] = os.Getenv(env)
		if fi, err := os.Stat(files[i]); err != nil || !fi.Mode().IsRegular() {
			t.Fatalf("%s=%q: a regular file (%v)", env, files[i], err)
		}
	}
	real, err := config.Load()
	if err != nil {
		t.Fatal(err)
	}
	if from, to, _, pending := index.PendingUpgrade(context.Background(), real.Index); pending {
		t.Fatalf("the index is at schema %d and this build's is %d: opening it would upgrade it. Run a staticbench command first; the gate does not change the home", from, to)
	}
	kinds := slices.Clone(agentcli.Kinds)
	var live config.LLMConfig
	if k := os.Getenv(gateAgentEnv); k != "" {
		if !slices.Contains(agentcli.Kinds, k) {
			t.Fatalf("%s=%q: one of %v", gateAgentEnv, k, agentcli.Kinds)
		}
		if !agentcli.Verified[k] {
			t.Fatalf("%s=%q: %s is not offered yet (%s), so the gate does not send a sample to it", gateAgentEnv, k, k, agentcli.WhyUnverified(k))
		}
		cfg, _, err := config.ReadFile(real.Config)
		if err != nil {
			t.Fatal(err)
		}
		live, kinds = cfg.LLM, []string{k}
	}
	for _, kind := range kinds {
		t.Run(kind, func(t *testing.T) {
			g := m4Gate{paths: overlayHome(t, real), files: files, decode: os.Getenv(gateDecodeEnv), step: os.Getenv(gateStepEnv), floss: "floss", out: os.Getenv(gateOutEnv), kind: kind}
			if os.Getenv(gateAgentEnv) != "" {
				g.live, g.llm = true, live
			}
			g.run(t)
		})
	}
}

// TestGateM4Synthetic is the gate on a generated home with the fake CLI,
// as claude and as codex.
func TestGateM4Synthetic(t *testing.T) {
	if testing.Short() {
		t.Skip("gate dry run")
	}
	m1, _ := syntheticGateManifest(t)
	dir := t.TempDir()
	var files [2]string
	for i, fx := range []struct{ gap, strAt int }{{8, 0x10}, {0x40, 0x30}} {
		files[i] = filepath.Join(dir, fmt.Sprintf("m4-gate-%d.exe", i+1))
		if err := os.WriteFile(files[i], m4Fixture(fx.gap, fx.strAt), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, kind := range agentcli.Kinds {
		t.Run(kind, func(t *testing.T) {
			// Each CLI starts from no replay cache, no kept answers and
			// no drafts: a home of its own over the generated one.
			paths := overlayHome(t, m1.paths)
			g := m4Gate{paths: paths, files: files, floss: "/nonexistent/floss", kind: kind, out: os.Getenv(gateOutEnv)}
			g.run(t)
		})
	}
}

// m4Fixture is an inert PE32 whose entry point A pushes the address of a
// string, calls B and returns, with B gap bytes after A and the string
// strAt bytes into .rdata: two of them relink A (its masked pattern is
// the same). Nothing here is ever run.
func m4Fixture(gap, strAt int) []byte {
	const (
		imageBase = 0x400000
		textVA    = imageBase + 0x1000
		rdataVA   = imageBase + 0x2000
	)
	le := binary.LittleEndian
	text := make([]byte, 0x200)
	for i := range text {
		text[i] = 0xcc
	}
	a := []byte{0x55, 0x89, 0xe5, 0x68, 0, 0, 0, 0, 0xe8, 0, 0, 0, 0, 0x83, 0xc4, 0x04, 0x5d, 0xc3}
	str := uint32(rdataVA + strAt)
	le.PutUint32(a[4:], str)
	b := uint64(textVA) + uint64(len(a)+gap)
	le.PutUint32(a[9:], uint32(int32(int64(b)-int64(textVA+13)))) //nolint:gosec // a few hundred bytes apart
	copy(text, a)
	copy(text[b-textVA:], []byte{0x31, 0xc0, 0xc3})
	rdata := make([]byte, 0x400)
	copy(rdata[strAt:], "m4.gate.example/panel/config.php\x00")
	copy(rdata[0x100:], "Global\\M4GateMutex\x00")
	copy(rdata[0x200:], gen.XOR([]byte("staticbench M4 gate: a block the recipe help decodes"), []byte{0x5a}))
	copy(rdata[0x280:], base64.StdEncoding.EncodeToString([]byte("staticbench M4 gate: Base64 for the recipe help"))+"\x00")
	return gen.PE(gen.PE32, gen.Section(".text", text), gen.Section(".rdata", rdata), gen.Relocs(uint32(textVA+4-imageBase)))
}

// --- the shared function ----------------------------------------------------

// sampleOf is a file as llm.Sample sees it: a triage run with the strings
// alone (the code model is built from the bytes).
func sampleOf(t *testing.T, path string) *llm.Sample {
	t.Helper()
	buf, err := buffer.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = buf.Close() })
	r := engine.NewRouter()
	if err := r.Disable(adapters.SlotCapa); err != nil {
		t.Fatal(err)
	}
	if err := r.Register(adapters.NewStrx()); err != nil {
		t.Fatal(err)
	}
	run := triage.New(context.Background(), triage.Engines{Router: r})
	defer run.Close()
	res, err := run.Run(context.Background(), buf, path, triage.Options{})
	if err != nil {
		t.Fatal(err)
	}
	return llm.FromTriage(res)
}

// findShared is the function both files have with the most instructions
// (of the first 512 shared keys in key order).
func (g *m4Gate) findShared(t *testing.T) {
	t.Helper()
	start := time.Now()
	s1, s2 := sampleOf(t, g.files[0]), sampleOf(t, g.files[1])
	k1, err := s1.FunctionKeys()
	if err != nil {
		t.Fatalf("%s: %v", g.files[0], err)
	}
	k2, err := s2.FunctionKeys()
	if err != nil {
		t.Fatalf("%s: %v", g.files[1], err)
	}
	var shared []string
	for k := range k1 {
		if _, ok := k2[k]; ok {
			shared = append(shared, k)
		}
	}
	sort.Strings(shared)
	g.fn = sharedFunc{nShared: len(shared), n1: len(k1), n2: len(k2)}
	if len(shared) == 0 {
		t.Fatalf("the two files share no function (%d and %d functions): pick two builds of one strain", len(k1), len(k2))
	}
	for _, k := range shared[:min(len(shared), 512)] {
		sub, err := s1.FunctionSubject(k1[k], true)
		if err != nil || sub.Func == nil {
			continue
		}
		if sub.Func.Insts > g.fn.insts || (sub.Func.Insts == g.fn.insts && sub.Func.Start < g.fn.va) {
			g.fn.key, g.fn.va, g.fn.off, g.fn.insts, g.fn.va2 = k, sub.Func.Start, sub.Func.Offset, sub.Func.Insts, k2[k]
		}
	}
	if g.fn.key == "" {
		t.Fatal("no shared function could be descended")
	}
	g.fn.readTime = time.Since(start)
}

// --- the App ----------------------------------------------------------------

func (g *m4Gate) open(t *testing.T) *driver {
	t.Helper()
	cfg := g.llm
	cfg.Agent = g.kind
	if !g.live {
		fake := agenttest.Path(t, g.kind)
		cfg.Claude.Path, cfg.Codex.Path, cfg.Antigravity.Path = fake, fake, fake
		g.log = filepath.Join(t.TempDir(), "fakeagent.log")
		t.Setenv("CLAUDE_FAKEAGENT_MODE", "gate")
		t.Setenv("CLAUDE_FAKEAGENT_LOG", g.log)
	}
	files := g.files[:]
	if g.decode != "" {
		files = append(files, g.decode)
	}
	return openApp(t, g.paths, files, g.floss, func(o *tui.Options) {
		o.Settings.LLM = cfg
		o.Settings.UI.Agent = ""
		o.Settings.UI.LLMConfirm = "first"
		switch {
		case !g.live:
			// The fake as Codex or Antigravity is run though neither is
			// offered yet.
			// Only the fake: a CLI config.toml gives no path is looked up
			// on PATH, and that would be the analyst's own.
			fakes := agenttest.Dir(t)
			o.Settings.Agent = func(c agentcli.Config) (llm.Provider, error) {
				if filepath.Dir(c.Path) != fakes {
					return nil, fmt.Errorf("the gate's fake run would start %q, which is not the fake agent", c.Path)
				}
				c.AllowUnverified = true
				return agentcli.New(c)
			}
		case g.out != "":
			// The live CLI, as agentcli.New runs it, with each run's
			// stream kept under GATE_OUT/trace-<cli>.
			o.Settings.Agent = func(c agentcli.Config) (llm.Provider, error) {
				c.TraceDir = filepath.Join(g.out, "trace-"+g.kind)
				return agentcli.New(c)
			}
		}
	})
}

// runs is how many times the CLI was started (the fake's log), or -1
// for a live CLI.
func (g *m4Gate) runs(t *testing.T) int {
	t.Helper()
	if g.live {
		return -1
	}
	f, err := os.Open(g.log)
	if os.IsNotExist(err) {
		return 0
	}
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	n := 0
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 64<<20)
	for sc.Scan() {
		n++
	}
	return n
}

// lastRun is the fake's last run: its arguments and standard input.
func (g *m4Gate) lastRun(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile(g.log)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	var r struct {
		Args  []string `json:"args"`
		Stdin string   `json:"stdin"`
	}
	if err := json.Unmarshal([]byte(lines[len(lines)-1]), &r); err != nil {
		t.Fatal(err)
	}
	return strings.Join(r.Args, "\n") + "\n" + r.Stdin
}

var center = tui.Args{Panel: tui.PanelCenter}

func (g *m4Gate) timeout() time.Duration {
	if g.live {
		return 15 * time.Minute
	}
	return time.Minute
}

// current is the thread the Agent page shows.
func current(t *testing.T, d *driver) tui.AgentThread {
	t.Helper()
	ths, cur := d.app().AgentThreads()
	if cur < 0 || cur >= len(ths) {
		t.Fatalf("no thread on the Agent page (status %q)", d.app().Status())
	}
	return ths[cur]
}

// answered waits for the turn asked: it clicks [send] when the turn waits
// for it (the session's first), and fails unless the thread's last turn
// is answered.
func (g *m4Gate) answered(t *testing.T, d *driver, what string, n int) tui.AgentThread {
	t.Helper()
	idle := func() bool { return !d.app().AgentBusy() }
	d.until(what, g.timeout(), idle)
	th := current(t, d)
	if th.Pending {
		x, y, _ := d.cellOf(regexp.MustCompile(regexp.QuoteMeta("[send]")))
		d.click(x+1, y)
		d.until(what+": sent", g.timeout(), func() bool { return idle() && !current(t, d).Pending })
		th = current(t, d)
		t.Logf("GATE M4 %s: the session's first send waited on READY TO SEND for a click on [send]", g.kind)
	}
	if len(th.Turns) != n {
		t.Fatalf("%s: %d turns in %q, want %d (status %q)", what, len(th.Turns), th.Label, n, d.app().Status())
	}
	res := th.Turns[n-1].Result
	if res == nil || res.Status != llm.StatusAnswered || res.Answer == nil {
		t.Fatalf("%s: not answered: %+v (status %q)", what, res, d.app().Status())
	}
	return th
}

// askFrom asks about what is under the center panel's cursor from the
// context menu or the toolbar's Ask.
func askFrom(t *testing.T, d *driver, how string) {
	t.Helper()
	d.command("panel.focus", center)
	switch how {
	case "menu":
		d.command("menu.open", center)
		_ = d.app().Render()
		for _, it := range d.app().MenuItems() {
			if it.Title == "Ask the LLM…" {
				if it.Off || it.X < 0 {
					t.Fatalf("the menu's Ask the LLM… cannot be clicked: %+v", it)
				}
				d.click(it.X, it.Y)
				return
			}
		}
		t.Fatalf("no Ask the LLM… in the menu: %+v", d.app().MenuItems())
	case "button":
		_ = d.app().Render()
		for _, b := range d.app().Toolbar() {
			if b.Label == "Ask" {
				if !b.On {
					t.Fatalf("the toolbar's Ask is off: %s", b.Why)
				}
				d.click(b.X0, 1)
				return
			}
		}
		t.Fatalf("no Ask on the toolbar: %+v", d.app().Toolbar())
	}
}

func (g *m4Gate) save(t *testing.T, d *driver, name string) {
	t.Helper()
	if g.out == "" {
		return
	}
	if err := os.MkdirAll(g.out, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(g.out, "m4-"+g.kind+"-"+name+".txt"), []byte(strings.Join(d.frame(), "\n")), 0o600); err != nil {
		t.Fatal(err)
	}
}

func agentFlags(d *driver) int {
	n := 0
	for _, f := range d.app().CaseItems() {
		if strings.Contains(f.Note, "agent H") {
			n++
		}
	}
	return n
}

func prodFiles(t *testing.T, paths config.Paths) []string {
	t.Helper()
	var out []string
	root := filepath.Join(paths.Rulesets, rulesets.ProdName)
	_ = filepath.WalkDir(root, func(p string, e os.DirEntry, err error) error {
		if err == nil && !e.IsDir() && !strings.Contains(p, string(filepath.Separator)+".git"+string(filepath.Separator)) {
			out = append(out, p)
		}
		return nil
	})
	return out
}

// toTab shows sample tab n (1-based).
func toTab(d *driver, n int) {
	d.command("tab.goto", tui.Args{View: n})
}

// encodedRe is a string that looks encoded: Base64 of 20 characters or
// more with digits and both cases, or 32 hex digits or more.
var encodedRe = regexp.MustCompile(`^(?:[A-Za-z0-9+/]{20,}={0,2}|[0-9A-Fa-f]{32,})$`)

// decodeSpan is what recipe help is asked about in the tab shown: the
// longest string that looks encoded, else fallback.
func decodeSpan(d *driver, fallback evidence.Span) (evidence.Span, string) {
	best, why := fallback, "no string here looks encoded: the function's first bytes"
	buf := d.app().Buffer()
	for _, e := range allEntries(d.app().Evidence()) {
		v := e.Value
		if e.Kind != evidence.KindString || len(e.Spans) == 0 || e.Spans[0].BufferID != buf.ID || !encodedRe.MatchString(v) {
			continue
		}
		if hexOnly := strings.Trim(v, "0123456789abcdefABCDEF") == ""; !hexOnly && (strings.ToLower(v) == v || strings.ToUpper(v) == v || !strings.ContainsAny(v, "0123456789")) {
			continue
		}
		if sp := e.Spans[0]; sp.Length > best.Length || best.Offset == fallback.Offset && best.Length == fallback.Length {
			best, why = sp, fmt.Sprintf("the longest string that looks encoded (%d characters)", len(v))
		}
	}
	best.Length = min(best.Length, int64(llm.MaxSubjectBytes))
	return best, why
}

// empty says why a help answer drafted nothing: the model's own summary
// and next steps.
func empty(a *llm.Answer) string {
	return fmt.Sprintf("the answer: %s %q; next steps %q", a.Classification, a.Summary, a.NextSteps)
}

// cartH1 clicks H1's [cart]. A long answer puts the buttons below the
// fold, so the cursor goes to the last row of H1's block first (the
// page scrolls to it), and the [cart] clicked is the first one drawn
// under the H1 line.
func cartH1(t *testing.T, d *driver) {
	t.Helper()
	v, ok := d.app().CenterView().(interface {
		Select(string) bool
		CursorAct() string
	})
	if !ok || !v.Select("hyp:0") {
		t.Fatalf("no row for H1 on the Agent page (%T)", d.app().CenterView())
	}
	for i := 0; i < 64; i++ {
		d.command("cursor.move", tui.Args{Panel: tui.PanelCenter, DY: 1})
		if v.CursorAct() != "hyp:0" {
			d.command("cursor.move", tui.Args{Panel: tui.PanelCenter, DY: -1})
			break
		}
	}
	lines := d.frame()
	h1 := regexp.MustCompile(`\bH1\s+\d+%`)
	from := 0
	for y, l := range lines {
		if h1.MatchString(l) {
			from = y
			break
		}
	}
	for y := from; y < len(lines); y++ {
		if x := strings.Index(lines[y], "[cart]"); x >= 0 {
			d.click(len([]rune(lines[y][:x]))+1, y)
			return
		}
	}
	t.Fatalf("H1's [cart] is not on screen:\n%s", strings.Join(lines, "\n"))
}

// checks is what the verifier found in a turn's drafts, one line.
func (g *m4Gate) checks(r *llm.Result) string {
	var s []string
	for _, c := range r.Checks {
		mark := "✓"
		if !c.OK {
			mark = "✗"
		}
		s = append(s, strings.ReplaceAll(mark+" "+c.What+": "+strings.Join(c.Lines, "; "), g.paths.Home, "<home>"))
	}
	return strings.Join(s, " | ")
}

// agentPage is the Agent page the center panel shows.
func agentPage(t *testing.T, d *driver) interface{ Select(string) bool } {
	t.Helper()
	v, ok := d.app().CenterView().(interface{ Select(string) bool })
	if !ok {
		t.Fatalf("the center shows %T, not the Agent page", d.app().CenterView())
	}
	return v
}

// pluginHelp is the gate's last step: a parser drafted for the Hex
// selection at the function's start, written under plugins/_drafts, not
// listed, installed off. GATE_STEP=plugin runs it alone.
func (g *m4Gate) pluginHelp(t *testing.T, d *driver, selLen int64) {
	t.Helper()
	d.command("jump.to", tui.Args{Offset: g.fn.off, Length: selLen, HasOffset: true})
	d.command("panel.focus", center)
	d.command("agent.help", tui.Args{Name: "plugin:engine"})
	if _, typing := d.app().WizEditOpen(); !typing {
		t.Fatalf("plugin help did not ask what the plugin should do (status %q)", d.app().Status())
	}
	d.typeText(gateM4Words)
	d.keys("enter")
	th := g.answered(t, d, "plugin help", 1)
	pr := th.Turns[0].Result
	if th.Help != llm.PromptPluginHelp || len(pr.Answer.DraftedPlugins) == 0 {
		t.Fatalf("plugin help: task %q, %d drafts; %s", th.Help, len(pr.Answer.DraftedPlugins), empty(pr.Answer))
	}
	if !g.live && g.kind == agentcli.Claude && !strings.Contains(g.lastRun(t), "--max-budget-usd\n1.5\n") {
		t.Error("plugin help was not given three turns' budgets (--max-budget-usd 1.5)")
	}
	pd := pr.Answer.DraftedPlugins[0]
	draft := filepath.Join(g.paths.Plugins, assist.DraftsDir, pd.Name)
	if _, err := os.Stat(filepath.Join(draft, "plugin.toml")); err != nil {
		t.Fatalf("the draft was not written: %v (%s)", err, g.checks(pr))
	}
	listed := func() bool {
		return slices.ContainsFunc(plugin.List(g.paths.Plugins), func(e plugin.Entry) bool { return e.Name == pd.Name })
	}
	if listed() {
		t.Error("a draft is listed in plugins/")
	}
	g.save(t, d, "plugin-help")
	if !agentPage(t, d).Select("install:" + pd.Name) {
		t.Fatalf("no [install draft] row (%s)", g.checks(pr))
	}
	d.command("agent.install", tui.Args{})
	d.until("the draft installed", time.Minute, listed)
	ui, err := config.ReadUI(g.paths.UIPath())
	if err != nil {
		t.Fatal(err)
	}
	if slices.Contains(ui.Plugins, pd.Name) {
		t.Error("the installed draft is switched on")
	}
	size := 0
	for _, f := range pd.Files {
		size += len(f.Content)
	}
	t.Logf("GATE M4 %s plugin help: %s (%s, %d files, %d bytes) written under plugins/_drafts, not listed; installed into plugins/, off; %s; sent back %v; $%.4f", g.kind, pd.Name, pd.Kind, len(pd.Files), size, g.checks(pr), pr.Rechecked, pr.CostUSD)

}

// --- the gate ---------------------------------------------------------------

func (g *m4Gate) run(t *testing.T) {
	g.findShared(t)
	who := "the fake " + g.kind + " (testdata/fakeagent)"
	if g.live {
		who = "the analyst's " + g.kind + " (" + g.llm.PathOf(g.kind) + "), live"
	}
	t.Logf("GATE M4 %s: agent %s; files %s and %s", g.kind, who, filepath.Base(g.files[0]), filepath.Base(g.files[1]))
	t.Logf("GATE M4 %s shared function: %d of %d and %d functions shared; asked: %#x (%#x in the second), %d instructions, %s (found in %v)",
		g.kind, g.fn.nShared, g.fn.n1, g.fn.n2, g.fn.va, g.fn.va2, g.fn.insts, g.fn.key[:17]+"…", g.fn.readTime.Round(time.Millisecond))

	d := g.open(t)
	start := time.Now()
	d.quiet(5 * time.Minute)
	t.Logf("GATE M4 %s open: two tabs settled in %v", g.kind, time.Since(start).Round(time.Millisecond))
	toTab(d, 1)
	prod := prodFiles(t, g.paths)
	data, err := os.ReadFile(g.files[0])
	if err != nil {
		t.Fatal(err)
	}

	selLen := min(int64(64), int64(len(data))-g.fn.off)
	switch g.step {
	case "":
	case "plugin":
		t.Logf("GATE M4 %s: %s=plugin: plugin help alone", g.kind, gateStepEnv)
		g.pluginHelp(t, d, selLen)
		return
	default:
		t.Fatalf("%s=%q: plugin, or unset for the whole gate", gateStepEnv, g.step)
	}

	// 1. Each subject from the menu and from the button.
	sel := sha256.Sum256(data[g.fn.off : g.fn.off+selLen])
	subjects := []struct {
		name  string
		kind  llm.SubjectKind
		place func()
		key   string // the subject key when it is known before the ask
	}{
		{"string", llm.SubjectString, func() {
			d.command("panel.focus", center)
			d.keys("2")
			d.command("view.top", center)
		}, ""},
		{"hex selection", llm.SubjectBytes, func() {
			d.command("jump.to", tui.Args{Offset: g.fn.off, Length: selLen, HasOffset: true})
			d.command("panel.focus", center)
		}, "bytes:" + hex.EncodeToString(sel[:])},
		{"blob", llm.SubjectBlob, func() {
			d.command("panel.focus", center)
			d.keys("3")
			d.until("the Structure tree", time.Minute, func() bool { return d.app().StructureReady() })
			d.command("view.top", center)
			v, ok := d.app().CenterView().(*structure.View)
			if !ok {
				t.Fatalf("3 shows %T, not Structures", d.app().CenterView())
			}
			for i := 0; i < 400; i++ {
				// A node with bytes and no evidence key of its own (a
				// section, a header): one with a key is asked about as
				// that evidence.
				if _, n, ok := v.CursorSpan(); ok && n >= 16 {
					if _, keyed := v.InspectKey(); !keyed {
						return
					}
				}
				d.command("cursor.move", tui.Args{Panel: tui.PanelCenter, DX: 1})
				d.command("cursor.move", tui.Args{Panel: tui.PanelCenter, DY: 1})
			}
			t.Fatal("no Structure node with bytes in the first 400 rows")
		}, ""},
		{"function", llm.SubjectFunction, func() {
			d.command("jump.to", tui.Args{HasFunc: true, Func: g.fn.va, Offset: g.fn.off})
			d.command("panel.focus", center)
			d.until("the function in Dis", time.Minute, func() bool {
				v := d.app().DisView()
				return v != nil && v.Function() != nil && v.Function().Func.Start == g.fn.va
			})
		}, g.fn.key},
	}
	var fnThread tui.AgentThread
	for _, s := range subjects {
		var first tui.AgentThread
		for _, how := range []string{"menu", "button"} {
			s.place()
			before := g.runs(t)
			askFrom(t, d, how)
			th := g.answered(t, d, s.name+" from the "+how, 1)
			res := th.Turns[0].Result
			if th.Kind != s.kind || (s.key != "" && th.Subject != s.key) {
				t.Fatalf("%s from the %s: asked about %s %s, want %s %s", s.name, how, th.Kind, th.Subject, s.kind, s.key)
			}
			if res.Answer.Subject != th.Subject {
				t.Errorf("%s: the answer is about %s", s.name, res.Answer.Subject)
			}
			if how == "menu" {
				first = th
				if res.Replay || res.Requests == 0 {
					t.Errorf("%s from the menu: not sent (%+v)", s.name, res)
				}
				if !g.live && g.runs(t) != before+1 {
					t.Errorf("%s from the menu: the CLI ran %d times", s.name, g.runs(t)-before)
				}
			} else {
				if th.Subject != first.Subject || !res.Replay || res.Requests != 0 || res.CostUSD != 0 {
					t.Errorf("%s from the button: %s replay=%v requests=%d, want the menu's subject %s replayed", s.name, th.Subject, res.Replay, res.Requests, first.Subject)
				}
				if !g.live && g.runs(t) != before {
					t.Errorf("%s from the button: the CLI ran", s.name)
				}
			}
			if !g.live && !strings.HasPrefix(res.Answer.Summary, "The fake agent's first look at "+th.Subject) {
				t.Errorf("%s: summary %q", s.name, res.Answer.Summary)
			}
			r0 := first.Turns[0].Result
			t.Logf("GATE M4 %s %s from the %s: %s %s; %s, %d hypotheses, %d sample bytes sent; tokens %d in, %d cache read, %d cache written, %d out; $%.4f, replay %v, retried %v",
				g.kind, s.name, how, th.Kind, th.Subject[:min(len(th.Subject), 24)]+"…", res.Answer.Classification, len(res.Answer.Hypotheses),
				r0.PacketBytes, r0.Usage.InputTokens, r0.Usage.CacheRead, r0.Usage.CacheWrite, r0.Usage.OutputTokens, res.CostUSD, res.Replay, r0.Retried)
			if s.kind == llm.SubjectFunction {
				fnThread = th
			}
		}
	}
	g.save(t, d, "function-card")

	// 2. A hypothesis becomes a cart item only through its [cart].
	if n := agentFlags(d); n != 0 {
		t.Fatalf("%d cart items from answers before [cart]", n)
	}
	hyps := fnThread.Turns[0].Result.Answer.Hypotheses
	if len(hyps) == 0 {
		t.Fatal("the function's answer has no hypothesis to cart or challenge")
	}
	cartH1(t, d)
	if n := agentFlags(d); n != 1 {
		t.Fatalf("[cart] made %d agent cart items (status %q)", n, d.app().Status())
	}
	t.Logf("GATE M4 %s cart: none before [cart]; one after, %q", g.kind, d.app().Status())

	// 3. A challenge gives a revised answer.
	page := func() interface{ Select(string) bool } {
		v, ok := d.app().CenterView().(interface{ Select(string) bool })
		if !ok {
			t.Fatalf("the center shows %T, not the Agent page", d.app().CenterView())
		}
		return v
	}
	if !page().Select("hyp:0") {
		t.Fatal("no row for H1")
	}
	before := g.runs(t)
	d.command("agent.rule", tui.Args{Name: "challenge"})
	d.typeText("The gate does not believe it: say why, or revise it")
	d.keys("enter")
	th := g.answered(t, d, "the challenge", 2)
	ch := th.Turns[1]
	if ch.Kind != llm.TurnChallenge || ch.Result.Replay || ch.Hyp == nil || ch.Hyp.ID != hyps[0].ID {
		t.Fatalf("the challenge turn: %+v", ch)
	}
	revised := ch.Result.Answer
	if !g.live {
		if g.runs(t) != before+1 || !strings.Contains(g.lastRun(t), "challenges hypothesis "+hyps[0].ID) {
			t.Errorf("the challenge was not sent as one")
		}
		if !strings.HasPrefix(revised.Summary, "Revised after the challenge") || revised.Hypotheses[0].Confidence != 30 {
			t.Errorf("not revised: %+v", revised)
		}
	}
	h1 := "dropped"
	for _, h := range revised.Hypotheses {
		if h.ID == hyps[0].ID {
			h1 = fmt.Sprintf("%d%% (was %d%%)", h.Confidence, hyps[0].Confidence)
		}
	}
	u := ch.Result.Usage
	t.Logf("GATE M4 %s challenge: turn 2 answered; H1 %s; summary %q; tokens %d in, %d cache read, %d cache written, %d out; $%.4f", g.kind, h1, revised.Summary, u.InputTokens, u.CacheRead, u.CacheWrite, u.OutputTokens, ch.Result.CostUSD)
	g.save(t, d, "challenge")

	// 4. Kept in the first file: its Agent page lists it, the second
	// file's does not, and the same function asked
	// about there is a replay.
	d.command("agent.keep", tui.Args{})
	kept := &llmstore.Kept{Dir: g.paths.Answers}
	d.until("the thread kept", time.Minute, func() bool { all, _ := kept.All(); return len(all) == 1 })
	if !d.wait(time.Minute, func() bool { _ = d.app().Render(); return page().Select("kept:" + th.ID) }) {
		t.Fatalf("the first tab's Agent page does not list the kept answer:\n%s", strings.Join(d.frame(), "\n"))
	}
	toTab(d, 2)
	d.command("agent.page", tui.Args{})
	before = g.runs(t)
	if _ = d.app().Render(); page().Select("kept:" + th.ID) {
		t.Fatalf("the second tab's Agent page lists the first file's kept answer:\n%s", strings.Join(d.frame(), "\n"))
	}
	d.command("jump.to", tui.Args{HasFunc: true, Func: g.fn.va2})
	d.until("the function in the second file", time.Minute, func() bool {
		v := d.app().DisView()
		return v != nil && v.Function() != nil && v.Function().Func.Start == g.fn.va2
	})
	askFrom(t, d, "button")
	r2 := g.answered(t, d, "the function in the second file", 1).Turns[0].Result
	if r2.Requests != 0 || !r2.Replay || (!g.live && g.runs(t) != before) {
		t.Errorf("the second file's ask was sent: %+v", r2)
	}
	sha1 := fmt.Sprintf("%x", sha256.Sum256(data))
	if r2.Sample != sha1 {
		t.Errorf("the replay names sample %s, not the first file", r2.Sample)
	}
	t.Logf("GATE M4 %s kept: the thread kept in the first file is listed there and not in the second, and Q on %#x there is a replay made for %s…; the CLI was not run", g.kind, g.fn.va2, sha1[:12])
	g.save(t, d, "kept")
	toTab(d, 1)

	// 5. An edited prompt is used.
	promptRow := func() {
		t.Helper()
		d.command("settings.open", tui.Args{})
		if !d.wait(time.Minute, func() bool {
			_ = d.app().Render()
			sv, ok := d.app().CenterView().(*setview.View)
			return ok && sv.Select("prompt:function")
		}) {
			t.Fatalf("no prompt:function row in Settings:\n%s", strings.Join(d.frame(), "\n"))
		}
	}
	promptRow()
	d.command("settings.prompt", tui.Args{Name: "edit"})
	ed, ok := d.app().TextEditing()
	if !ok {
		t.Fatalf("not typing in the function prompt (status %q)", d.app().Status())
	}
	ed.Set(gateM4Marker + "\n" + ed.Value())
	d.command("settings.prompt", tui.Args{Name: "save"})
	promptFile := filepath.Join(g.paths.Prompts, "function.md")
	d.until("the prompt saved", time.Minute, func() bool { _, err := os.Stat(promptFile); return err == nil })
	d.keys("esc")
	d.command("jump.to", tui.Args{HasFunc: true, Func: g.fn.va, Offset: g.fn.off})
	before = g.runs(t)
	askFrom(t, d, "menu")
	re := g.answered(t, d, "the ask with the edited prompt", 1).Turns[0].Result
	if re.Replay || re.Requests == 0 {
		t.Errorf("the edited prompt's ask was a replay: %+v", re)
	}
	if !g.live && (g.runs(t) != before+1 || !strings.Contains(g.lastRun(t), gateM4Marker)) {
		t.Errorf("the edited prompt is not in the CLI's prompt")
	}
	t.Logf("GATE M4 %s edited prompt: prompts/function.md saved from Settings' drawer; the next ask was sent (not replayed) with it; $%.4f", g.kind, re.CostUSD)
	promptRow()
	d.command("settings.prompt", tui.Args{Name: "reset"})
	d.until("the prompt reset", time.Minute, func() bool { _, err := os.Stat(promptFile); return os.IsNotExist(err) })

	// 6. Drafted rule, recipe and plugin.
	d.command("jump.to", tui.Args{HasFunc: true, Func: g.fn.va, Offset: g.fn.off})
	d.command("panel.focus", center)
	d.command("agent.help", tui.Args{Name: "rule"})
	th = g.answered(t, d, "rule help", 1)
	ra := th.Turns[0].Result
	if th.Help != llm.PromptRuleHelp || len(ra.Answer.DraftedRules) == 0 {
		t.Fatalf("rule help: task %q, %d drafted rules; %s", th.Help, len(ra.Answer.DraftedRules), empty(ra.Answer))
	}
	g.save(t, d, "rule-help")
	if !g.live && (len(ra.Checks) == 0 || !ra.Checks[0].OK) {
		t.Errorf("the drafted rule's check: %s", g.checks(ra))
	}
	tabs := d.app().Tabs()
	if !page().Select("draft:0") {
		t.Fatal("no row for the drafted rule")
	}
	d.command("agent.use", tui.Args{})
	name, text, ok := d.app().RuleTab()
	if !ok || d.app().Tabs() != tabs || !strings.Contains(text, "rule "+ra.Answer.DraftedRules[0].Name) {
		t.Fatalf("the drafted rule is not a rule in progress (or it opened a tab): %v %q (status %q)", ok, name, d.app().Status())
	}
	if after := prodFiles(t, g.paths); !slices.Equal(after, prod) {
		t.Errorf("prod changed: %d files, was %d", len(after), len(prod))
	}
	t.Logf("GATE M4 %s rule help: %d drafted; %s; opened as a draft rule tab %q, prod not written; sent back %v; $%.4f", g.kind, len(ra.Answer.DraftedRules), g.checks(ra), name, ra.Rechecked, ra.CostUSD)

	decodeTab := 1
	if g.decode != "" {
		decodeTab = 3
	}
	toTab(d, decodeTab)
	sp, why := decodeSpan(d, evidence.Span{Offset: g.fn.off, Length: selLen})
	if g.decode != "" && sp.Offset == g.fn.off {
		sp, why = evidence.Span{Offset: 0, Length: min(int64(256), d.app().Buffer().Size)}, "no string there looks encoded: its first 256 bytes"
	}
	d.command("jump.to", tui.Args{Offset: sp.Offset, Length: sp.Length, HasOffset: true})
	d.command("panel.focus", center)
	d.command("agent.help", tui.Args{Name: "recipe"})
	th = g.answered(t, d, "recipe help", 1)
	rr := th.Turns[0].Result
	if th.Help != llm.PromptRecipeHelp || len(rr.Answer.ProposedRecipes) == 0 {
		t.Fatalf("recipe help on tab %d at %#x+%d (%s): task %q, %d recipes; %s", decodeTab, sp.Offset, sp.Length, why, th.Help, len(rr.Answer.ProposedRecipes), empty(rr.Answer))
	}
	tabs = d.app().Tabs()
	if !page().Select("recipe:0") {
		t.Fatal("no row for the proposed recipe")
	}
	d.command("agent.use", tui.Args{})
	rtext, open := d.app().RecipeEditorOpen()
	if !open || d.app().Tabs() != tabs || !strings.HasSuffix(rtext, rr.Answer.ProposedRecipes[0].Steps) {
		t.Fatalf("the recipe is not open unapplied: %v %q, %d tabs (status %q)", open, rtext, d.app().Tabs(), d.app().Status())
	}
	g.save(t, d, "recipe-editor")
	d.keys("esc")
	t.Logf("GATE M4 %s recipe help: asked on tab %d at %#x+%d, %s; %d proposed; %s; %q open in the recipe editor, unapplied (no new tab); sent back %v; $%.4f",
		g.kind, decodeTab, sp.Offset, sp.Length, why, len(rr.Answer.ProposedRecipes), g.checks(rr), rtext, rr.Rechecked, rr.CostUSD)
	toTab(d, 1)

	g.pluginHelp(t, d, selLen)

	var cost float64
	sent := 0
	seen := map[string]bool{}
	for n := 1; n <= d.app().Tabs(); n++ {
		toTab(d, n)
		ths, _ := d.app().AgentThreads()
		for _, th := range ths {
			if seen[th.ID] { // the kept thread is shown in both tabs
				continue
			}
			seen[th.ID] = true
			for _, tu := range th.Turns {
				cost += tu.Result.CostUSD
				sent += tu.Result.Requests
			}
		}
	}
	t.Logf("GATE M4 %s session: %d requests, $%.4f as the CLI reported it; fake runs %d", g.kind, sent, cost, g.runs(t))
}
