package xform_test

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"staticbench/internal/derive"
	"staticbench/internal/derive/transform"
	"staticbench/internal/evidence"
	"staticbench/internal/plugin"
	"staticbench/internal/plugin/plugintest"
	"staticbench/internal/plugin/xform"
)

func load(t *testing.T, dir string) *plugin.Manifest {
	t.Helper()
	m, err := plugin.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func installExec(t *testing.T, name, mode string, more ...string) *plugin.Manifest {
	t.Helper()
	more = append(more, plugintest.TransformParams)
	return load(t, plugintest.Install(t, t.TempDir(), name, mode, plugintest.Manifest(name, "transform", more...)))
}

func installWASM(t *testing.T, name string, more ...string) *plugin.Manifest {
	t.Helper()
	more = append(more, plugintest.TransformParams)
	return load(t, plugintest.InstallWASM(t, t.TempDir(), name, plugintest.WASMManifest(name, more...)))
}

type logs struct {
	mu    sync.Mutex
	lines []string
}

func (l *logs) add(plug, level, msg string) {
	l.mu.Lock()
	l.lines = append(l.lines, plug+" "+level+": "+msg)
	l.mu.Unlock()
}

func (l *logs) has(sub string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, s := range l.lines {
		if strings.Contains(s, sub) {
			return true
		}
	}
	return false
}

func newSet(t *testing.T, o xform.Options, ms ...*plugin.Manifest) *xform.Set {
	t.Helper()
	s := xform.New(o)
	t.Cleanup(s.Close)
	s.Use(ms)
	return s
}

// run parses and runs a recipe over parent in bounded time.
func run(t *testing.T, recipe string, parent []byte) ([]byte, error) {
	t.Helper()
	r, err := derive.Parse(recipe)
	if err != nil {
		return nil, err
	}
	var out []byte
	done := make(chan struct{})
	go func() { defer close(done); out, err = r.Apply(context.Background(), parent) }()
	select {
	case <-done:
	case <-time.After(30 * time.Second):
		t.Fatalf("%s did not return within 30s: a hang", recipe)
	}
	return out, err
}

func xor(b []byte, k byte) []byte {
	out := make([]byte, len(b))
	for i := range b {
		out[i] = b[i] ^ k
	}
	return out
}

func wantErr(t *testing.T, what string, err error, is error, subs ...string) {
	t.Helper()
	if err == nil {
		t.Errorf("%s: no error", what)
		return
	}
	if is != nil && !errors.Is(err, is) {
		t.Errorf("%s: %v is not %v", what, err, is)
	}
	for _, s := range subs {
		if !strings.Contains(err.Error(), s) {
			t.Errorf("%s: %q does not say %q", what, err, s)
		}
	}
}

// TestSpec: a manifest's parameters as a recipe writes them, and as the
// plugin is given them.
func TestSpec(t *testing.T) {
	m, err := plugin.Parse("my-xf", []byte(`name = "my-xf"
version = "1.0"
about = "Does a thing"
kind = "transform"
runtime = "wasm"
entry = "x.wasm"
api = "1"
[[params]]
name = "key"
type = "bytes"
about = "The key"
[[params]]
name = "rounds"
type = "int"
default = 3
min = 1
max = 16
[[params]]
name = "ratio"
type = "float"
default = 1
max = 2.5
[[params]]
name = "strict"
type = "bool"
default = true
[[params]]
name = "label"
type = "string"
default = "x"
[[params]]
name = "iv"
type = "bytes"
default = "abc"
`))
	if err != nil {
		t.Fatal(err)
	}
	sp := xform.Spec(m)
	if got, want := sp.Usage(), "plugin.my-xf(key, rounds?, ratio?, strict?, label?, iv?)"; got != want {
		t.Errorf("usage %q, want %q", got, want)
	}
	if sp.Help != "Does a thing" {
		t.Errorf("help %q", sp.Help)
	}
	if p, _ := sp.Param("rounds"); p.Kind != transform.Int || p.Help != "1 to 16, default 3" {
		t.Errorf("rounds: %+v", p)
	}
	if p, _ := sp.Param("strict"); p.Kind != transform.Word || strings.Join(p.Values, ",") != "true,false" {
		t.Errorf("strict: %+v", p)
	}
	if p, _ := sp.Param("key"); p.Kind != transform.Bytes || !p.Required || p.Help != "The key" {
		t.Errorf("key: %+v", p)
	}

	// The defaults, with nothing but the key given.
	w, err := xform.Wire(m, transform.Params{"key": {B: []byte{0xff, 0}}})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(w["key"].([]byte), []byte{0xff, 0}) || w["rounds"] != int64(3) || w["ratio"] != float64(1) || w["strict"] != true || w["label"] != "x" || string(w["iv"].([]byte)) != "abc" {
		t.Errorf("wire with defaults: %#v", w)
	}
	// What was written.
	w, err = xform.Wire(m, transform.Params{"key": {B: []byte("k")}, "rounds": {N: 16}, "ratio": {F: 0.5}, "strict": {W: "false"}, "label": {B: []byte("héllo")}})
	if err != nil || w["rounds"] != int64(16) || w["ratio"] != 0.5 || w["strict"] != false || w["label"] != "héllo" {
		t.Errorf("wire: %#v, %v", w, err)
	}
	for what, p := range map[string]transform.Params{
		"needed":       {},
		"under":        {"key": {B: []byte("k")}, "rounds": {N: 0}},
		"over":         {"key": {B: []byte("k")}, "rounds": {N: 17}},
		"over (float)": {"key": {B: []byte("k")}, "ratio": {F: 2.6}},
		"not UTF-8":    {"key": {B: []byte("k")}, "label": {B: []byte{0xff, 0xfe}}},
	} {
		if _, err := xform.Wire(m, p); !errors.Is(err, transform.ErrParam) {
			t.Errorf("%s: %v", what, err)
		}
	}
}

// TestExecTransform: an exec plugin that is on is a step in a recipe.
func TestExecTransform(t *testing.T) {
	var lg logs
	m := installExec(t, "fx", "ok")
	s := newSet(t, xform.Options{Log: lg.add}, m)
	parent := []byte("hello, plugin transform")

	if _, ok := transform.Lookup("plugin.fx"); !ok {
		t.Fatal("plugin.fx is not in the table")
	}
	out, err := run(t, "slice(0,5) | plugin.fx(key=0x20) | reverse", parent)
	if err != nil || string(out) != "OLLEH" {
		t.Fatalf("recipe: %q, %v", out, err)
	}
	// Defaults, a bytes parameter from the parent, and the params as the
	// plugin got them.
	out, err = run(t, `plugin.fx(op="log", salt=@0+2)`, parent)
	if err != nil || string(out) != string(parent)+"he" {
		t.Errorf("defaults and salt: %q, %v", out, err)
	}
	if !lg.has(`fx info: {"key":0,"op":"log","salt":"aGU="}`) {
		t.Errorf("the plugin's params: %v", lg.lines)
	}
	// The canonical text reads back.
	r, err := derive.Parse(`Plugin.FX( 7 , op = "x" )`)
	if err != nil || r.String() != `plugin.fx(7,op="x")` {
		t.Errorf("canonical: %v, %v", r, err)
	}

	// One process serves every step.
	pid := func() string {
		out, err := run(t, `plugin.fx(op="pid")`, parent)
		if err != nil {
			t.Fatal(err)
		}
		return string(out)
	}
	first := pid()
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Go(func() {
			out, err := run(t, "plugin.fx(key="+strconv.Itoa(i+1)+")", parent)
			if err != nil || !bytes.Equal(out, xor(parent, byte(i+1))) {
				t.Errorf("concurrent step %d: %q, %v", i, out, err)
			}
		})
	}
	wg.Wait()

	// The plugin's own refusals are the step's error, and it goes on.
	_, err = run(t, `plugin.fx(op="fail")`, parent)
	wantErr(t, "refusal", err, transform.ErrInput, "these bytes are not in my format", "step 1 (plugin.fx)")
	_, err = run(t, `plugin.fx(op="badparam")`, parent)
	wantErr(t, "bad param", err, transform.ErrParam, "key cannot be that")
	_, err = run(t, `plugin.fx(op="nodata")`, parent)
	wantErr(t, "no data", err, transform.ErrInput, "without data")
	_, err = run(t, `plugin.fx(op="grow")`, parent)
	wantErr(t, "too much", err, transform.ErrTooLarge, "8 MiB")
	_, err = run(t, `plugin.fx(key=256)`, parent)
	wantErr(t, "range", err, transform.ErrParam, "over its most")
	_, err = run(t, `plugin.fx`, make([]byte, plugin.MaxData+1))
	wantErr(t, "input over the limit", err, transform.ErrInput, "8 MiB at most")
	if again := pid(); again != first {
		t.Errorf("the plugin was started again after its refusals: pid %s, then %s", first, again)
	}

	// A derived buffer made with it has the recipe as its lineage.
	id := evidence.BufferID{1}
	b, err := derive.Run(context.Background(), evidence.NewBuffer(id, parent, nil), "slice(0,5) | plugin.fx(key=0x20)")
	if err != nil || string(b.Data) != "HELLO" || b.Lineage.Recipe != "slice(0,5) | plugin.fx(key=0x20)" || b.Parent.Length != 5 {
		t.Errorf("derived: %+v, %v", b, err)
	}
	// A saved recipe holds the step.
	if sv, err := derive.Decode("unfx", []byte(`recipe = "plugin.fx(key=1) | base64"`)); err != nil || sv.Recipe != "plugin.fx(key=1) | base64" {
		t.Errorf("saved: %+v, %v", sv, err)
	}

	// Switched off: the name is gone, and a recipe parsed before does
	// not run it.
	r, _ = derive.Parse("plugin.fx")
	s.Use(nil)
	_, err = derive.Parse("plugin.fx")
	wantErr(t, "off", err, derive.ErrRecipe, `no transform plugin "fx" is switched on`)
	_, err = r.Apply(context.Background(), parent)
	wantErr(t, "off, parsed before", err, nil, "switched off")
	if _, err := derive.Decode("unfx", []byte(`recipe = "plugin.fx(key=1)"`)); err == nil {
		t.Error("a saved recipe with a plugin that is off was read")
	}
	// And on again.
	s.Use([]*plugin.Manifest{m})
	if out, err := run(t, "plugin.fx(key=1)", []byte("a")); err != nil || string(out) != "`" {
		t.Errorf("on again: %q, %v", out, err)
	}
}

// TestExecFaults: a transform plugin that goes wrong ends the step with
// the sentence, in bounded time, and is started again by the next step.
func TestExecFaults(t *testing.T) {
	m := installExec(t, "fx", "hang-call", "[limits]", "timeout_ms = 300")
	newSet(t, xform.Options{}, m)
	t0 := time.Now()
	_, err := run(t, "plugin.fx", []byte("abc"))
	wantErr(t, "hang", err, nil, "plugin fx did not answer transform.apply within 300ms and was stopped")
	if d := time.Since(t0); d > 10*time.Second {
		t.Errorf("a hang took %s", d)
	}
	var f *plugin.Fault
	if !errors.As(err, &f) || f.Kind != plugin.FaultTimeout {
		t.Errorf("not a timeout fault: %v", err)
	}
	for mode, say := range map[string]string{
		"crash-call":   "cannot find my license file",
		"garbage-call": "not JSON-RPC",
		"big-call":     "over the limit of 16 MiB",
	} {
		plugintest.SetMode(t, m.Dir, mode)
		_, err = run(t, "plugin.fx", []byte("abc"))
		wantErr(t, mode, err, nil, "plugin fx", say)
	}
	plugintest.SetMode(t, m.Dir, "ok")
	if out, err := run(t, "plugin.fx(key=1)", []byte("abc")); err != nil || string(out) != "`cb" {
		t.Errorf("after the faults: %q, %v", out, err)
	}
	// A program that is gone.
	if err := os.Remove(filepath.Join(m.Dir, "run")); err != nil {
		t.Fatal(err)
	}
	s2 := newSet(t, xform.Options{}, m)
	_, err = run(t, "plugin.fx", []byte("abc"))
	wantErr(t, "no program", err, nil, "plugin fx could not be started")
	_ = s2
}

// TestWASMTransform: a wasm plugin that is on is a step in a recipe, and
// has nothing but its input.
func TestWASMTransform(t *testing.T) {
	var lg logs
	m := installWASM(t, "wx", "[limits]", "timeout_ms = 2000", "memory_mb = 64")
	s := newSet(t, xform.Options{Log: lg.add, CacheDir: t.TempDir()}, m)
	parent := []byte("hello, wasm transform")

	res, err := s.Check(context.Background(), m)
	if err != nil || res.Hello.Name != "wx" || res.Hello.Kind != plugin.Transform {
		t.Fatalf("check: %+v, %v", res, err)
	}
	out, err := run(t, "slice(0,5) | plugin.wx(key=0x20) | reverse", parent)
	if err != nil || string(out) != "OLLEH" {
		t.Fatalf("recipe: %q, %v", out, err)
	}
	out, err = run(t, `plugin.wx(salt=@0+2)`, parent)
	if err != nil || string(out) != string(parent)+"he" {
		t.Errorf("defaults and salt: %q, %v", out, err)
	}
	out, err = run(t, `plugin.wx(3, op="args")`, parent)
	if want := "wx\n" + `{"key":3,"op":"args","salt":""}`; err != nil || string(out) != want {
		t.Errorf("arguments: %q, %v, want %q", out, err, want)
	}
	// No file system, no environment, no clock.
	out, err = run(t, `plugin.wx(op="open")`, parent)
	if err != nil || string(out) != "file: true; dir: true; env: 0" {
		t.Errorf("what it can reach: %q, %v", out, err)
	}
	out, err = run(t, `plugin.wx(op="time")`, parent)
	if err != nil || string(out) == strconv.Itoa(time.Now().Year()) {
		t.Errorf("the module knows what year it is: %q, %v", out, err)
	}
	// Steps at once, each its own instance.
	var wg sync.WaitGroup
	for i := range 6 {
		wg.Go(func() {
			out, err := run(t, "plugin.wx(key="+strconv.Itoa(i+1)+")", parent)
			if err != nil || !bytes.Equal(out, xor(parent, byte(i+1))) {
				t.Errorf("concurrent step %d: %q, %v", i, out, err)
			}
		})
	}
	wg.Wait()

	// Its refusal, with what it last wrote.
	_, err = run(t, `plugin.wx(op="fail")`, parent)
	wantErr(t, "refusal", err, transform.ErrInput, "these bytes are not in my format")
	if !lg.has("wx stderr: fakewasm: looking at the input") {
		t.Errorf("its standard error was not logged: %v", lg.lines)
	}
	// Never finishing, memory without end and output without end each
	// end in a sentence.
	t0 := time.Now()
	_, err = run(t, `plugin.wx(op="spin")`, parent)
	wantErr(t, "spin", err, nil, "plugin wx did not finish within 2s and was stopped")
	if d := time.Since(t0); d > 15*time.Second {
		t.Errorf("a spin took %s", d)
	}
	// Memory without end is TestWASMMemoryCap, under a time limit that
	// cannot come first.
	old := transform.MaxOutput
	transform.MaxOutput = 1 << 20
	_, err = run(t, `plugin.wx(op="flood")`, parent)
	transform.MaxOutput = old
	wantErr(t, "flood", err, transform.ErrTooLarge)
	// And it still runs.
	if out, err := run(t, "plugin.wx(key=1)", []byte("abc")); err != nil || string(out) != "`cb" {
		t.Errorf("after those: %q, %v", out, err)
	}

	// A file that is not a module: the check and the step both say so.
	_ = os.Remove(filepath.Join(m.Dir, "t.wasm")) // a link to the module every test shares
	if err := os.WriteFile(filepath.Join(m.Dir, "t.wasm"), []byte("not wasm at all"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err = s.Check(context.Background(), m)
	wantErr(t, "check of a bad module", err, nil, "plugin wx could not be started", "not a WebAssembly module")
	_, err = run(t, "plugin.wx", parent)
	wantErr(t, "a rebuilt, bad module", err, nil, "not a WebAssembly module")
}

// TestWASMMemoryCap: a module that allocates without end is stopped by
// its memory cap, and says so. Its time limit is the manifest's longest
// (ten minutes), so under the race detector or a loaded machine the cap
// is still what stops it, never the clock (at 2 s, -race
// reached the time limit first). The guard for a hang is as long.
func TestWASMMemoryCap(t *testing.T) {
	m := installWASM(t, "wh", "[limits]", "timeout_ms = "+strconv.Itoa(plugin.MaxTimeoutMS), "memory_mb = 64")
	newSet(t, xform.Options{CacheDir: t.TempDir()}, m)
	r, err := derive.Parse(`plugin.wh(op="hog")`)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { defer close(done); _, err = r.Apply(context.Background(), []byte("hog")) }()
	select {
	case <-done:
	case <-time.After(plugin.MaxTimeoutMS * time.Millisecond):
		t.Fatal("the hog did not return within its time limit: a hang")
	}
	wantErr(t, "hog", err, transform.ErrInput, "64 MB")
}

// TestCheckExec: Check of an exec transform is the handshake.
func TestCheckExec(t *testing.T) {
	m := installExec(t, "fx", "ok")
	s := newSet(t, xform.Options{})
	res, err := s.Check(context.Background(), m)
	if err != nil || res.Hello.Version != "9.9.9" {
		t.Errorf("check: %+v, %v", res, err)
	}
}

// TestUse: only transforms are registered, a changed manifest replaces
// the plugin, and Close empties the table.
func TestUse(t *testing.T) {
	a := installExec(t, "aa", "ok")
	view := load(t, plugintest.Install(t, t.TempDir(), "vv", "ok", plugintest.Manifest("vv", "view")))
	s := xform.New(xform.Options{})
	if got := s.Use([]*plugin.Manifest{a, view, a}); len(got) != 1 || got[0] != "plugin.aa" {
		t.Errorf("registered %v", got)
	}
	if n := len(transform.Plugins()); n != 1 {
		t.Errorf("%d plugin transforms", n)
	}
	if names := transform.Names(); names[len(names)-1] != "plugin.aa" {
		t.Errorf("names end with %q", names[len(names)-1])
	}
	pid := func() string {
		out, err := run(t, `plugin.aa(op="pid")`, []byte("x"))
		if err != nil {
			t.Fatal(err)
		}
		return string(out)
	}
	first := pid()
	// The same manifest, read again: the process stays.
	s.Use([]*plugin.Manifest{load(t, a.Dir)})
	if again := pid(); again != first {
		t.Errorf("an unchanged plugin was started again")
	}
	// A changed one: a new process.
	changed := load(t, a.Dir)
	changed.Limits.TimeoutMS = 4000
	s.Use([]*plugin.Manifest{changed})
	if again := pid(); again == first {
		t.Errorf("a changed plugin kept its process")
	}
	s.Close()
	if n := len(transform.Plugins()); n != 0 {
		t.Errorf("%d plugin transforms after Close", n)
	}
	if got := s.Use([]*plugin.Manifest{a}); got != nil {
		t.Errorf("a closed set registered %v", got)
	}
}

// TestScaffoldWASM: what `plugin new transform --wasm` writes builds as
// a WASI command with no dependencies and is a step in a recipe.
func TestScaffoldWASM(t *testing.T) {
	if testing.Short() {
		t.Skip("builds a module")
	}
	dir := filepath.Join(t.TempDir(), "my-wasm")
	if _, err := plugin.Scaffold(dir, plugin.Transform, plugin.WASM); err != nil {
		t.Fatal(err)
	}
	if _, err := plugin.Load(dir); err == nil || !strings.Contains(err.Error(), "my-wasm.wasm is not there") {
		t.Errorf("before it is built: %v", err)
	}
	cmd := exec.Command("go", "build", "-o", "my-wasm.wasm")
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GOWORK=off", "GOFLAGS=-mod=mod", "GOOS=wasip1", "GOARCH=wasm", "CGO_ENABLED=0")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, out)
	}
	m := load(t, dir)
	s := newSet(t, xform.Options{}, m)
	if _, err := s.Check(context.Background(), m); err != nil {
		t.Fatal(err)
	}
	if out, err := run(t, "plugin.my-wasm(key=1)", []byte("abc")); err != nil || string(out) != "`cb" {
		t.Errorf("the scaffold's step: %q, %v", out, err)
	}
	_, err := run(t, "take(0) | plugin.my-wasm", []byte("abc"))
	wantErr(t, "nothing to transform", err, transform.ErrInput, "there is nothing to transform")
}
