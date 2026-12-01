package adapters

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"staticbench/internal/engine"
	"staticbench/internal/engine/adapters/flosstest"
	"staticbench/internal/evidence"
	"staticbench/internal/format"
	"staticbench/internal/parsers"
	"staticbench/internal/runlog"
	"staticbench/testdata/gen"
)

// stringsPE is a PE with planted strings in .rdata: "duplicated" twice,
// and "samebothways" as ASCII and as UTF-16LE.
func stringsPE(t testing.TB) ([]byte, []gen.Planted, gen.SectionInfo, uint64) {
	t.Helper()
	blob := gen.Strings(
		[]string{"sb-static-alpha", "duplicated", "duplicated", "samebothways", "decodedtoo-static"},
		[]string{"samebothways", "wide-static-beta"})
	var l gen.Layout
	data := gen.PE(gen.Section(".rdata", blob.Data), gen.Record(&l))
	rd, ok := l.Section(".rdata")
	if !ok {
		t.Fatal("no .rdata")
	}
	text, ok := l.Section(".text")
	if !ok {
		t.Fatal("no .text")
	}
	f, err := parsers.Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	return data, blob.At(rd.Offset), text, f.ImageBase
}

func plantedKey(p gen.Planted) string {
	enc := evidence.EncASCII
	if p.Wide {
		enc = evidence.EncUTF16LE
	}
	return evidence.StringValueKey(enc, p.Value).String()
}

// checkStatic asserts every planted string is static evidence with a span
// at its offset.
func checkStatic(t *testing.T, ev []evidence.Evidence, planted []gen.Planted) {
	t.Helper()
	got := byKey(ev)
	for _, p := range planted {
		e, ok := got[plantedKey(p)]
		if !ok {
			t.Errorf("planted %q (wide %v) missing", p.Value, p.Wide)
			continue
		}
		if e.Kind != evidence.KindString || e.Value != p.Value || e.Meta["type"] != StringStatic {
			t.Errorf("%q: %+v", p.Value, e)
		}
		if !slices.ContainsFunc(e.Spans, func(s evidence.Span) bool { return s.Offset == p.Offset && s.Length == p.Len }) {
			t.Errorf("%q: no span at %d+%d in %v", p.Value, p.Offset, p.Len, e.Spans)
		}
	}
}

func TestStringValueKey(t *testing.T) {
	a := evidence.StringValueKey(evidence.EncASCII, "kernel32.dll")
	w := evidence.StringValueKey(evidence.EncUTF16LE, "kernel32.dll")
	if a.String() == w.String() {
		t.Fatal("ASCII and UTF-16LE share a key")
	}
	if a.String() != evidence.StringKey("ascii:kernel32.dll").String() {
		t.Errorf("key %s is not sha1(\"ascii:kernel32.dll\")", a)
	}
	if _, err := evidence.ParseKey(a.String()); err != nil {
		t.Error(err)
	}
}

func TestStrxAdapter(t *testing.T) {
	data, planted, _, _ := stringsPE(t)
	buf := memBuf(data)
	res := runAll(t, NewStrx(), buf, "")
	checkStatic(t, res.Evidence, planted)
	keys := map[string]bool{}
	for _, e := range res.Evidence {
		if keys[e.Key] {
			t.Errorf("key %s emitted twice", e.Key)
		}
		keys[e.Key] = true
		if e.Source != "strx" || e.Meta["encoding"] == "" {
			t.Errorf("%q: source %q meta %v", e.Value, e.Source, e.Meta)
		}
		for _, s := range e.Spans {
			if !s.Valid(buf.Size) || s.BufferID != buf.ID {
				t.Errorf("%q: bad span %+v", e.Value, s)
			}
		}
	}
	dup := byKey(res.Evidence)[evidence.StringValueKey(evidence.EncASCII, "duplicated").String()]
	if len(dup.Spans) != 2 {
		t.Errorf("duplicated: %d spans, want 2", len(dup.Spans))
	}
	// strx says nothing of deobfuscation: what
	// built a file's hidden strings is the FLOSS installs' slots' to say.
	if len(res.Gaps) != 0 {
		t.Errorf("gaps = %v", res.Gaps)
	}
}

func TestStringSpansCapped(t *testing.T) {
	data := []byte(strings.Repeat("padpadpad\x00", MaxSpansPerString+10))
	res := runAll(t, NewStrx(), memBuf(data), "")
	if len(res.Evidence) != 1 {
		t.Fatalf("%d evidence", len(res.Evidence))
	}
	e := res.Evidence[0]
	if len(e.Spans) != MaxSpansPerString || e.Meta["occurrences"] != fmt.Sprint(MaxSpansPerString+10) {
		t.Errorf("%d spans, occurrences %q", len(e.Spans), e.Meta["occurrences"])
	}
}

// flossJSON is a FLOSS 3.2.0 result document as `floss -j` prints it
// (json.dumps with sort_keys), with fields the adapter ignores left in.
const flossJSON = `{"analysis": {"enable_decoded_strings": %[7]s, "enable_stack_strings": %[7]s, "enable_static_strings": true, "enable_tight_strings": %[7]s, "functions": {"analyzed_decoded_strings": 2, "analyzed_stack_strings": 3, "analyzed_tight_strings": 1, "decoding_function_scores": {"%[2]d": {"score": 0.9, "xrefs_to": 2}}, "discovered": 4, "library": 0}}, "metadata": {"file_path": "sample.exe", "imagebase": %[1]d, "language": "%[8]s", "language_selected": "", "language_version": "", "min_length": 5, "runtime": {"decoded_strings": 0.5, "find_features": 0.1, "language_strings": 0.0, "stack_strings": 0.2, "start_date": "2026-11-11T10:00:00Z", "static_strings": 0.01, "tight_strings": 0.1, "total": 1.0, "vivisect": 0.2}, "version": "3.2.0"}, "strings": {"decoded_strings": [{"address": 4096, "address_type": "HEAP", "decoded_at": %[3]d, "decoding_routine": %[2]d, "encoding": "ASCII", "string": "decoded-gamma"}, {"address": %[9]d, "address_type": "GLOBAL", "decoded_at": %[3]d, "decoding_routine": %[2]d, "encoding": "ASCII", "string": "decodedtoo-static"}, {"address": 8192, "address_type": "STACK", "decoded_at": %[5]d, "decoding_routine": %[2]d, "encoding": "UTF-16LE", "string": "decoded-gamma"}], "language_strings": [{"encoding": "UTF-8", "offset": %[6]d, "string": "sb-static-alpha"}], "language_strings_missed": [], "stack_strings": [{"encoding": "ASCII", "frame_offset": 40, "function": %[2]d, "offset": 16, "original_stack_pointer": 1245000, "program_counter": %[4]d, "stack_pointer": 1244960, "string": "stack-delta"}, {"encoding": "ASCII", "frame_offset": 40, "function": %[2]d, "offset": 16, "original_stack_pointer": 1245000, "program_counter": %[4]d, "stack_pointer": 1244960, "string": "stack-delta"}], "static_strings": [{"encoding": "ASCII", "offset": 0, "string": "ignored-static"}], "tight_strings": [{"encoding": "ASCII", "frame_offset": 8, "function": %[2]d, "offset": 4, "original_stack_pointer": 1245000, "program_counter": %[4]d, "stack_pointer": 1244992, "string": "tight-epsilon"}]}}`

type flossCase struct {
	base, fn, decodedAt, pc, outside uint64
	langOff                          int64
	deob                             bool
	language                         string
	global                           uint64 // the GLOBAL decoded string's address; 0 = 0x1000 (unmapped)
}

func (c flossCase) json() string {
	global := c.global
	if global == 0 {
		global = 0x1000
	}
	return fmt.Sprintf(flossJSON, c.base, c.fn, c.decodedAt, c.pc, c.outside, c.langOff, fmt.Sprint(c.deob), c.language, global)
}

// fakeFLOSS points a FLOSS adapter at the fake binary, recording its
// arguments.
func fakeFLOSS(t *testing.T, opts FLOSSOptions) (*FLOSS, string) {
	t.Helper()
	opts.Binary = flosstest.Binary(t)
	args := filepath.Join(t.TempDir(), "args")
	t.Setenv("FAKEFLOSS_ARGS", args)
	return NewFLOSS(opts), args
}

func TestFLOSSAdapter(t *testing.T) {
	data, planted, text, base := stringsPE(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "s.exe")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	fn := base + text.Addr
	c := flossCase{base: base, fn: fn, decodedAt: fn + 0x10, pc: fn + 0x4, outside: 0xdead0000, langOff: planted[0].Offset, deob: true, global: fn + 0x20}
	flosstest.Canned(t, c.json())
	t.Setenv("FLOSS_LOAD_VIV_WORKSPACE", "1") // must not reach FLOSS
	fl, argsFile := fakeFLOSS(t, FLOSSOptions{})
	buf := memBuf(data)

	if cfg := fl.Config(); !strings.Contains(cfg, "floss=3.2.0") || !strings.Contains(cfg, "strx=") {
		t.Errorf("config %q", cfg)
	}
	var batches []engine.Batch
	err := fl.Run(context.Background(), buf, engine.Hints{Format: buf.Format, Path: path}, func(b engine.Batch) error {
		batches = append(batches, b)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	var all []evidence.Evidence
	for _, b := range batches {
		if b.Gap != nil {
			t.Errorf("gap %v", b.Gap)
		}
		all = append(all, b.Evidence...)
	}
	// The install sends what FLOSS found and nothing of strx's:
	// the static strings are the strings
	// slot's, and every Evidence here names the install.
	if in := fl.Info(); in.Slot != FLOSSSlot("floss") || in.Name != "floss" {
		t.Errorf("info %+v", in)
	}
	for _, e := range all {
		if e.Source != "floss" {
			t.Errorf("%q: source %q", e.Value, e.Source)
		}
		for _, c := range e.Children {
			if c.Source != "floss" {
				t.Errorf("%q: child source %q", e.Value, c.Source)
			}
		}
	}
	strxRes := runAll(t, NewStrx(), buf, "")
	checkStatic(t, strxRes.Evidence, planted)
	for _, b := range batches {
		for _, s := range b.Steps {
			if s.ID == StepStrx {
				t.Error("the FLOSS adapter sent strx's step")
			}
		}
	}

	flossEv := all
	got := byKey(flossEv)
	textOff := text.Offset
	want := func(enc, text string) evidence.Evidence {
		t.Helper()
		e, ok := got[evidence.StringValueKey(enc, text).String()]
		if !ok {
			t.Fatalf("FLOSS evidence %s %q missing", enc, text)
		}
		return e
	}

	stack := want(evidence.EncASCII, "stack-delta")
	if stack.Meta["type"] != StringStack || stack.Source != "floss" || len(stack.Children) != 1 {
		t.Errorf("stack: %+v", stack)
	} else if ch := stack.Children[0]; ch.Value != StringStack || len(ch.Spans) != 1 || ch.Spans[0].Offset != textOff+4 ||
		ch.Meta["function"] != hexVA(fn) || ch.Spans[0].Label != "stack in "+hexVA(fn) {
		t.Errorf("stack child: %+v", ch)
	}
	if tight := want(evidence.EncASCII, "tight-epsilon"); tight.Meta["type"] != StringTight || tight.Children[0].Value != StringTight {
		t.Errorf("tight: %+v", tight)
	}

	dec := want(evidence.EncASCII, "decoded-gamma")
	if dec.Meta["type"] != StringDecoded || len(dec.Children) != 1 {
		t.Fatalf("decoded: %+v", dec)
	}
	ch := dec.Children[0]
	if len(ch.Spans) != 2 || ch.Spans[0].Offset != textOff+0x10 || ch.Spans[1].Offset != textOff || ch.Spans[1].Label != "decoder" ||
		ch.Meta["decoder"] != hexVA(fn) || ch.Meta["address_type"] != "heap" {
		t.Errorf("decoded child: %+v", ch)
	}
	// The UTF-16LE copy is its own key; its call site is outside the file.
	wide := want(evidence.EncUTF16LE, "decoded-gamma")
	if wc := wide.Children[0]; wc.Meta["va"] != "0xdead0000" || len(wc.Spans) != 1 || wc.Spans[0].Label != "decoder" {
		t.Errorf("outside VA child: %+v", wc)
	}

	// A decoded string strx already found: same key, children only, and
	// the store-side merge (children appended) keeps the static Meta.
	both := want(evidence.EncASCII, "decodedtoo-static")
	if both.Meta != nil || len(both.Children) != 1 || len(both.Spans) != 0 {
		t.Errorf("decoded+static addendum: %+v", both)
	}
	// Its GLOBAL address maps into .text: a jump target in Meta, no span
	// for it. The HEAP one keeps no offset.
	if bc := both.Children[0]; bc.Meta[MetaAddressOffset] != hexVA(uint64(textOff+0x20)) || len(bc.Spans) != 2 {
		t.Errorf("GLOBAL address offset: %+v", bc)
	}
	if _, ok := ch.Meta[MetaAddressOffset]; ok {
		t.Errorf("HEAP address got an offset: %+v", ch.Meta)
	}
	// A language string at a static string's offset adds nothing new: same
	// span under the UTF-8 key.
	if lang := want(evidence.EncUTF8, "sb-static-alpha"); lang.Meta["type"] != StringStatic || len(lang.Spans) != 1 || lang.Spans[0].Offset != planted[0].Offset {
		t.Errorf("language string: %+v", lang)
	}
	if _, ok := got[evidence.StringValueKey(evidence.EncASCII, "ignored-static").String()]; ok {
		t.Error("FLOSS static_strings were used")
	}
	for _, e := range all {
		if _, err := evidence.ParseKey(e.Key); err != nil {
			t.Error(err)
		}
	}

	args, err := os.ReadFile(argsFile)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(args)), "\n")
	envAt := slices.Index(lines, "--env")
	wantArgs, _ := FLOSSArgs(FLOSSDialectV3, nil, buf.Format, path)
	if envAt < 0 || !slices.Equal(lines[:envAt], wantArgs) {
		t.Errorf("floss args = %q", lines)
	}
	if slices.ContainsFunc(lines[envAt+1:], func(s string) bool { return strings.HasPrefix(s, "FLOSS_LOAD_VIV_WORKSPACE") }) {
		t.Error("FLOSS_LOAD_VIV_WORKSPACE reached FLOSS")
	}
	if !slices.Contains(lines[envAt+1:], "FLOSS_CACHE_ENABLE=0") {
		t.Error("FLOSS's own result cache was not switched off")
	}
}

func TestFLOSSArgs(t *testing.T) {
	pe := evidence.FormatInfo{Format: format.PE, Arch: "x86"}
	args := func(dialect string, template []string, fi evidence.FormatInfo, path string) string {
		t.Helper()
		a, err := FLOSSArgs(dialect, template, fi, path)
		if err != nil {
			t.Fatal(err)
		}
		return strings.Join(a, " ")
	}
	for _, c := range []struct{ dialect, want string }{
		{FLOSSDialectV3, "-j -q --disable-progress --color never -n 5 --only static stack tight decoded --format pe -- -x.exe"},
		{FLOSSDialectV4, "-j -q --color never -n 5 --string-type static stack tight decoded language --format pe -- -x.exe"},
		{FLOSSDialectGo, "-j -q -color never -n 5 -only static,stack,tight,decoded,language -format pe -- -x.exe"},
	} {
		if got := args(c.dialect, nil, pe, "-x.exe"); got != c.want {
			t.Errorf("%s args\n got %s\nwant %s", c.dialect, got, c.want)
		}
	}
	if got := args(FLOSSDialectV4, nil, evidence.FormatInfo{Format: format.ELF, Arch: "x86_64"}, "p"); !strings.Contains(got, "--format auto --") {
		t.Errorf("v4 ELF: %s", got)
	}
	for arch, f := range map[string]string{"x86": "sc32", "x86_64": "sc64"} {
		for _, d := range []string{FLOSSDialectV3, FLOSSDialectV4, FLOSSDialectGo} {
			if a, _ := FLOSSArgs(d, nil, evidence.FormatInfo{Format: FormatShellcode, Arch: arch}, "p"); a[len(a)-3] != f {
				t.Errorf("%s %s shellcode: %v", d, arch, a)
			}
		}
	}
	// A template: {format} and {minlen} filled in, the path always last
	// after "--", even when the template names it, and never inside a cart item.
	for _, tmpl := range [][]string{
		{"--json", "--format={format}", "-n", "{minlen}"},
		{"--json", "--format={format}", "-n", "{minlen}", "{path}"},
		{"--json", "--format={format}", "-n", "{minlen}", "--", "{path}"},
	} {
		if got := args(FLOSSDialectV4, tmpl, pe, "--evil"); got != "--json --format=pe -n 5 -- --evil" {
			t.Errorf("template %q: %s", tmpl, got)
		}
	}
	for _, bad := range [][]string{{"--in={path}", "-j"}, {"{path}", "-j"}} {
		if _, err := FLOSSArgs(FLOSSDialectV4, bad, pe, "p"); err == nil {
			t.Errorf("template %q: no error", bad)
		}
	}
	// -L goes before "--" for a dialect, and not into a template.
	r := flossRun{opts: FLOSSOptions{LargeFile: true}, probe: FLOSSProbe{Dialect: FLOSSDialectV4}}
	if a, _ := r.args(pe, "p"); strings.Join(a[len(a)-3:], " ") != "-L -- p" {
		t.Errorf("large file: %v", a)
	}
	// FLOSS-GO has no -L, and no limit of FLOSS's once large files are on.
	g := flossRun{opts: FLOSSOptions{LargeFile: true}, probe: FLOSSProbe{Dialect: FLOSSDialectGo}}
	if a, _ := g.args(pe, "p"); slices.Contains(a, "-L") || g.maxSize() != 0 {
		t.Errorf("floss-go large file: %v, limit %d", a, g.maxSize())
	}
	if g.opts.LargeFile = false; g.maxSize() != FLOSS4MaxFileSize {
		t.Errorf("floss-go limit %d", g.maxSize())
	}
	r.opts.Args = []string{"--go"}
	if a, _ := r.args(pe, "p"); strings.Join(a, " ") != "--go -- p" {
		t.Errorf("template with large file: %v", a)
	}
	if v := parseFLOSSVersion([]byte("floss v3.2.0\n")); v != "3.2.0" {
		t.Errorf("version %q", v)
	}
	if v := parseFLOSSVersion([]byte("floss-go 0.0.0-20261123023348-582adfabae5f (582adfabae5f)\n")); v != "0.0.0-20261123023348-582adfabae5f" {
		t.Errorf("floss-go version %q", v)
	}
	if v := parseFLOSSVersion([]byte("floss 3.2.0$(id)/../x")); v != "3.2.0id..x" {
		t.Errorf("version not sanitized: %q", v)
	}
}

func TestFLOSSShellcode(t *testing.T) {
	code := append(gen.Code(64, 1), []byte("shellcode-static\x00")...)
	buf := memBuf(code)
	hints := engine.Hints{Format: evidence.FormatInfo{Format: FormatShellcode, Arch: "x86_64", Bits: 64}}
	flosstest.Canned(t, flossCase{base: 0, fn: 0x8, decodedAt: 0x20, pc: 0x10, outside: 0x100000, langOff: 64, deob: true}.json())
	fl, argsFile := fakeFLOSS(t, FLOSSOptions{})
	res, err := engine.Run(context.Background(), fl, nil, buf, hints, nil)
	if err != nil {
		t.Fatal(err)
	}
	got := byKey(res.Evidence)
	stack := got[evidence.StringValueKey(evidence.EncASCII, "stack-delta").String()]
	if len(stack.Children) != 1 || stack.Children[0].Spans[0].Offset != 0x10 {
		t.Errorf("shellcode VA is not the offset: %+v", stack)
	}
	args, _ := os.ReadFile(argsFile)
	if !strings.Contains(string(args), "--format\nsc64\n--\n") {
		t.Errorf("args %q", args)
	}
	// The derived buffer went to FLOSS as a temporary copy, removed after.
	lines := strings.Split(string(args), "\n")
	tmp := lines[slices.Index(lines, "--")+1]
	if !strings.Contains(filepath.Base(tmp), "staticbench-floss-") {
		t.Errorf("sample path %q", tmp)
	}
	if _, err := os.Stat(tmp); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("temporary copy left behind: %v", err)
	}
}

func TestFLOSSSpaceRebase(t *testing.T) {
	data, _, text, base := stringsPE(t)
	f, err := parsers.Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	m := flossSpace(f, false, 0x10000000, int64(len(data)))
	if off, ok := m.VAToOffset(0x10000000 + text.Addr + 3); !ok || off != text.Offset+3 {
		t.Errorf("rebased VA -> %d %v", off, ok)
	}
	m = flossSpace(f, false, base, int64(len(data)))
	if _, ok := m.VAToOffset(base + 0x7fffffff); ok {
		t.Error("unmapped VA mapped")
	}
}

func staticOnlyRun(t *testing.T, fl *FLOSS, data []byte) (engine.Result, error) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "s.exe")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	buf := memBuf(data)
	return engine.Run(context.Background(), fl, nil, buf, engine.Hints{Format: buf.Format, Path: path}, nil)
}

// TestFLOSSNotRun: an install that is missing, timed out, skipped
// deobfuscation, printed nothing or was handed a file over its limit says
// so in a gap of its own slot (or, having nothing to say, none), and
// sends nothing of strx's: the static strings are the strings slot's
// (this was TestFLOSSStaticOnly, when the
// adapter fell back to them).
func TestFLOSSNotRun(t *testing.T) {
	data, planted, text, base := stringsPE(t)
	none := func(t *testing.T, res engine.Result) {
		t.Helper()
		if len(res.Evidence) != 0 {
			t.Errorf("%d evidence from a FLOSS that did not run", len(res.Evidence))
		}
	}
	gapOf := func(res engine.Result) string {
		var g []string
		for _, x := range res.Gaps {
			g = append(g, x.String())
		}
		return strings.Join(g, "; ")
	}

	t.Run("missing", func(t *testing.T) {
		fl := NewFLOSS(FLOSSOptions{Binary: "no-floss-on-path"})
		if !strings.Contains(fl.Config(), "floss=none") {
			t.Errorf("config %q", fl.Config())
		}
		res, err := staticOnlyRun(t, fl, data)
		if err != nil {
			t.Fatal(err)
		}
		none(t, res)
		if g := gapOf(res); g != "floss.floss: not run: FLOSS not installed" {
			t.Errorf("gap %q", g)
		}
	})
	t.Run("timeout", func(t *testing.T) {
		t.Setenv("FAKEFLOSS_SLEEP", "30s")
		fl, _ := fakeFLOSS(t, FLOSSOptions{Timeout: 300 * time.Millisecond})
		start := time.Now()
		res, err := staticOnlyRun(t, fl, data)
		if err != nil {
			t.Fatal(err)
		}
		if d := time.Since(start); d > 10*time.Second {
			t.Errorf("timeout took %v", d)
		}
		none(t, res)
		if g := gapOf(res); g != "floss.floss: timed out after 300ms" {
			t.Errorf("gap %q", g)
		}
	})
	t.Run("dotnet", func(t *testing.T) {
		fn := base + text.Addr
		flosstest.Canned(t, flossCase{base: base, fn: fn, decodedAt: fn, pc: fn, outside: fn, langOff: planted[0].Offset, language: "dotnet"}.json())
		fl, _ := fakeFLOSS(t, FLOSSOptions{})
		res, err := staticOnlyRun(t, fl, data)
		if err != nil {
			t.Fatal(err)
		}
		if g := gapOf(res); g != "floss.floss: static only (FLOSS skipped deobfuscation for dotnet)" {
			t.Errorf("gap %q", g)
		}
	})
	t.Run("no output", func(t *testing.T) {
		fl, _ := fakeFLOSS(t, FLOSSOptions{})
		res, err := staticOnlyRun(t, fl, data)
		if err != nil {
			t.Fatal(err)
		}
		// FLOSS exits 0 and prints nothing for a file with no strings to
		// start from: its step says so, and it is no gap.
		none(t, res)
		s, ok := runlog.Find(res.Steps, FLOSSStep("floss"))
		if g := gapOf(res); g != "" || !ok || s.State != runlog.OK || !strings.Contains(s.Why, "printed nothing") {
			t.Errorf("gap %q, step %+v", g, s)
		}
	})
	t.Run("too large", func(t *testing.T) {
		fl, args := fakeFLOSS(t, FLOSSOptions{})
		big := gen.SizedPE(FLOSSMaxFileSize+4096, 1)
		res, err := staticOnlyRun(t, fl, big)
		if err != nil {
			t.Fatal(err)
		}
		none(t, res)
		if g := gapOf(res); g != "floss.floss: not run: over 16 MiB, FLOSS's limit" {
			t.Errorf("gap %q", g)
		}
		if _, err := os.Stat(args); !errors.Is(err, os.ErrNotExist) {
			t.Error("FLOSS ran on a buffer over its limit")
		}
	})
}

func TestFLOSSFailures(t *testing.T) {
	data, _, _, _ := stringsPE(t)
	t.Run("exit", func(t *testing.T) {
		t.Setenv("FAKEFLOSS_EXIT", "255")
		fl, _ := fakeFLOSS(t, FLOSSOptions{})
		res, err := staticOnlyRun(t, fl, data)
		if err == nil || !strings.Contains(err.Error(), "canned failure") {
			t.Fatalf("err = %v", err)
		}
		if len(res.Evidence) != 0 { // strx's strings are the strings slot's
			t.Errorf("%d evidence from a FLOSS that failed", len(res.Evidence))
		}
	})
	t.Run("bad json", func(t *testing.T) {
		flosstest.Canned(t, `{"strings": [`)
		fl, _ := fakeFLOSS(t, FLOSSOptions{})
		if _, err := staticOnlyRun(t, fl, data); err == nil || !strings.Contains(err.Error(), "bad JSON") {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("output cap", func(t *testing.T) {
		flosstest.Canned(t, `{"metadata": {}, "strings": {}}`+strings.Repeat(" ", 4096))
		fl, _ := fakeFLOSS(t, FLOSSOptions{MaxOutput: 1024})
		if _, err := staticOnlyRun(t, fl, data); err == nil {
			t.Fatal("output over the cap accepted")
		}
	})
	t.Run("cancel", func(t *testing.T) {
		t.Setenv("FAKEFLOSS_SLEEP", "30s")
		fl, _ := fakeFLOSS(t, FLOSSOptions{})
		path := filepath.Join(t.TempDir(), "s.exe")
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		buf := memBuf(data)
		ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
		defer cancel()
		start := time.Now()
		err := fl.Run(ctx, buf, engine.Hints{Format: buf.Format, Path: path}, func(engine.Batch) error { return nil })
		if !errors.Is(err, context.DeadlineExceeded) || time.Since(start) > 10*time.Second {
			t.Fatalf("err = %v after %v", err, time.Since(start))
		}
	})
}

// TestFLOSSCached checks the result cache: a rerun replays, and a new
// FLOSS version is a miss.
func TestFLOSSCached(t *testing.T) {
	data, planted, text, base := stringsPE(t)
	fn := base + text.Addr
	flosstest.Canned(t, flossCase{base: base, fn: fn, decodedAt: fn, pc: fn, outside: fn, langOff: planted[0].Offset, deob: true}.json())
	path := filepath.Join(t.TempDir(), "s.exe")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	buf := memBuf(data)
	hints := engine.Hints{Format: buf.Format, Path: path}
	cache := engine.NewResultCache(t.TempDir())
	ctx := context.Background()
	fl, argsFile := fakeFLOSS(t, FLOSSOptions{})
	first, err := engine.Run(ctx, fl, cache, buf, hints, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(argsFile); err != nil {
		t.Fatal(err)
	}
	again, err := engine.Run(ctx, fl, cache, buf, hints, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(argsFile); !errors.Is(err, os.ErrNotExist) {
		t.Error("FLOSS ran again on a cached sample")
	}
	if len(again.Evidence) != len(first.Evidence) {
		t.Errorf("replay %d evidence, run %d", len(again.Evidence), len(first.Evidence))
	}
	t.Setenv("FAKEFLOSS_VERSION", "3.3.0")
	if _, err := engine.Run(ctx, NewFLOSS(FLOSSOptions{Binary: flosstest.Binary(t)}), cache, buf, hints, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(argsFile); err != nil {
		t.Error("a new FLOSS version replayed the old cache entry")
	}
}

func TestStringsRouting(t *testing.T) {
	rs := prodWith(t, nil)
	fl, _ := fakeFLOSS(t, FLOSSOptions{})
	fl.Probe() // coverage is the install's: upstream FLOSS's when it is not flogg
	r, err := Default(rs, nil, fl)
	if err != nil {
		t.Fatal(err)
	}
	// An install that is not there has no coverage to speak of: it is
	// routed every buffer, and its run says it is missing.
	gone := NewFLOSS(FLOSSOptions{Binary: filepath.Join(t.TempDir(), "no-floss")})
	gone.Probe()
	if c := gone.Info().Cover; len(c.Formats)+len(c.Archs) != 0 {
		t.Errorf("a missing install's coverage %+v", c)
	}
	// The strings slot is strx's for every buffer; the install's slot has
	// an engine for what the install covers and the unsupported gap for
	// the rest.
	cases := map[evidence.FormatInfo]bool{
		{Format: format.PE, Arch: "x86"}:         true,
		{Format: format.PE, Arch: "x86_64"}:      true,
		{Format: FormatShellcode, Arch: "x86"}:   true,
		{Format: format.PE, Arch: "arm64"}:       false,
		{Format: format.PE}:                      false,
		{Format: format.ELF, Arch: "x86_64"}:     true, // an n/a step on a FLOSS 3 install
		{Format: format.ELF, Arch: "arm64"}:      false,
		{Format: format.MachO, Arch: "arm64"}:    false,
		{Format: format.Unknown}:                 false,
		{Format: FormatShellcode, Arch: "arm64"}: false,
	}
	for fi, want := range cases {
		rt, ok := r.Route(SlotStrings, fi)
		if !ok || rt.Engine == nil || rt.Engine.Info().Name != "strx" {
			t.Errorf("%+v: the strings slot routed to %+v, want strx", fi, rt)
		}
		rt, ok = r.Route(FLOSSSlot("floss"), fi)
		switch {
		case !ok:
			t.Errorf("%+v: no route for the install's slot", fi)
		case want && (rt.Engine == nil || rt.Engine.Info().Name != "floss"):
			t.Errorf("%+v: the install's slot routed to %+v, want floss", fi, rt)
		case !want && (rt.Engine != nil || rt.Gap == nil || rt.Gap.Reason != evidence.GapUnsupported):
			t.Errorf("%+v: the install's slot routed to %+v, want the unsupported gap", fi, rt)
		}
	}
	r2, err := Default(rs, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if rt, _ := r2.Route(SlotStrings, evidence.FormatInfo{Format: format.PE, Arch: "x86"}); rt.Engine.Info().Name != "strx" {
		t.Errorf("without FLOSS, PE routed to %v", rt.Engine.Info().Name)
	}
	if _, ok := r2.Route(FLOSSSlot("floss"), evidence.FormatInfo{Format: format.PE, Arch: "x86"}); ok {
		t.Error("without FLOSS there is a FLOSS slot")
	}
}

// FuzzFLOSSEvidence feeds arbitrary FLOSS output through the parser and
// the mapping: no panic, valid keys, in-bounds spans.
func FuzzFLOSSEvidence(f *testing.F) {
	data, planted, text, base := stringsPE(f)
	fn := base + text.Addr
	f.Add([]byte(flossCase{base: base, fn: fn, decodedAt: fn + 1, pc: fn + 2, outside: 1 << 40, langOff: planted[0].Offset, deob: true}.json()))
	f.Add([]byte(`{"strings": {"language_strings": [{"encoding": "UTF-16LE", "offset": -5, "string": "x"}]}}`))
	f.Add([]byte(`{"metadata": {"imagebase": 18446744073709551615}, "strings": {"stack_strings": [{"function": 0, "program_counter": 18446744073709551615, "encoding": "?", "string": "\ud800"}]}}`))
	buf := memBuf(data)
	file, err := parsers.Parse(data)
	if err != nil {
		f.Fatal(err)
	}
	ctx := context.Background()
	static, err := staticStrings(ctx, buf)
	if err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, out []byte) {
		doc, err := ParseFLOSS(out)
		if err != nil {
			return
		}
		for _, fi := range []evidence.FormatInfo{buf.Format, {Format: FormatShellcode, Arch: "x86"}} {
			ev, _ := flossEvidence(buf, file, fi, doc, static)
			for _, e := range ev {
				if _, err := evidence.ParseKey(e.Key); err != nil {
					t.Fatal(err)
				}
				spans := slices.Clone(e.Spans)
				for _, c := range e.Children {
					spans = append(spans, c.Spans...)
				}
				for _, s := range spans {
					if !s.Valid(buf.Size) {
						t.Fatalf("span %+v out of bounds", s)
					}
				}
			}
		}
	})
}

// TestUserStrings: on a .NET PE both strings adapters emit every #US
// entry, however short and whatever its script, as a "us" string at its
// bytes in the heap, keyed as strx keys the wide string (so the two are
// one string), and before strx's own, so the type stays "us".
func TestUserStrings(t *testing.T) {
	data, info := gen.Assembly(gen.DotNetAssembly())
	want := []string{"oeh", "Lpcg", "http://gate.example/x.php", "Привет", "evil\u202etxt.exe"}
	// The user strings are strx's: a FLOSS install sends none of them.
	fl := NewFLOSS(FLOSSOptions{Binary: filepath.Join(t.TempDir(), "no-floss")})
	floss, err := staticOnlyRun(t, fl, data)
	if err != nil {
		t.Fatal(err)
	}
	if len(floss.Evidence) != 0 {
		t.Errorf("a FLOSS that did not run sent %d evidence", len(floss.Evidence))
	}
	for name, ev := range map[string][]evidence.Evidence{"strx": runAll(t, NewStrx(), memBuf(data), "").Evidence} {
		first := map[string]int{}
		for i, e := range ev {
			if _, ok := first[e.Key]; !ok {
				first[e.Key] = i
			}
		}
		for i, s := range want {
			k := evidence.StringValueKey(evidence.EncUTF16LE, s).String()
			j, ok := first[k]
			if !ok {
				t.Errorf("%s: %q missing", name, s)
				continue
			}
			e := ev[j]
			if e.Meta["type"] != StringUS || e.Meta["encoding"] != evidence.EncUTF16LE || e.Value != s ||
				len(e.Spans) != 1 || e.Spans[0].Offset != info.UserStrings[i] || e.Spans[0].Length != int64(2*len([]rune(s))) {
				t.Errorf("%s: %q: %+v", name, s, e)
			}
		}
		// strx finds the long one too, under the same key, after it.
		n := 0
		for _, e := range ev {
			if e.Key == evidence.StringValueKey(evidence.EncUTF16LE, "http://gate.example/x.php").String() {
				n++
			}
		}
		if n != 2 {
			t.Errorf("%s: the URL is emitted %d times, want the user string and strx's", name, n)
		}
	}
	// Not a .NET PE: none.
	plain, _, _, _ := stringsPE(t)
	for _, e := range runAll(t, NewStrx(), memBuf(plain), "").Evidence {
		if e.Meta["type"] == StringUS {
			t.Errorf("user string in a native PE: %+v", e)
		}
	}
}

// TestUserStringsNotSubsumed: strx drops an ASCII-wide piece inside a
// Unicode string, but a #US entry is its own fact: one
// whose text is such a piece is still a "us" string.
func TestUserStringsNotSubsumed(t *testing.T) {
	spec := gen.DotNetAssembly()
	whole, piece := "Файл readme.txt not found", " readme.txt not found"
	spec.UserStrings = []string{whole, piece}
	data, _ := gen.Assembly(spec)
	for _, k := range []string{whole, piece} {
		key := evidence.StringValueKey(evidence.EncUTF16LE, k).String()
		found := false
		for _, e := range runAll(t, NewStrx(), memBuf(data), "").Evidence {
			if e.Key == key && e.Meta["type"] == StringUS {
				found = true
			}
		}
		if !found {
			t.Errorf("#US %q is not a us string", k)
		}
	}
}
