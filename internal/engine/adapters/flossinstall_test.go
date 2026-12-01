package adapters

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"staticbench/internal/engine"
	"staticbench/internal/engine/adapters/flosstest"
	"staticbench/internal/evidence"
	"staticbench/internal/format"
	"staticbench/internal/runlog"
	"staticbench/testdata/gen"
)

// copyFLOSS copies the fake floss to a new path, so a test has two
// installs that are different files.
func copyFLOSS(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(flosstest.Binary(t))
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, b, 0o700); err != nil { //nolint:gosec // an executable the test runs
		t.Fatal(err)
	}
	return p
}

func TestFLOSSDialectPick(t *testing.T) {
	bin := flosstest.Binary(t)
	for _, c := range []struct {
		name               string
		env                map[string]string
		template           bool
		version, dialect   string
		missing            string
		missingHasPrefixOf bool
	}{
		{name: "3.2.0", version: "3.2.0", dialect: FLOSSDialectV3},
		{name: "4 alpha", env: map[string]string{"FAKEFLOSS_DIALECT": "v4"}, version: "4.0.0-alpha.2-0-gabc", dialect: FLOSSDialectV4},
		{name: "4.0.0a2", env: map[string]string{"FAKEFLOSS_VERSION": "4.0.0a2"}, version: "4.0.0a2", dialect: FLOSSDialectV4},
		{name: "fork numbering, v4 help", env: map[string]string{"FAKEFLOSS_DIALECT": "v4", "FAKEFLOSS_VERSION": "0.3.1"}, version: "0.3.1", dialect: FLOSSDialectV4},
		{name: "version fails, v3 help", env: map[string]string{"FAKEFLOSS_VERSION": "fail"}, version: "unknown", dialect: FLOSSDialectV3},
		{name: "version fails, no help", env: map[string]string{"FAKEFLOSS_VERSION": "fail", "FAKEFLOSS_HELP": ""}, version: "unknown", missing: "FLOSS --version failed"},
		{name: "unclear, no help", env: map[string]string{"FAKEFLOSS_VERSION": "0.1", "FAKEFLOSS_HELP": ""}, version: "0.1", missing: "cannot tell"},
		{name: "floss-go", env: map[string]string{"FAKEFLOSS_DIALECT": "go"}, version: "0.0.0-20261123023348-582adfabae5f", dialect: FLOSSDialectGo},
		{name: "flogg", env: map[string]string{"FAKEFLOSS_DIALECT": "go", "FAKEFLOSS_PROG": "flogg"}, version: "0.0.0-20261123023348-582adfabae5f", dialect: FLOSSDialectGo},
		{name: "floss-go, template", env: map[string]string{"FAKEFLOSS_DIALECT": "go"}, template: true, version: "0.0.0-20261123023348-582adfabae5f", dialect: FLOSSDialectGo},
		{name: "unclear, template", env: map[string]string{"FAKEFLOSS_VERSION": "0.1", "FAKEFLOSS_HELP": ""}, template: true, version: "0.1", dialect: FLOSSDialectV4},
	} {
		t.Run(c.name, func(t *testing.T) {
			for k, v := range c.env {
				t.Setenv(k, v)
			}
			p := ProbeFLOSS(context.Background(), bin, c.template)
			if p.Version != c.version || p.Dialect != c.dialect || !strings.HasPrefix(p.Missing, c.missing) || (c.missing == "") != (p.Missing == "") {
				t.Errorf("probe = %+v", p)
			}
			if p.Path != bin {
				t.Errorf("path %q", p.Path)
			}
		})
	}
	// A path that is not there says so: the program may well be installed,
	// somewhere else (a renamed folder). Only a bare name is "not installed".
	gone := filepath.Join(t.TempDir(), "none")
	if p := ProbeFLOSS(context.Background(), gone, false); p.Path != "" || p.Missing != "no program at "+gone || p.Version != "none" {
		t.Errorf("missing path: %+v", p)
	}
	if p := ProbeFLOSS(context.Background(), "no-such-floss-on-path", false); p.Path != "" || p.Missing != "FLOSS not installed" || p.Version != "none" {
		t.Errorf("missing name: %+v", p)
	}
}

// TestFLOSSv4Run runs a FLOSS 4 install end to end: its flags, its JSON
// (static strings with tags, which this branch does not read yet), and
// the stack, tight and decoded strings as children.
func TestFLOSSv4Run(t *testing.T) {
	data, planted, text, base := stringsPE(t)
	path := filepath.Join(t.TempDir(), "s.exe")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	fn := base + text.Addr
	doc := gen.FLOSS4JSON(gen.FLOSS4{ImageBase: base, Function: fn, PC: fn + 4, Decoder: fn, DecodedAt: fn + 0x10, Deob: true,
		Static:  []gen.FLOSS4Static{{String: planted[0].Value, Offset: planted[0].Offset, Tags: []string{"#winapi"}, Section: ".rdata", Structure: "import table"}},
		Stack:   []string{"stack-v4"},
		Tight:   []string{"tight-v4"},
		Decoded: []string{"decoded-v4"}})
	flosstest.Canned(t, string(doc))
	t.Setenv("FAKEFLOSS_DIALECT", "v4")
	fl, argsFile := fakeFLOSS(t, FLOSSOptions{})
	if cfg := fl.Config(); !strings.Contains(cfg, "dialect=v4") || !strings.Contains(cfg, "floss=4.0.0-alpha.2-0-gabc") {
		t.Errorf("config %q", cfg)
	}
	buf := memBuf(data)
	res, err := engine.Run(context.Background(), fl, nil, buf, engine.Hints{Format: buf.Format, Path: path}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Gaps) != 0 {
		t.Errorf("gaps %v", res.Gaps)
	}
	got := byKey(res.Evidence)
	for _, s := range []struct{ text, typ string }{{"stack-v4", StringStack}, {"tight-v4", StringTight}, {"decoded-v4", StringDecoded}} {
		e, ok := got[evidence.StringValueKey(evidence.EncASCII, s.text).String()]
		if !ok || len(e.Children) != 1 || e.Children[0].Value != s.typ {
			t.Errorf("%s: %+v", s.text, e)
		}
	}
	b, err := os.ReadFile(argsFile)
	if err != nil {
		t.Fatal(err)
	}
	args := strings.Split(strings.TrimSpace(string(b)), "\n")
	if !slices.Contains(args, "--string-type") || slices.Contains(args, "--only") {
		t.Errorf("v4 args %q", args)
	}
}

// TestFLOSSGoRun runs a FLOSS-GO install with no args template end to
// end: it is known by its --version, given its own flags (the fake
// refuses FLOSS's), with no -L when large files are on, and its FLOSS 4
// document is read: tags, and the stack string as a child.
func TestFLOSSGoRun(t *testing.T) {
	data, planted, text, base := stringsPE(t)
	path := filepath.Join(t.TempDir(), "s.exe")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	fn := base + text.Addr
	doc := gen.FLOSS4JSON(gen.FLOSS4{ImageBase: base, Function: fn, PC: fn + 4, Decoder: fn, DecodedAt: fn + 0x10, Deob: true,
		Static: []gen.FLOSS4Static{{String: planted[0].Value, Offset: planted[0].Offset, Tags: []string{"#winapi"}, Section: ".rdata"}},
		Stack:  []string{"stack-go"}})
	flosstest.Canned(t, string(doc))
	t.Setenv("FAKEFLOSS_DIALECT", "go")
	fl, argsFile := fakeFLOSS(t, FLOSSOptions{LargeFile: true})
	if cfg := fl.Config(); !strings.Contains(cfg, "dialect=go") || !strings.Contains(cfg, "floss=0.0.0-20261123023348-582adfabae5f,") {
		t.Errorf("config %q", cfg)
	}
	if v, why := fl.Available(); why != "" {
		t.Fatalf("floss-go %s cannot be used: %s", v, why)
	}
	buf := memBuf(data)
	res, err := engine.Run(context.Background(), fl, nil, buf, engine.Hints{Format: buf.Format, Path: path}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Gaps) != 0 {
		t.Errorf("gaps %v", res.Gaps)
	}
	got := byKey(res.Evidence)
	if e, ok := got[evidence.StringValueKey(evidence.EncASCII, "stack-go").String()]; !ok || len(e.Children) != 1 || e.Children[0].Value != StringStack {
		t.Errorf("stack string: %+v", e)
	}
	tagged := false
	for _, e := range res.Evidence {
		for _, c := range e.Children {
			tagged = tagged || c.Meta[MetaTags] == "#winapi"
		}
	}
	if !tagged {
		t.Error("no string carries floss-go's #winapi tag")
	}
	b, err := os.ReadFile(argsFile)
	if err != nil {
		t.Fatal(err)
	}
	args := strings.Split(strings.TrimSpace(string(b)), "\n")
	if !slices.Contains(args, "static,stack,tight,decoded,language") || slices.Contains(args, "-L") {
		t.Errorf("floss-go args %q", args)
	}
}

func TestFLOSSELF(t *testing.T) {
	data := gen.ELF()
	buf := memBuf(data)
	if buf.Format.Format != format.ELF {
		t.Skipf("fixture is %s", buf.Format.Format)
	}
	if !(&FLOSS{}).Info().Cover.Covers(evidence.FormatInfo{Format: format.ELF, Arch: buf.Format.Arch}) && (buf.Format.Arch == "x86" || buf.Format.Arch == "x86_64") {
		t.Fatal("ELF not covered")
	}
	hints := engine.Hints{Format: buf.Format}
	t.Run("v3 has no ELF", func(t *testing.T) {
		fl, args := fakeFLOSS(t, FLOSSOptions{})
		res, err := engine.Run(context.Background(), fl, nil, buf, hints, nil)
		if err != nil {
			t.Fatal(err)
		}
		// It cannot read the file: an n/a step with why, no gap, no strings.
		s, ok := runlog.Find(res.Steps, FLOSSStep("floss"))
		if len(res.Gaps) != 0 || len(res.Evidence) != 0 || !ok || s.State != runlog.NA || s.Why != "FLOSS 3.2.0 has no ELF" {
			t.Errorf("gaps %v, evidence %d, step %+v", res.Gaps, len(res.Evidence), s)
		}
		if _, err := os.Stat(args); err == nil {
			t.Error("FLOSS 3 ran on an ELF")
		}
	})
	t.Run("v4 runs with --format auto", func(t *testing.T) {
		t.Setenv("FAKEFLOSS_DIALECT", "v4")
		flosstest.Canned(t, string(gen.FLOSS4JSON(gen.FLOSS4{Deob: true, Stack: []string{"elf-stack"}})))
		fl, args := fakeFLOSS(t, FLOSSOptions{})
		res, err := engine.Run(context.Background(), fl, nil, buf, hints, nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, ok := byKey(res.Evidence)[evidence.StringValueKey(evidence.EncASCII, "elf-stack").String()]; !ok {
			t.Error("the ELF's stack string is missing")
		}
		b, _ := os.ReadFile(args)
		if !strings.Contains(string(b), "--format\nauto\n--\n") {
			t.Errorf("args %q", b)
		}
	})
}

// TestFLOSSConfigByInstall: the cache key changes with the install, its
// template and -L, and an install changed on disk is probed again.
func TestFLOSSConfigByInstall(t *testing.T) {
	a, b := copyFLOSS(t, "floss-a"), copyFLOSS(t, "floss-b")
	fl := NewFLOSS(FLOSSOptions{Binary: a})
	ca := fl.Config()
	fl.Use(FLOSSOptions{Binary: b})
	cb := fl.Config()
	if ca == cb {
		t.Error("two installs, one cache key")
	}
	fl.Use(FLOSSOptions{Binary: b, Args: []string{"--json", "--", "{path}"}})
	if ct := fl.Config(); ct == cb || !strings.Contains(ct, ",args=") {
		t.Errorf("template: %q", ct)
	}
	fl.Use(FLOSSOptions{Binary: b, LargeFile: true})
	if cl := fl.Config(); cl == cb || !strings.Contains(cl, "large=true") {
		t.Errorf("large file: %q", cl)
	}
	fl.Use(FLOSSOptions{Binary: a})
	if fl.Config() != ca {
		t.Error("back to the first install, another key")
	}
	// An upgrade in place: the same path, a new file.
	t.Setenv("FAKEFLOSS_VERSION", "3.3.0")
	if fl.Config() != ca {
		t.Error("probed again with nothing changed on disk")
	}
	later := time.Now().Add(time.Hour)
	if err := os.Chtimes(a, later, later); err != nil {
		t.Fatal(err)
	}
	if c := fl.Config(); !strings.Contains(c, "floss=3.3.0") {
		t.Errorf("not probed again after a change: %q", c)
	}
	if v, why := fl.Available(); v != "3.3.0" || why != "" {
		t.Errorf("available %q %q", v, why)
	}
	fl.Use(FLOSSOptions{Binary: a, Args: []string{"--in={path}"}})
	if _, why := fl.Available(); !strings.Contains(why, "{path}") {
		t.Errorf("a bad template is usable: %q", why)
	}
}

// TestFLOSSUseRace swaps installs while runs read the one in use (-race).
func TestFLOSSUseRace(t *testing.T) {
	a, b := copyFLOSS(t, "floss-a"), copyFLOSS(t, "floss-b")
	fl := NewFLOSS(FLOSSOptions{Binary: a})
	var wg sync.WaitGroup
	for i := range 4 {
		wg.Add(2)
		go func() {
			defer wg.Done()
			for range 20 {
				_ = fl.Config()
				_ = fl.Probe()
			}
		}()
		go func() {
			defer wg.Done()
			for j := range 20 {
				bin := a
				if (i+j)%2 == 1 {
					bin = b
				}
				fl.Use(FLOSSOptions{Binary: bin, Args: []string{"-j"}, LargeFile: j%3 == 0})
				_ = fl.Options()
			}
		}()
	}
	wg.Wait()
}

// TestFLOSSSlots: strx has the strings slot and each FLOSS install a slot
// of its own after it: the default router
// lists strx first, and a FLOSSSet adds, keeps and removes the installs'
// slots as Settings switches them, telling two installs of one name apart.
func TestFLOSSSlots(t *testing.T) {
	pe := evidence.FormatInfo{Format: format.PE, Arch: "x86_64"}
	slots := func(r *engine.Router) []string {
		var out []string
		for _, rt := range r.Plan(pe) {
			if StringSlot(rt.Slot) {
				out = append(out, rt.Slot)
			}
		}
		return out
	}
	fl := NewFLOSS(FLOSSOptions{Name: "Flogg 1", Binary: "no-such-flogg"})
	if fl.Source() != "flogg-1" || fl.Info().Slot != "floss.flogg-1" {
		t.Fatalf("source %q, slot %q", fl.Source(), fl.Info().Slot)
	}
	r, err := DefaultRouter(FeatureOptions{}, NewRules(nil), nil, fl)
	if err != nil {
		t.Fatal(err)
	}
	if got := slots(r); !slices.Equal(got, []string{SlotStrings, "floss.flogg-1"}) {
		t.Fatalf("default router: %v", got)
	}
	if rt, _ := r.Route(SlotStrings, pe); rt.Engine == nil || rt.Engine.Info().Name != "strx" {
		t.Errorf("the strings slot is not strx's: %+v", rt)
	}
	if rt, _ := r.Route("floss.flogg-1", pe); rt.Engine != engine.Engine(fl) {
		t.Errorf("the install's slot: %+v", rt)
	}
	// Use keeps the name: it is the slot.
	fl.Use(FLOSSOptions{Name: "other", Binary: "x"})
	if fl.Source() != "flogg-1" || fl.Options().Binary != "x" {
		t.Errorf("after Use: %+v", fl.Options())
	}

	r, err = DefaultRouter(FeatureOptions{}, NewRules(nil), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	set := NewFLOSSSet(FLOSSOptions{Binary: "no-floss-a"}, FLOSSOptions{Name: "go", Binary: "no-floss-b"})
	if err := set.Bind(r); err != nil {
		t.Fatal(err)
	}
	if got := slots(r); !slices.Equal(got, []string{SlotStrings, "floss.floss", "floss.go"}) {
		t.Fatalf("bound: %v", got)
	}
	kept := set.Installs()[1]
	// floss off, go kept with a new timeout, two more of one name.
	set.Use([]FLOSSOptions{{Name: "go", Binary: "no-floss-b", Timeout: time.Minute}, {Name: "dup", Binary: "a"}, {Name: "dup", Binary: "b"}})
	if got := slots(r); !slices.Equal(got, []string{SlotStrings, "floss.go", "floss.dup", "floss.dup-2"}) {
		t.Fatalf("after Use: %v", got)
	}
	ins := set.Installs()
	if len(ins) != 3 || ins[0] != kept || ins[0].Options().Timeout != time.Minute || ins[2].Source() != "dup-2" || ins[2].Options().Binary != "b" {
		t.Errorf("installs after Use: %d, kept %v", len(ins), ins[0] == kept)
	}
	if set.Timeout() != DefaultFLOSSTimeout {
		t.Errorf("longest timeout %s", set.Timeout())
	}
	set.Use(nil)
	if got := slots(r); !slices.Equal(got, []string{SlotStrings}) || len(set.Installs()) != 0 || set.Timeout() != 0 {
		t.Errorf("every install off: %v", got)
	}
}

// TestFLOSSSource: an install's name as a source and a slot name.
func TestFLOSSSource(t *testing.T) {
	for in, want := range map[string]string{
		"": "floss", "floss": "floss", "FLOSS-GO": "floss-go", "My Flogg (v2)": "my-flogg--v2", "a.b": "a-b", "...": "floss",
		"strx": "floss-strx", "stackstr": "floss-stackstr", "xorscan": "floss-xorscan", "all": "floss-all", "only": "floss-only",
		strings.Repeat("x", 40): strings.Repeat("x", 32),
	} {
		got := FLOSSSource(in)
		if got != want {
			t.Errorf("FLOSSSource(%q) = %q, want %q", in, got, want)
		}
		if strings.Contains(got, ".") || got != FLOSSSource(got) && !slices.Contains(flossReserved, strings.TrimPrefix(got, "floss-")) {
			t.Errorf("FLOSSSource(%q) = %q is not a fixed point", in, got)
		}
		if src, ok := FLOSSSlotSource(FLOSSSlot(got)); !ok || src != got {
			t.Errorf("slot of %q reads back %q", got, src)
		}
		if src, ok := FLOSSStepSource(FLOSSStep(got) + ".static"); !ok || src != got {
			t.Errorf("step of %q reads back %q", got, src)
		}
	}
	if _, ok := FLOSSSlotSource(SlotStrings); ok || !StringSlot(SlotStrings) || !StringSlot("floss.x") || StringSlot(SlotYara) {
		t.Error("StringSlot or FLOSSSlotSource is wrong about a slot")
	}
	if _, ok := FLOSSStepSource(StepFLOSS); ok {
		t.Error("the no-install step has an install")
	}
}

// TestFLOSSCoverByInstall: what an install's slot covers is the
// install's. flogg (the go dialect) is routed every buffer and run on it;
// upstream FLOSS keeps x86 PE, ELF and shellcode, and its slot has no
// engine for the rest (strx has the strings slot either way).
// An upstream FLOSS handed a buffer before it was probed does not run on
// it and says why.
func TestFLOSSCoverByInstall(t *testing.T) {
	others := []evidence.FormatInfo{
		{Format: format.ELF, Arch: "ppc", Bits: 32, Endian: "be"},
		{Format: format.ELF, Arch: "arm64"},
		{Format: "macho", Arch: "arm64"},
		{Format: "unknown"},
	}
	route := func(t *testing.T, fl *FLOSS, fi evidence.FormatInfo) string {
		t.Helper()
		r := engine.NewRouter()
		if err := r.Register(fl); err != nil {
			t.Fatal(err)
		}
		if err := r.Register(NewStrx()); err != nil {
			t.Fatal(err)
		}
		// strx has the strings slot whatever the install covers.
		if rt, ok := r.Route(SlotStrings, fi); !ok || rt.Engine == nil || rt.Engine.Info().Name != "strx" {
			t.Fatalf("the strings slot for %v: %+v", fi, rt)
		}
		rt, ok := r.Route(FLOSSSlot(fl.Source()), fi)
		if !ok {
			t.Fatalf("no route for %v", fi)
		}
		if rt.Engine == nil {
			if rt.Gap == nil || rt.Gap.Reason != evidence.GapUnsupported {
				t.Fatalf("%v: no engine and gap %+v", fi, rt.Gap)
			}
			return "none"
		}
		return rt.Engine.Info().Name
	}
	buf := memBuf([]byte("not a program: plain text\x00"))
	ppc := engine.Hints{Format: others[0]}

	t.Run("flogg takes every buffer", func(t *testing.T) {
		t.Setenv("FAKEFLOSS_DIALECT", "go")
		flosstest.Canned(t, string(gen.FLOSS4JSON(gen.FLOSS4{Deob: true, Stack: []string{"ppc-stack"}})))
		fl, args := fakeFLOSS(t, FLOSSOptions{})
		fl.Probe()
		for _, fi := range append(others, evidence.FormatInfo{Format: format.PE, Arch: "x86"}) {
			if got := route(t, fl, fi); got != "floss" {
				t.Errorf("%s goes to %s", engine.Describe(fi), got)
			}
		}
		res, err := engine.Run(context.Background(), fl, nil, buf, ppc, nil)
		if err != nil {
			t.Fatal(err)
		}
		if len(res.Gaps) != 0 {
			t.Errorf("gaps %v", res.Gaps)
		}
		if _, ok := byKey(res.Evidence)[evidence.StringValueKey(evidence.EncASCII, "ppc-stack").String()]; !ok {
			t.Error("flogg's stack string is missing")
		}
		if b, _ := os.ReadFile(args); !strings.Contains(string(b), "-format\nauto\n--\n") {
			t.Errorf("args %q", b)
		}
	})
	t.Run("upstream FLOSS keeps x86", func(t *testing.T) {
		fl, args := fakeFLOSS(t, FLOSSOptions{})
		// Not probed yet: it is handed the buffer, and does not run.
		if got := route(t, fl, others[0]); got != "floss" {
			t.Errorf("before the probe a PPC ELF goes to %s", got)
		}
		res, err := engine.Run(context.Background(), fl, nil, buf, ppc, nil)
		if err != nil {
			t.Fatal(err)
		}
		// Its answer is the router's own once it is probed: the slot's
		// unsupported gap, no step and no evidence, so the ledger says
		// the same of the file whichever came first.
		if len(res.Gaps) != 1 || res.Gaps[0].Reason != evidence.GapUnsupported || res.Gaps[0].Engine != FLOSSSlot("floss") ||
			res.Gaps[0].Detail != "PPC ELF" || len(res.Evidence) != 0 || len(res.Steps) != 0 {
			t.Errorf("gaps %v, evidence %d, steps %+v", res.Gaps, len(res.Evidence), res.Steps)
		}
		if _, err := os.Stat(args); err == nil {
			t.Error("FLOSS 3 ran on a PPC ELF")
		}
		// Probed (the run did): the router gives its slot no engine for them.
		for _, fi := range others {
			if got := route(t, fl, fi); got != "none" {
				t.Errorf("%s goes to %s", engine.Describe(fi), got)
			}
		}
		if got := route(t, fl, evidence.FormatInfo{Format: format.PE, Arch: "x86"}); got != "floss" {
			t.Errorf("an x86 PE goes to %s", got)
		}
	})
	t.Run("switching installs switches the coverage", func(t *testing.T) {
		v3 := copyFLOSS(t, "floss-v3")
		fl := NewFLOSS(FLOSSOptions{Binary: v3})
		fl.Probe()
		if got := route(t, fl, others[0]); got != "none" {
			t.Fatalf("FLOSS 3: a PPC ELF goes to %s", got)
		}
		t.Setenv("FAKEFLOSS_DIALECT", "go")
		fl.Use(FLOSSOptions{Binary: copyFLOSS(t, "flogg")})
		fl.Probe()
		if got := route(t, fl, others[0]); got != "floss" {
			t.Errorf("flogg: a PPC ELF goes to %s", got)
		}
	})
}

// TestFLOSSOptional: floss on PATH beside a named install is optional. A
// program that is not there is then no gap and an n/a step; alone, it is
// the partial step and the gap it always was.
func TestFLOSSOptional(t *testing.T) {
	data, _, _, _ := stringsPE(t)
	buf := memBuf(data)
	for _, optional := range []bool{false, true} {
		fl := NewFLOSS(FLOSSOptions{Binary: "sb-no-such-floss", Optional: optional})
		res, err := engine.Run(context.Background(), fl, nil, buf, engine.Hints{Format: buf.Format}, nil)
		if err != nil {
			t.Fatal(err)
		}
		st, ok := runlog.Find(res.Steps, FLOSSStep("floss"))
		if !ok || len(res.Evidence) != 0 {
			t.Fatalf("optional %v: steps %+v, %d evidence", optional, res.Steps, len(res.Evidence))
		}
		switch {
		case optional && (st.State != runlog.NA || len(res.Gaps) != 0 || st.Why != FLOSSNotInstalled):
			t.Errorf("optional and missing: %s %q, gaps %v", st.State, st.Why, res.Gaps)
		case !optional && (st.State != runlog.Partial || len(res.Gaps) != 1 || res.Gaps[0].Detail != "not run: FLOSS not installed"):
			t.Errorf("missing: %s %q, gaps %v", st.State, st.Why, res.Gaps)
		}
	}
}
