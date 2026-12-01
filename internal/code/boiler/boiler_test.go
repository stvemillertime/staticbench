package boiler

import (
	"context"
	"strings"
	"testing"

	"staticbench/internal/code"
	"staticbench/internal/code/funcmap"
	"staticbench/internal/code/rustmeta"
	"staticbench/internal/code/xref"
	"staticbench/internal/parsers"
	"staticbench/testdata/gen"
)

func TestGoGroup(t *testing.T) {
	for name, want := range map[string]Group{
		"runtime.mallocgc":                          GoRuntime,
		"internal/abi.(*Type).Kind":                 GoRuntime,
		"sync.(*Mutex).Lock":                        GoRuntime,
		"crypto/aes.(*aesCipher).Encrypt":           GoRuntime,
		"vendor/golang.org/x/net/dns/dnsmessage.F":  GoRuntime,
		"type:.eq.[2]interface {}":                  GoRuntime,
		"_rt0_amd64_windows":                        GoRuntime,
		"github.com/spf13/cobra.(*Command).Execute": GoLib,
		"golang.org/x/sys/windows.LoadDLL":          GoLib,
		"main.main":                                 None,
		"main.(*beacon).run.func1":                  None,
		"noDot":                                     None,
	} {
		if got := goGroup(name); got != want {
			t.Errorf("goGroup(%q) = %s, want %s", name, got, want)
		}
	}
}

func TestCRTNames(t *testing.T) {
	for _, n := range []string{"mainCRTStartup", "__scrt_common_main_seh", "_start", "__libc_csu_init", "___security_init_cookie", "__x86.get_pc_thunk.bx"} {
		if !crtName(n) {
			t.Errorf("%s not CRT", n)
		}
	}
	for _, n := range []string{"main", "WinMain", "DllMain", "start_beacon", ""} {
		if crtName(n) {
			t.Errorf("%s is CRT", n)
		}
	}
}

// A stripped MSVC-style entry stub: the entry and the cookie it calls are
// CRT, main (its jmp target) is not.
func TestStub(t *testing.T) {
	data, in := gen.DetectPE()
	f, err := parsers.Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	m, err := funcmap.Build(context.Background(), data, f)
	if err != nil {
		t.Fatal(err)
	}
	r := Classify(data, f, m, nil)
	if r.Of(in.Entry) != CRT || r.Of(in.Cookie) != CRT || r.Of(in.Main) != None || r.Stubs != 2 {
		t.Fatalf("entry %s cookie %s main %s stubs %d", r.Of(in.Entry), r.Of(in.Cookie), r.Of(in.Main), r.Stubs)
	}
	if len(r.Info) != 1 || r.Info[0].Funcs != 2 || len(r.Info[0].Ranges) != 1 || r.Info[0].Ranges[0] != (code.Chunk{Start: in.Entry, End: in.Cookie + 0x10}) {
		t.Errorf("info %+v", r.Info)
	}
	if !strings.Contains(r.Summary(), "C runtime 2") {
		t.Errorf("summary %q", r.Summary())
	}
}

func TestGoBinary(t *testing.T) {
	spec := gen.GoSpec{Version: gen.Go120, Section: ".rdata", Funcs: []gen.GoFunc{
		{Name: "_rt0_amd64_windows", Off: 0, Size: 0x10},
		{Name: "runtime.main", Off: 0x20, Size: 0x40},
		{Off: 0x60, Size: 0x10, Name: "runtime.goexit"},
		{Name: "github.com/x/y.Do", Off: 0x80, Size: 0x20},
		{Name: "main.main", Off: 0xa0, Size: 0x30},
	}}
	data, in := gen.GoBinary(gen.PE, spec, gen.PE64)
	f, err := parsers.Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	m, _ := funcmap.Build(context.Background(), data, f)
	r := Classify(data, f, m, nil)
	want := map[uint64]Group{in.TextVA: GoRuntime, in.TextVA + 0x20: GoRuntime, in.TextVA + 0x60: GoRuntime, in.TextVA + 0x80: GoLib, in.TextVA + 0xa0: None}
	for va, g := range want {
		if got := r.Of(va); got != g {
			t.Errorf("%#x: %s, want %s", va, got, g)
		}
	}
	if len(r.Info) != 2 || r.Info[0].Group != GoRuntime || r.Info[0].Funcs != 3 || len(r.Info[0].Ranges) != 1 {
		t.Errorf("info %+v", r.Info)
	}
}

func TestRustCrates(t *testing.T) {
	data, _ := gen.RustELF()
	f, err := parsers.Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	m, _ := funcmap.Build(context.Background(), data, f)
	x, _ := xref.Scan(data, f, m)
	lr := rustmeta.Label(data, f, m, x)
	m = m.WithCrates(lr.Crates, lr.Info)
	r := Classify(data, f, m, lr.Deps())
	for _, fn := range m.Funcs {
		want := None
		switch fn.Crate {
		case "core":
			want = RustStd
		case "tokio", "serde_json":
			want = RustLib
		}
		if got := r.Of(fn.Start); got != want {
			t.Errorf("%s (crate %q): %s, want %s", fn.Label(), fn.Crate, got, want)
		}
	}
}

func TestFill(t *testing.T) {
	m := &code.Model{Go: &code.GoInfo{}, Funcs: []code.Func{
		{Start: 0x10, End: 0x20, Name: "runtime.a"}, {Start: 0x20, End: 0x30}, {Start: 0x30, End: 0x40, Name: "runtime.b"},
		{Start: 0x40, End: 0x50}, {Start: 0x50, End: 0x60, Name: "main.main"},
	}}
	m.Index()
	r := Classify(nil, nil, m, nil)
	if r.Of(0x20) != GoRuntime || r.Of(0x40) != None || r.Len() != 3 {
		t.Errorf("fill: %s %s (%d)", r.Of(0x20), r.Of(0x40), r.Len())
	}
	if len(r.Info) != 1 || len(r.Info[0].Ranges) != 1 || r.Info[0].Ranges[0] != (code.Chunk{Start: 0x10, End: 0x40}) {
		t.Errorf("ranges %+v", r.Info)
	}
	if Classify(nil, nil, nil, nil).Len() != 0 {
		t.Error("nil model")
	}
}
