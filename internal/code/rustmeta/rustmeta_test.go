package rustmeta

import (
	"context"
	"testing"

	"staticbench/internal/code/funcmap"
	"staticbench/internal/code/xref"
	"staticbench/internal/parsers"
	"staticbench/testdata/gen"
)

func TestPathCrate(t *testing.T) {
	cases := map[string]string{
		"/rustc/58cf8f9c35b355199727627d07ae34a4e2846d67/library/core/src/panicking.rs":             "core",
		"/rustc/58cf8f9c35b355199727627d07ae34a4e2846d67/library/std/src/../../backtrace/src/x.rs":  "std",
		"/home/u/.cargo/registry/src/index.crates.io-1949cf8c6b5b557f/tokio-1.45.0/src/lib.rs":      "tokio",
		"/home/u/.cargo/registry/src/github.com-1ecc6299db9ec823/tokio-util-0.7.1/src/codec.rs":     "tokio_util",
		`C:\Users\dev\.cargo\registry\src\index.crates.io-6f17d22bba15001f\serde-1.0.200\src\de.rs`: "serde",
		"/home/u/.cargo/git/checkouts/my-dep-1a2b3c4d5e6f7a8b/abc1234/src/lib.rs":                   "my_dep",
		"/build/vendor/hyper-0.14.2/src/client.rs":                                                  "hyper",
		"/home/dev/sbhello/src/main.rs":                                                             "sbhello",
		"src/main.rs":                                                                               "local",
		"main.rs":                                                                                   "local",
		"/etc/passwd":                                                                               "",
		"/usr/src/thing.c":                                                                          "",
		"/abs/no/source/dir.rs":                                                                     "",
	}
	for in, want := range cases {
		if got := PathCrate(in); got != want {
			t.Errorf("PathCrate(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestSymbolCrate(t *testing.T) {
	cases := map[string]string{
		"_ZN5tokio7runtime4park17h0123456789abcdefE":         "tokio",
		"__ZN4core3fmt5write17h0123456789abcdefE":            "core",
		"_ZN10serde_json2de17h0123456789abcdefE.llvm.123456": "serde_json",
		"_ZN5tokio7runtime4parkE":                            "", // no hash: C++
		"_ZN3foo3barEv":                                      "",
		"_RNvCs1234_7mycrate3foo":                            "mycrate",
		"_RNvNtCs3bJEMBXHbwl_4core3fmt5write":                "core",
		"__RINvNtCs3bJEMBXHbwl_4core3ptr9drop_glueINtNtCs8Hh7wWMBHrQ_5alloc3vec3VecNtNtBG_6string6StringEECsg11J4KvFuHP_4main": "core",
		"__RNvCs5fGHjzWXRav_7___rustc10rust_panic":                          "__rustc",
		"__RNCINvNtCsdnanKjkF2cC_3std2rt10lang_startuE0Csg11J4KvFuHP_4main": "std",
		"_RNvMs_NtCs1_5tokio4taskNtB4_4Task3run":                            "tokio",
		"main":                                                              "",
		"_Rfoo":                                                             "",
		"_RB_":                                                              "", // a back reference to itself
	}
	for in, want := range cases {
		if got := SymbolCrate(in); got != want {
			t.Errorf("SymbolCrate(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestCommit(t *testing.T) {
	if c := Commit([]byte("x/rustc/" + gen.RustCommit + "/library/core")); c != gen.RustCommit {
		t.Errorf("commit %q", c)
	}
	if c := Commit([]byte("/rustc/notahash/library/rustc/" + gen.RustCommit)); c != gen.RustCommit {
		t.Errorf("commit at end %q", c)
	}
	if c := Commit([]byte("/rustc/" + gen.RustCommit[:39] + "/")); c != "" {
		t.Errorf("short hash %q", c)
	}
}

// TestLabelFixtures is the Rust labels end to end: a stripped Rust
// ELF PIE (path pointers through RELA) and PE, through the real function
// map and xref scan, label each function with the crate its panic
// locations name.
func TestLabelFixtures(t *testing.T) {
	for name, mk := range map[string]func(...gen.Option) ([]byte, gen.RustInfo){"elf": gen.RustELF, "pe": gen.RustPE, "elf-arm64": gen.RustELFARM64} {
		t.Run(name, func(t *testing.T) {
			data, in := mk()
			f, err := parsers.Parse(data)
			if err != nil {
				t.Fatal(err)
			}
			m, err := funcmap.Build(context.Background(), data, f)
			if err != nil {
				t.Fatal(err)
			}
			x, err := xref.Scan(data, f, m)
			if err != nil {
				t.Fatal(err)
			}
			r := Label(data, f, m, x)
			if r == nil {
				t.Fatal("not Rust")
			}
			if r.Info.Commit != gen.RustCommit {
				t.Errorf("commit %q", r.Info.Commit)
			}
			if len(r.Locations) != 5 {
				t.Fatalf("%d locations: %+v", len(r.Locations), r.Locations)
			}
			for k, va := range in.Locs {
				found := false
				for _, l := range r.Locations {
					if l.VA == va {
						found = true
						if l.Relocated != (name != "pe") {
							t.Errorf("%s: relocated %v", k, l.Relocated)
						}
					}
				}
				if !found {
					t.Errorf("location %s at %#x not found", k, va)
				}
			}
			for i, want := range gen.RustFuncs {
				if got := r.Crates[in.Funcs[i]]; got != want {
					t.Errorf("func %d at %#x: crate %q, want %q", i, in.Funcs[i], got, want)
				}
			}
			if r.Info.FromPanics != 4 || r.Info.Crates["tokio"] != 1 {
				t.Errorf("info %+v", r.Info)
			}

			lm := m.WithCrates(r.Crates, r.Info)
			fn, ok := lm.FuncAt(in.Funcs[0])
			if !ok || fn.Crate != "tokio" || fn.Label() != "tokio::entry" {
				t.Errorf("labelled func %+v %q", fn, fn.Label())
			}
			if old, _ := m.FuncAt(in.Funcs[0]); old.Crate != "" {
				t.Error("WithCrates changed the model it copied")
			}
			if lm.Rust == nil || lm.Summary() == m.Summary() {
				t.Errorf("summary %q", lm.Summary())
			}
		})
	}
}

// TestLabelSymbols: a function named by a Rust-mangled symbol takes the
// symbol's crate, ahead of its panic locations.
func TestLabelSymbols(t *testing.T) {
	data, in := gen.RustELF(gen.Symbols("_ZN8symcrate4main17h0123456789abcdefE"))
	f, err := parsers.Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	m, _ := funcmap.Build(context.Background(), data, f)
	x, _ := xref.Scan(data, f, m)
	r := Label(data, f, m, x)
	if r.Crates[in.Funcs[0]] != "symcrate" || r.Info.FromSymbols != 1 {
		t.Errorf("crate %q, info %+v", r.Crates[in.Funcs[0]], r.Info)
	}
}

func TestNotRust(t *testing.T) {
	data := gen.ELF(gen.ELF64, gen.Section(".text", gen.Code(256, 1)))
	f, _ := parsers.Parse(data)
	if r := Label(data, f, nil, nil); r != nil {
		t.Errorf("labelled a non-Rust file: %+v", r)
	}
	if Label(nil, nil, nil, nil) != nil {
		t.Error("nil file")
	}
}

func TestPick(t *testing.T) {
	cases := []struct {
		v    map[string]int
		want string
	}{
		{map[string]int{"core": 5, "tokio": 1}, "tokio"},
		{map[string]int{"core": 1, "std": 3}, "std"},
		{map[string]int{"b": 2, "a": 2}, "a"},
		{map[string]int{"hyper": 1, "tokio": 2, "alloc": 9}, "tokio"},
	}
	for _, c := range cases {
		if got := pick(c.v); got != c.want {
			t.Errorf("pick(%v) = %q, want %q", c.v, got, c.want)
		}
	}
}

// FuzzLabel parses arbitrary bytes, builds the map and xrefs, and labels
// crates: no panic, and every label is a function start with a valid
// crate identifier.
func FuzzLabel(f *testing.F) {
	e, _ := gen.RustELF()
	p, _ := gen.RustPE()
	a, _ := gen.RustELFARM64()
	f.Add(e)
	f.Add(p)
	f.Add(a)
	f.Add([]byte("/rustc/" + gen.RustCommit + "/library/core/src/lib.rs"))
	f.Fuzz(func(t *testing.T, data []byte) {
		file, _ := parsers.Parse(data)
		if file == nil || file.Slices != nil {
			return
		}
		m, err := funcmap.Build(context.Background(), data, file)
		if err != nil {
			m = nil
		}
		var x *xref.Index
		if m != nil {
			x, _ = xref.Scan(data, file, m)
		}
		r := Label(data, file, m, x)
		if r == nil {
			return
		}
		for start, c := range r.Crates {
			if ident(c) != c || c == "" {
				t.Fatalf("crate %q", c)
			}
			if fn, ok := m.FuncAt(start); !ok || fn.Start != start {
				t.Fatalf("crate on %#x, not a function start", start)
			}
		}
		_ = m.WithCrates(r.Crates, r.Info).Summary()
	})
}

// FuzzSymbolCrate: no panic on any name, and a crate is an identifier.
func FuzzSymbolCrate(f *testing.F) {
	for _, s := range []string{"_ZN5tokio4main17h0123456789abcdefE", "__RNvCs5fGHjzWXRav_7___rustc10rust_panic", "_RINvB0_E", "_RNvMs_NtCs1_5tokio4taskNtB4_4Task3run"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		if c := SymbolCrate(s); c != "" && ident(c) != c {
			t.Fatalf("crate %q from %q", c, s)
		}
		if c := PathCrate(s); c != "" && ident(c) != c {
			t.Fatalf("crate %q from path %q", c, s)
		}
	})
}
