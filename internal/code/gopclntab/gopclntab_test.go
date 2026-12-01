package gopclntab

import (
	"debug/gosym"
	"encoding/binary"
	"errors"
	"fmt"
	"testing"

	"staticbench/testdata/gen"
)

var fixtureFuncs = []gen.GoFunc{
	{Name: "go:buildid", Off: 0, Size: 0x20},
	{Name: "internal/abi.(*Type).Kind", Off: 0x20, Size: 0x30},
	{Name: "runtime.main", Off: 0x60, Size: 0x100},
	{Name: "main.main", Off: 0x180, Size: 0x48},
	{Name: "github.com/x/y.(*Conn).Write[...]", Off: 0x1d0, Size: 0x40},
	{Name: "_rt0_amd64_linux", Off: 0x220, Size: 0x10},
}

const textVA = 0x401000

var versions = []gen.GoVersion{gen.Go12, gen.Go116, gen.Go118, gen.Go120}

var verNames = map[gen.GoVersion]string{gen.Go12: "go1.2", gen.Go116: "go1.16", gen.Go118: "go1.18", gen.Go120: "go1.20"}

func wantFuncs(t *testing.T, got []Func, base uint64, want []gen.GoFunc) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("%d functions, want %d: %+v", len(got), len(want), got)
	}
	for i, w := range want {
		end := base + uint64(w.Off+w.Size)
		if i+1 < len(want) {
			end = base + uint64(want[i+1].Off) // a functab range runs to the next entry
		}
		g := got[i]
		if g.Entry != base+uint64(w.Off) || g.End != end || g.Name != w.Name {
			t.Errorf("func %d: %#x-%#x %q, want %#x-%#x %q", i, g.Entry, g.End, g.Name, base+uint64(w.Off), end, w.Name)
		}
	}
}

// TestParseLayouts reads every layout in both byte orders and pointer
// sizes, and cross-checks each against debug/gosym, the standard
// library's reader of the same tables.
func TestParseLayouts(t *testing.T) {
	for _, v := range versions {
		for _, ptr := range []int{4, 8} {
			for _, order := range []binary.ByteOrder{binary.LittleEndian, binary.BigEndian} {
				t.Run(fmt.Sprintf("%d/%d/%s", v, ptr, order), func(t *testing.T) {
					data := gen.Pclntab(gen.GoTable{Version: v, PtrSize: ptr, Order: order, TextVA: textVA, Funcs: fixtureFuncs})
					tab, err := Parse(data, Options{})
					if err != nil {
						t.Fatal(err)
					}
					if tab.PtrSize != ptr || tab.Order != order || tab.Version.String() != verNames[v] {
						t.Errorf("header: %s ptr %d %s", tab.Version, tab.PtrSize, tab.Order)
					}
					if len(tab.Anomalies) > 0 {
						t.Errorf("anomalies: %+v", tab.Anomalies)
					}
					wantFuncs(t, tab.Funcs, textVA, fixtureFuncs)

					st, err := gosym.NewTable(nil, gosym.NewLineTable(data, textVA))
					if err != nil {
						t.Fatalf("gosym: %v", err)
					}
					if len(st.Funcs) != len(tab.Funcs) {
						t.Fatalf("gosym has %d functions, we have %d", len(st.Funcs), len(tab.Funcs))
					}
					for i, f := range st.Funcs {
						g := tab.Funcs[i]
						if f.Entry != g.Entry || f.End != g.End || f.Name != g.Name {
							t.Errorf("func %d: gosym %#x-%#x %q, we %#x-%#x %q", i, f.Entry, f.End, f.Name, g.Entry, g.End, g.Name)
						}
					}
				})
			}
		}
	}
}

func TestParseRejects(t *testing.T) {
	good := gen.Pclntab(gen.GoTable{Version: gen.Go120, PtrSize: 8, TextVA: textVA, Funcs: fixtureFuncs})
	cases := map[string]func([]byte) []byte{
		"short":      func(b []byte) []byte { return b[:12] },
		"magic":      func(b []byte) []byte { b[0] = 0xf5; return b },
		"pad":        func(b []byte) []byte { b[4] = 1; return b },
		"quantum":    func(b []byte) []byte { b[6] = 3; return b },
		"ptrsize":    func(b []byte) []byte { b[7] = 2; return b },
		"no funcs":   func(b []byte) []byte { binary.LittleEndian.PutUint64(b[8:], 0); return b },
		"huge nfunc": func(b []byte) []byte { binary.LittleEndian.PutUint64(b[8:], 1<<40); return b },
		"pcln past":  func(b []byte) []byte { binary.LittleEndian.PutUint64(b[8+7*8:], uint64(len(b))); return b },
		"names past": func(b []byte) []byte { binary.LittleEndian.PutUint64(b[8+3*8:], 1<<62); return b },
		"truncated":  func(b []byte) []byte { return b[:len(b)-40] },
		"bad _func":  func(b []byte) []byte { return corruptFunc(b, 0) },
		"descending": swapEntries,
	}
	for name, mut := range cases {
		t.Run(name, func(t *testing.T) {
			data := mut(append([]byte(nil), good...))
			tab, err := Parse(data, Options{})
			if err == nil {
				t.Fatalf("accepted: %d funcs, %+v", len(tab.Funcs), tab.Anomalies)
			}
			if !errors.Is(err, ErrNotPclntab) && !errors.Is(err, ErrBadFunctab) {
				t.Errorf("error %v", err)
			}
		})
	}
}

// go1.20 layout offsets for an 8-byte table built from fixtureFuncs.
func pclnOff(b []byte) int { return int(binary.LittleEndian.Uint64(b[8+7*8:])) }

func corruptFunc(b []byte, i int) []byte {
	pc := pclnOff(b)
	fo := int(binary.LittleEndian.Uint32(b[pc+(2*i+1)*4:]))
	binary.LittleEndian.PutUint32(b[pc+fo:], 0xdead)
	return b
}

func swapEntries(b []byte) []byte {
	pc := pclnOff(b)
	e0, e1 := b[pc:pc+8], b[pc+8:pc+16]
	t := append([]byte(nil), e0...)
	copy(e0, e1)
	copy(e1, t)
	return b
}

// TestParseAnomalies: an entry past the checked prefix that does not
// check out is skipped as an anomaly, not a failure.
func TestParseAnomalies(t *testing.T) {
	good := gen.Pclntab(gen.GoTable{Version: gen.Go120, PtrSize: 8, TextVA: textVA, Funcs: fixtureFuncs})
	data := corruptFunc(append([]byte(nil), good...), 3)
	tab, err := Parse(data, Options{Check: 2})
	if err != nil {
		t.Fatal(err)
	}
	if len(tab.Funcs) != len(fixtureFuncs)-1 {
		t.Errorf("%d functions, want %d", len(tab.Funcs), len(fixtureFuncs)-1)
	}
	if len(tab.Anomalies) != 1 || tab.Anomalies[0].Code != "pclntab-func-entry-mismatch" {
		t.Errorf("anomalies %+v", tab.Anomalies)
	}

	// A name offset out of the table: the function is kept, unnamed.
	data = append([]byte(nil), good...)
	pc := pclnOff(data)
	fo := int(binary.LittleEndian.Uint32(data[pc+(2*2+1)*4:]))
	binary.LittleEndian.PutUint32(data[pc+fo+4:], 0x7fffffff)
	tab, err = Parse(data, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if tab.Funcs[2].Name != "" || len(tab.Anomalies) != 1 || tab.Anomalies[0].Code != "pclntab-name-out-of-table" {
		t.Errorf("func 2 %q, anomalies %+v", tab.Funcs[2].Name, tab.Anomalies)
	}
}

// TestParseTextStart: a Go 1.18+ header whose runtime.text is 0 (as the
// toolchain writes it) takes the caller's text start quietly, or the
// entry point's _rt0 function when there is none; a non-zero header value
// that is not code (an unrelocated PIE) is replaced, as an anomaly.
func TestParseTextStart(t *testing.T) {
	zero := uint64(0)
	data := gen.Pclntab(gen.GoTable{Version: gen.Go118, PtrSize: 8, TextVA: textVA, HeaderText: &zero, Funcs: fixtureFuncs})
	usable := func(va uint64) bool { return va >= textVA && va < textVA+0x1000 }

	tab, err := Parse(data, Options{TextStart: textVA, Usable: usable})
	if err != nil {
		t.Fatal(err)
	}
	wantFuncs(t, tab.Funcs, textVA, fixtureFuncs)
	if tab.TextStart != textVA || tab.HeaderText != 0 || len(tab.Anomalies) != 0 {
		t.Errorf("text %#x header %#x anomalies %+v", tab.TextStart, tab.HeaderText, tab.Anomalies)
	}

	link := uint64(0x1000)
	moved := gen.Pclntab(gen.GoTable{Version: gen.Go120, PtrSize: 8, TextVA: textVA, HeaderText: &link, Funcs: fixtureFuncs})
	tab, err = Parse(moved, Options{TextStart: textVA, Usable: usable})
	if err != nil {
		t.Fatal(err)
	}
	wantFuncs(t, tab.Funcs, textVA, fixtureFuncs)
	if len(tab.Anomalies) != 1 || tab.Anomalies[0].Code != "pclntab-text-start-unrelocated" {
		t.Errorf("anomalies %+v", tab.Anomalies)
	}
	// A header value that is code is the table's own, whatever the
	// caller guessed.
	tab, _ = Parse(gen.Pclntab(gen.GoTable{Version: gen.Go120, PtrSize: 8, TextVA: textVA, Funcs: fixtureFuncs}), Options{TextStart: textVA + 0x10, Usable: usable})
	if tab.TextStart != textVA {
		t.Errorf("text %#x, want the header's %#x", tab.TextStart, textVA)
	}

	tab, err = Parse(data, Options{Entry: textVA + 0x220, Usable: usable})
	if err != nil {
		t.Fatal(err)
	}
	wantFuncs(t, tab.Funcs, textVA, fixtureFuncs)
	if len(tab.Anomalies) != 1 || tab.Anomalies[0].Code != "pclntab-text-start-inferred" {
		t.Errorf("anomalies %+v", tab.Anomalies)
	}

	// Nothing to go on: every entry is rejected as not code.
	tab, err = Parse(data, Options{Usable: usable})
	if err != nil {
		t.Fatal(err)
	}
	if len(tab.Funcs) != 0 {
		t.Errorf("%d functions with no usable text start", len(tab.Funcs))
	}
}

// FuzzParse runs Parse on arbitrary bytes with and without the code
// test: it must not panic, and every function it returns must be a
// non-empty range in ascending order.
func FuzzParse(f *testing.F) {
	for _, v := range versions {
		for _, ptr := range []int{4, 8} {
			f.Add(gen.Pclntab(gen.GoTable{Version: v, PtrSize: ptr, TextVA: textVA, Funcs: fixtureFuncs}), uint64(textVA), uint64(textVA+0x220))
		}
	}
	f.Add(gen.Pclntab(gen.GoTable{Version: gen.Go12, PtrSize: 4, Order: binary.BigEndian, TextVA: textVA, Funcs: fixtureFuncs[:2]}), uint64(0), uint64(0))
	f.Fuzz(func(t *testing.T, data []byte, text, entry uint64) {
		for _, o := range []Options{{}, {TextStart: text, Entry: entry, Usable: func(va uint64) bool { return va&1 == 0 }, Check: 1}} {
			tab, err := Parse(data, o)
			if err != nil {
				continue
			}
			prev := uint64(0)
			for i, fn := range tab.Funcs {
				if fn.End <= fn.Entry || (i > 0 && fn.Entry < prev) || len(fn.Name) > MaxName {
					t.Fatalf("func %d: %#x-%#x after %#x", i, fn.Entry, fn.End, prev)
				}
				prev = fn.Entry
			}
			if len(tab.Funcs) > tab.NFunc || len(tab.Anomalies) > maxAnomalies {
				t.Fatalf("%d funcs of %d, %d anomalies", len(tab.Funcs), tab.NFunc, len(tab.Anomalies))
			}
		}
	})
}
