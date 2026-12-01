package bench

import (
	"context"
	"fmt"
	"testing"
	"time"

	"staticbench/internal/code/funcmap"
	"staticbench/internal/parsers"
	"staticbench/internal/parsers/obj"
	"staticbench/testdata/gen"
)

// funcMapBudget is "Function map and seeds, 2 MB PE"
// (background, after first paint).
const funcMapBudget = 100 * time.Millisecond

// funcMapPE is a 2 MB PE x64 shaped like a large compiled binary: a
// 1.25 MB .text holding 16,000 functions in .pdata (every tenth a chained
// cold fragment of the function before it, every fifth with an exception
// handler), 512 exports, imports and two TLS callbacks, padded to 2 MB.
func funcMapPE() []byte {
	const nfn, textSize = 16000, 1250 << 10
	fns := make([]gen.Func, nfn)
	step := uint32(textSize / nfn)
	for i := range fns {
		fns[i] = gen.Func{Off: uint32(i) * step, Size: step - 4} //nolint:gosec // small
		switch {
		case i%10 == 9:
			fns[i].Chain = i // the previous function (1-based)
		case i%5 == 0:
			fns[i].Handler = uint32(textSize - 16)
		}
	}
	exports := make([]string, 512)
	for i := range exports {
		exports[i] = "Export" + string(rune('A'+i%26)) + string(rune('a'+i/26%26)) + string(rune('0'+i/676))
	}
	return gen.SizedPE(2<<20, 3, gen.DLL, gen.Section(".text", gen.Code(textSize, 3)), gen.Functions(fns...),
		gen.TLSCallbacks(0x10, 0x20), gen.Exports("big.dll", exports...),
		gen.Imports("KERNEL32.dll", "VirtualAlloc", "ExitProcess", "GetProcAddress", "LoadLibraryA"))
}

func parsedFuncMapPE(tb testing.TB) ([]byte, *obj.File) {
	tb.Helper()
	data := funcMapPE()
	if len(data) != 2<<20 {
		tb.Fatalf("fixture is %d bytes", len(data))
	}
	f, err := parsers.Parse(data)
	if err != nil {
		tb.Fatal(err)
	}
	return data, f
}

func TestBudgetFuncMap2MBPE(t *testing.T) {
	budgetTest(t)
	data, f := parsedFuncMapPE(t)
	m, err := funcmap.Build(context.Background(), data, f)
	if err != nil {
		t.Fatal(err)
	}
	if len(m.Funcs) != 14400 || len(m.Anomalies) > 0 {
		t.Fatalf("model: %s", m.Summary())
	}
	t.Logf("model: %s", m.Summary())
	assertBudget(t, "function map and seeds, 2 MB PE", p95(t, 50, func() error {
		_, err := funcmap.Build(context.Background(), data, f)
		return err
	}), funcMapBudget)
}

func BenchmarkFuncMap2MBPE(b *testing.B) {
	data, f := parsedFuncMapPE(b)
	b.SetBytes(int64(len(data)))
	b.ReportAllocs()
	for b.Loop() {
		if _, err := funcmap.Build(context.Background(), data, f); err != nil {
			b.Fatal(err)
		}
	}
}

// goPE is a 2 MB stripped Go PE x64: a 1 MiB .text of 8,000 functions
// named only by a go1.20 pclntab in .rdata (no section of its own, so the
// magic scan finds it), with .pdata for every function as Go 1.21+
// writes it, padded to 2 MB. The scan runs over every mapped byte, so
// this is the pclntab's worst case for the funcmap budget.
func goPE(tb testing.TB) ([]byte, *obj.File) {
	tb.Helper()
	const nfn, textSize = 8000, 1 << 20
	step := uint32(textSize / nfn)
	fns := make([]gen.GoFunc, nfn)
	pdata := make([]gen.Func, nfn)
	for i := range fns {
		fns[i] = gen.GoFunc{Name: fmt.Sprintf("github.com/sb/pkg%d.(*T).Method%d", i%97, i), Off: uint32(i) * step, Size: step - 8} //nolint:gosec // small
		pdata[i] = gen.Func{Off: fns[i].Off, Size: fns[i].Size}
	}
	sized := func(o ...gen.Option) []byte { return gen.SizedPE(2<<20, 4, o...) }
	data, _ := gen.GoBinary(sized, gen.GoSpec{Version: gen.Go120, Section: ".rdata", Funcs: fns, TextSize: textSize}, gen.PE64, gen.Functions(pdata...))
	if len(data) != 2<<20 {
		tb.Fatalf("fixture is %d bytes", len(data))
	}
	f, err := parsers.Parse(data)
	if err != nil {
		tb.Fatal(err)
	}
	return data, f
}

func TestBudgetFuncMap2MBGoPE(t *testing.T) {
	budgetTest(t)
	data, f := goPE(t)
	m, err := funcmap.Build(context.Background(), data, f)
	if err != nil {
		t.Fatal(err)
	}
	if m.Go == nil || m.Go.Found != "magic" || len(m.Funcs) != 8000 || len(m.Anomalies) > 0 || m.Funcs[7999].Name != "github.com/sb/pkg45.(*T).Method7999" {
		t.Fatalf("model: %s", m.Summary())
	}
	t.Logf("model: %s", m.Summary())
	assertBudget(t, "function map and seeds, 2 MB Go PE", p95(t, 50, func() error {
		_, err := funcmap.Build(context.Background(), data, f)
		return err
	}), funcMapBudget)
}

func BenchmarkFuncMap2MBGoPE(b *testing.B) {
	data, f := goPE(b)
	b.SetBytes(int64(len(data)))
	b.ReportAllocs()
	for b.Loop() {
		if _, err := funcmap.Build(context.Background(), data, f); err != nil {
			b.Fatal(err)
		}
	}
}
