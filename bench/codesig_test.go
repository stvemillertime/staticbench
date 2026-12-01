package bench

import (
	"context"
	"crypto/sha256"
	"runtime"
	"testing"
	"time"

	"staticbench/internal/code/codesig"
	"staticbench/internal/code/descent"
	"staticbench/internal/code/xref"
	"staticbench/internal/corpus"
	"staticbench/internal/evidence"
	"staticbench/internal/index"
	"staticbench/internal/rulesets"
	"staticbench/internal/scan"
	"staticbench/testdata/gen"
)

// codeSigBudget: g c, g C and g y sign the shown function on the UI
// goroutine, so signing is held to the keystroke budget.
const codeSigBudget = 16 * time.Millisecond

// bigSig descends the 10k-instruction x64 function and returns what
// codesig.Build signs it from.
func bigSig(tb testing.TB) codesig.Input {
	tb.Helper()
	data := bigFuncPE(true)
	in, text := descentInput(tb, data)
	r, err := descent.Containing(context.Background(), in, text+0x5100)
	if err != nil {
		tb.Fatal(err)
	}
	x, err := xref.Scan(data, in.File, in.Model)
	if err != nil {
		tb.Fatal(err)
	}
	return codesig.Input{Graph: r.Graph, Listing: &r.Listing, Hit: text + 0x5100, Format: "pe",
		Norm: codesig.Normalizer{Arch: "x86_64", Refs: codesig.RefsFrom(x), IsAddr: func(v uint64) bool {
			_, ok := in.Space.VAToOffset(v)
			return ok
		}}}
}

func TestBudgetCodeSig(t *testing.T) {
	budgetTest(t)
	in := bigSig(t)
	s, err := codesig.Build(in)
	if err != nil {
		t.Fatal(err)
	}
	if !s.Trimmed || s.Bytes > codesig.MaxBytes || len(s.Strings) == 0 {
		t.Fatalf("sig %s", s.Summary())
	}
	t.Logf("%s", s.Summary())
	assertBudget(t, "sign a 10k-instruction function (2 KiB window, masked)", p95(t, 50, func() error {
		_, err := codesig.Build(in)
		return err
	}), codeSigBudget)
	// Every block marked: the window is still all that is masked.
	all := in
	for _, b := range in.Graph.Blocks {
		all.Blocks = append(all.Blocks, b.Start)
	}
	assertBudget(t, "sign a 10k-instruction function with 4,000 marked blocks", p95(t, 50, func() error {
		_, err := codesig.Build(all)
		return err
	}), codeSigBudget)
}

func BenchmarkCodeSig(b *testing.B) {
	in := bigSig(b)
	b.ReportAllocs()
	for b.Loop() {
		if _, err := codesig.Build(in); err != nil {
			b.Fatal(err)
		}
	}
}

// linearCode is size bytes of x64 code that decodes back to back: bigFunc
// (42,001 bytes, 21 a block and a ret) and then whole blocks of it again,
// padded with int3.
func linearCode(tb testing.TB, size int) []byte {
	tb.Helper()
	const block = 21
	fn := bigFunc(true)
	if len(fn) != 2000*block+1 {
		tb.Fatalf("bigFunc(true) is %d bytes, want %d", len(fn), 2000*block+1)
	}
	code := make([]byte, 0, size)
	for len(code)+len(fn) <= size {
		code = append(code, fn...)
	}
	code = append(code, fn[:(size-len(code))/block*block]...)
	for len(code) < size {
		code = append(code, 0xcc)
	}
	return code
}

// BenchmarkNormalizeLinear masks 64 KiB of code linearly (the cart's
// masked hex and the commonality finder's n-grams, M3b).
func BenchmarkNormalizeLinear(b *testing.B) {
	code := linearCode(b, 64<<10)
	n := codesig.Normalizer{Arch: "x86_64"}
	if p, st := n.Linear(code, 0x140001000); p.Len() != len(code) || st.Invalid != 0 {
		b.Fatalf("masked %d of %d bytes, %d invalid", p.Len(), len(code), st.Invalid)
	}
	b.SetBytes(int64(len(code)))
	b.ReportAllocs()
	for b.Loop() {
		n.Linear(code, 0x140001000)
	}
}

// TestBudgetCodeScan: "Code prevalence scan: as a wizard test, one
// rule, both corpora". Like
// TestBudgetWizardScan it measures the scanner's CPU side on a warm cache
// and projects it to 250 GB / 400,000 files, with the rule codesig writes
// for a big function: a 2 KiB window, masked, as its hex strings. Half
// the PEs carry the code, rebuilt (other immediates and call targets).
func TestBudgetCodeScan(t *testing.T) {
	budgetTest(t)
	in := bigSig(t)
	sig, err := codesig.Build(in)
	if err != nil {
		t.Fatal(err)
	}
	const n, size, m = 96, 1 << 20, 2000
	// The code the rule was cut from, relinked: every add immediate and
	// call target changed (masked), the opcodes kept.
	code := bigFunc(true)
	for i := 0; i+12 < len(code); i++ {
		if code[i] == 0x05 && code[i+5] == 0xe8 {
			code[i+1]++
			code[i+7] ^= 0x10
		}
	}
	st, ts := wizardCorpus(t, n, size, m)
	for i := range n / 2 { // replace half the PEs with ones holding the code
		data := gen.SizedPE(size, uint64(i+7000), gen.Section(".text2", code))
		sha := putBlob(t, st, data)
		ts[2*i].SHA256, ts[2*i].Size = sha, int64(len(data))
	}
	c, err := rulesets.CompileText(rulesets.DraftsName, rulesets.DefaultPrelude, sig.Rule)
	if err != nil {
		t.Fatalf("%v\n%s", err, sig.Rule)
	}
	rs := scan.FromCompiled(c, rulesets.PoolOptions{})
	t.Cleanup(rs.Pool.Close)
	ctx := context.Background()
	run := func(targets []index.ScanTarget) *scan.Result {
		res, err := scan.Run(ctx, rs, scan.NewPlan(targets, rs.Guard), scan.Options{Store: st}, nil)
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	pes, small := ts[:n], ts[n:]
	run(pes)
	var best time.Duration
	var res *scan.Result
	for range 3 {
		res = run(pes)
		if best == 0 || res.Elapsed < best {
			best = res.Elapsed
		}
	}
	rr := res.Rule(sig.Name)
	if got := len(rr.Mal) + len(rr.Good); got != n/2 {
		t.Fatalf("matched %d files, want %d (rule:\n%s)", got, n/2, sig.Rule)
	}
	rate := float64(n*size) / best.Seconds()
	run(small)
	start := time.Now()
	run(small)
	perFile := time.Since(start) / time.Duration(m)
	projected := time.Duration(float64(refCorpusBytes)/rate*float64(time.Second)) + time.Duration(refCorpusFiles)*perFile
	t.Logf("%s; scan rate %.2f GB/s (warm, %d workers), %v per unknown-format file; projected %v for 250 GB / 400,000 files",
		sig.Summary(), rate/1e9, runtime.GOMAXPROCS(0), perFile, projected.Round(time.Second))
	assertBudget(t, "code prevalence scan projection (CPU side, warm cache)", projected, 4*time.Minute-85*time.Second)
}

func putBlob(tb testing.TB, st *corpus.Store, data []byte) evidence.BufferID {
	tb.Helper()
	sha := evidence.BufferID(sha256.Sum256(data))
	if _, err := st.Put("", data, sha); err != nil {
		tb.Fatal(err)
	}
	return sha
}
