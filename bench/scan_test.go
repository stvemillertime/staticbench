package bench

import (
	"context"
	"crypto/sha256"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"staticbench/internal/corpus"
	"staticbench/internal/evidence"
	"staticbench/internal/format"
	"staticbench/internal/index"
	"staticbench/internal/rulesets"
	"staticbench/internal/scan"
	"staticbench/testdata/gen"
)

// wizardRule is a typical strings-n-of-m draft: a
// file-type guard, a size bound, three strings and a hex pattern.
const wizardRule = `rule Draft_Wizard_Budget {
  strings:
    $s1 = "/gate.php?id=%s&v=%d" ascii wide
    $s2 = "krnl32.dll" nocase
    $s3 = "sbgen-bench-marker"
    $h1 = { 8B 45 ?? 89 45 FC 33 C0 B9 00 01 }
  condition:
    is_pe and filesize < 64MB and 2 of them
}
`

// wizardCorpus is a synthetic store: n PE files of size bytes each (half
// carry the marker and the hex pattern, so the rule matches them) plus m
// small unknown-format files the guard skips. Generated once per call into
// a temporary directory; nothing reads a real corpus.
func wizardCorpus(tb testing.TB, n, size, m int) (*corpus.Store, []index.ScanTarget) {
	tb.Helper()
	dir := tb.TempDir()
	st, err := corpus.OpenStore(filepath.Join(dir, "store"))
	if err != nil {
		tb.Fatal(err)
	}
	var ts []index.ScanTarget
	add := func(data []byte, mal bool) {
		sha := evidence.BufferID(sha256.Sum256(data))
		p := filepath.Join(dir, "src")
		if err := os.WriteFile(p, data, 0o600); err != nil {
			tb.Fatal(err)
		}
		if _, err := st.Put(p, data, sha); err != nil {
			tb.Fatal(err)
		}
		ts = append(ts, index.ScanTarget{ID: int64(len(ts) + 1), SHA256: sha, Size: int64(len(data)),
			Format: format.Sniff(data).Format, Mal: mal, Good: !mal})
	}
	for i := range n {
		var opts []gen.Option
		if i%2 == 0 {
			opts = append(opts, gen.Section(".rdata", append([]byte("sbgen-bench-marker\x00krnl32.dll\x00"),
				0x8B, 0x45, 0x10, 0x89, 0x45, 0xFC, 0x33, 0xC0, 0xB9, 0x00, 0x01)))
		}
		add(gen.SizedPE(size, uint64(i+1), opts...), i < n/2)
	}
	for i := range m {
		add(gen.Random(4096, uint64(1_000_000+i)), i%2 == 0)
	}
	return st, ts
}

func wizardSet(tb testing.TB, po rulesets.PoolOptions) *scan.RuleSet {
	tb.Helper()
	dir := tb.TempDir()
	prod := filepath.Join(dir, rulesets.ProdName)
	if err := os.MkdirAll(filepath.Join(prod, "_global"), 0o700); err != nil {
		tb.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(prod, rulesets.PreludeRel), []byte(rulesets.DefaultPrelude), 0o600); err != nil {
		tb.Fatal(err)
	}
	drafts := filepath.Join(dir, rulesets.DraftsName)
	if err := os.MkdirAll(drafts, 0o700); err != nil {
		tb.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(drafts, "w.yar"), []byte(wizardRule), 0o600); err != nil {
		tb.Fatal(err)
	}
	set, _ := rulesets.SetFor(dir, rulesets.DraftsName)
	src, err := rulesets.Load(set, filepath.Join(prod, rulesets.PreludeRel))
	if err != nil {
		tb.Fatal(err)
	}
	c, err := rulesets.Compile(src, filepath.Join(dir, "cache"))
	if err != nil {
		tb.Fatal(err)
	}
	rs := scan.FromCompiled(c, po)
	tb.Cleanup(rs.Pool.Close)
	return rs
}

// Reference corpus sizes for the projection: about 250 GB, and about
// 400,000 files (the M1 gate's 378,048 samples).
const (
	refCorpusBytes = 250 << 30
	refCorpusFiles = 400_000
)

// TestBudgetWizardScan: "Wizard test, one rule, both corpora (~250 GB)" is
// 4 min. A real corpus is disk-bound and
// cannot be generated here, so this measures the scanner's own costs on a
// warm page cache and projects them to the reference corpus: the byte rate
// over 1 MiB PEs (YARA-X plus mapping) and the per-file cost over small
// files the guard skips by their bytes. The projection must fit the
// budget with room left for the disk (~85 s at 3 GB/s). The real number
// comes from the M2 gate.
func TestBudgetWizardScan(t *testing.T) {
	budgetTest(t)
	const n, size, m = 96, 1 << 20, 2000
	st, ts := wizardCorpus(t, n, size, m)
	rs := wizardSet(t, rulesets.PoolOptions{})
	if !rs.Guard.Admits("pe", size) || rs.Guard.Admits("elf", 100) {
		t.Fatalf("guard %s", rs.Guard)
	}
	ctx := context.Background()
	run := func(targets []index.ScanTarget) *scan.Result {
		res, err := scan.Run(ctx, rs, scan.NewPlan(targets, rs.Guard), scan.Options{Store: st}, nil)
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	pes, small := ts[:n], ts[n:]
	run(pes) // warm the page cache
	var best time.Duration
	var res *scan.Result
	for range 3 {
		res = run(pes)
		if best == 0 || res.Elapsed < best {
			best = res.Elapsed
		}
	}
	rr := res.Rule("Draft_Wizard_Budget")
	if len(rr.Mal) != n/4 || len(rr.Good) != n/4 {
		t.Fatalf("matches %d mal / %d good, want %d each", len(rr.Mal), len(rr.Good), n/4)
	}
	rate := float64(n*size) / best.Seconds()

	run(small)
	start := time.Now()
	sres := run(small)
	perFile := time.Since(start) / time.Duration(m)
	if sres.Phases[scan.PhaseMal].Scanned != 0 || sres.Phases[scan.PhaseMal].GuardSkipped+sres.Phases[scan.PhaseMal].DataSkipped != m/2 {
		t.Fatalf("small files: %+v", sres.Phases[scan.PhaseMal])
	}

	projected := time.Duration(float64(refCorpusBytes)/rate*float64(time.Second)) + time.Duration(refCorpusFiles)*perFile
	t.Logf("scan rate %.2f GB/s (warm, %d workers), %v per unknown-format file; projected %v for 250 GB / 400,000 files",
		rate/1e9, runtime.GOMAXPROCS(0), perFile, projected.Round(time.Second))
	assertBudget(t, "wizard test projection (CPU side, warm cache)", projected, 4*time.Minute-85*time.Second)
}

func BenchmarkScanCorpus1MiBPEs(b *testing.B) {
	const n, size = 64, 1 << 20
	st, ts := wizardCorpus(b, n, size, 0)
	rs := wizardSet(b, rulesets.PoolOptions{})
	plan := scan.NewPlan(ts, rs.Guard)
	ctx := context.Background()
	b.SetBytes(n * size)
	b.ResetTimer()
	for b.Loop() {
		if _, err := scan.Run(ctx, rs, plan, scan.Options{Store: st}, nil); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkScanCorpus1MiBPEsFast(b *testing.B) {
	const n, size = 64, 1 << 20
	st, ts := wizardCorpus(b, n, size, 0)
	rs := wizardSet(b, rulesets.PoolOptions{FastScan: true})
	plan := scan.NewPlan(ts, rs.Guard)
	ctx := context.Background()
	b.SetBytes(n * size)
	b.ResetTimer()
	for b.Loop() {
		if _, err := scan.Run(ctx, rs, plan, scan.Options{Store: st}, nil); err != nil {
			b.Fatal(err)
		}
	}
}
