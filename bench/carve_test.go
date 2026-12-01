package bench

import (
	"bytes"
	"context"
	"crypto/sha256"
	"testing"
	"time"

	"staticbench/internal/derive/brute"
	"staticbench/internal/derive/carve"
	"staticbench/internal/parsers"
	"staticbench/internal/parsers/obj"
	"staticbench/internal/triage"
	"staticbench/testdata/gen"
)

// carveBudget is "Carver at open, 2 MB PE":
// background work after the structure parse, like the
// region classifier's 100 ms. Open → first paint is held by the
// first-paint budgets, which run with the carve job.
const carveBudget = 100 * time.Millisecond

// carvePE is a 2 MB PE32+ with things to carve: an ELF, a
// password-protected ZIP and a certificate among 256 KiB of random
// bytes, a 64 KiB data resource, and a 200 KiB PE in the overlay.
func carvePE(tb testing.TB) ([]byte, *obj.File) {
	tb.Helper()
	inner := gen.SizedPE(200<<10, 7)
	blob := gen.Random(256<<10, 3)
	at := 4096
	for _, b := range [][]byte{gen.ELF(gen.Seed(5)), gen.InfectedZip(gen.PE(gen.PE64, gen.Seed(9))), gen.Certificate("bench")} {
		copy(blob[at:], b)
		at += len(b) + 4096
	}
	data := gen.PE(gen.PE64, gen.Section(".text", gen.CodeX64(3<<19, 5)), gen.Section(".ndata", blob),
		gen.Resource(10, 101, 1033, gen.Random(64<<10, 4)))
	data = append(data, make([]byte, 512)...)
	data = append(data, inner...)
	f, err := parsers.Parse(data)
	if err != nil {
		tb.Fatal(err)
	}
	return data, f
}

// carveJob is what the shell's carve job computes (internal/tui
// runCarve), without the index lookups: the scan, the hash of every
// carved file, the password list on the encrypted archives and the
// whole-file XOR scan, and the scan for XOR-encoded addresses
// (one more pass over the buffer, about 10 ms a
// megabyte, inside the same budget).
func carveJob(data []byte, f *obj.File) (objects, hashed, unlocked, xor int) {
	r := carve.Scan(context.Background(), data, f)
	var list [][]byte
	for _, p := range carve.DefaultPasswords {
		list = append(list, []byte(p))
	}
	for i := range r.Objects {
		o := &r.Objects[i]
		if o.File() && !o.Self {
			_ = sha256.Sum256(data[o.Offset:o.End()])
			hashed++
		}
		if o.Zip != nil && o.Zip.Encrypted() {
			if _, ok := o.Zip.FindPassword(data[o.Offset:o.End()], list, 32<<20); ok {
				unlocked++
			}
		}
	}
	_ = triage.ScanXor(context.Background(), data)
	return len(r.Objects), hashed, unlocked, len(scanXOR(data))
}

// TestBudgetCarve2MBPE is the done-when's "stays inside the open
// budget": everything the carve job does over a 2 MB PE.
func TestBudgetCarve2MBPE(t *testing.T) {
	budgetTest(t)
	data, f := carvePE(t)
	objects, hashed, unlocked, _ := carveJob(data, f)
	// ELF, ZIP, certificate, the data resource, the overlay and its PE.
	if len(data) < 2<<20-1<<16 || objects != 6 || hashed != 3 || unlocked != 1 {
		r := carve.Scan(context.Background(), data, f)
		for _, o := range r.Objects {
			t.Logf("%#x+%#x %s %s", o.Offset, o.Length, o.Name(), o.Detail)
		}
		t.Fatalf("%d bytes: %d objects, %d hashed, %d archives unlocked", len(data), objects, hashed, unlocked)
	}
	if !bytes.Contains(data, []byte("PK\x03\x04")) {
		t.Fatal("no archive in the fixture")
	}
	assertBudget(t, "Carver at open, 2 MB PE", p95(t, 20, func() error {
		carveJob(data, f)
		return nil
	}), carveBudget)
}

func BenchmarkCarveScan2MBPE(b *testing.B) {
	data, f := carvePE(b)
	b.SetBytes(int64(len(data)))
	b.ReportAllocs()
	for b.Loop() {
		_ = carve.Scan(context.Background(), data, f)
	}
}

func BenchmarkCarveJob2MBPE(b *testing.B) {
	data, f := carvePE(b)
	b.SetBytes(int64(len(data)))
	b.ReportAllocs()
	for b.Loop() {
		carveJob(data, f)
	}
}

// scanXOR is brute.Scan with no deadline.
func scanXOR(data []byte) []brute.Hit {
	h, _ := brute.Scan(context.Background(), data)
	return h
}
