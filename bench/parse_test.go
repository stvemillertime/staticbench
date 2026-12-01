package bench

import (
	"testing"
	"time"

	"staticbench/internal/evidence"
	"staticbench/internal/parsers"
	"staticbench/testdata/gen"
)

// parsePE is a 2 MB synthetic PE with every structure the PE parser reads:
// Rich header, imports, exports, resources and an overlay.
func parsePE() []byte {
	return gen.SizedPE(2<<20, 1,
		gen.Rich(gen.RichTool{ID: 0x104, Build: 30729, Count: 12}, gen.RichTool{ID: 0xff, Build: 33145, Count: 1}),
		gen.Imports("KERNEL32.dll", "VirtualAlloc", "ExitProcess", "GetProcAddress", "LoadLibraryA"),
		gen.Imports("ws2_32.dll", "connect", "send", "recv"),
		gen.Exports("bench.dll", "Run", "Stop"),
		gen.Resource(3, 1, 1033, gen.Random(4096, 2)), gen.Resource(16, 1, 1033, []byte("VS_VERSION_INFO")),
		gen.Overlay(4096))
}

// parseOnce is what the features engine will do per file: parse, then turn
// the features and regions into evidence (region keys hash their bytes).
func parseOnce(data []byte) error {
	f, err := parsers.Parse(data)
	if err != nil {
		return err
	}
	f.Evidence(evidence.BufferID{})
	_, err = f.RegionEvidence(evidence.BufferID{}, data)
	return err
}

// TestBudgetParse2MBPE: "Format parse (headers, sections, imports)" is
// 200 ms p95.
func TestBudgetParse2MBPE(t *testing.T) {
	budgetTest(t)
	data := parsePE()
	assertBudget(t, "parse 2 MB PE + evidence", p95(t, 50, func() error { return parseOnce(data) }), 200*time.Millisecond)
}

func BenchmarkParse2MBPE(b *testing.B) {
	data := parsePE()
	b.SetBytes(int64(len(data)))
	b.ReportAllocs()
	for b.Loop() {
		if err := parseOnce(data); err != nil {
			b.Fatal(err)
		}
	}
}

// BenchmarkParseHeadersOnly is the parse without evidence conversion.
func BenchmarkParseHeadersOnly(b *testing.B) {
	data := parsePE()
	b.ReportAllocs()
	for b.Loop() {
		if _, err := parsers.Parse(data); err != nil {
			b.Fatal(err)
		}
	}
}
