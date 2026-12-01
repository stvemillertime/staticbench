package parsers_test

import (
	"context"
	"slices"
	"testing"
	"time"

	"staticbench/internal/parsers"
	"staticbench/testdata/gen"
)

// TestParseStopsAtDeadline: each hostile table shape, parsed under a ctx
// that has ended, stops within a few thousand turns of its walk and says
// so (Capped "deadline"); the same file under a live ctx is not marked.
func TestParseStopsAtDeadline(t *testing.T) {
	shapes := []struct {
		name string
		data []byte
	}{
		{"pe-repeated-sections", gen.PERepeatedSections(65535)},
		{"pe-hostile-imports", gen.PE(gen.PE32, gen.HostileImports(4000, 1000, "a.dll"))},
		{"pe-hostile-resources", gen.PE(gen.PE32, gen.HostileResources(15000, 64, 64))},
		{"elf-repeated-symtab", gen.ELFRepeatedSymtab(20000, 8)},
		{"macho-repeated-symtab", gen.MachORepeatedSymtab(20000, 50)},
	}
	ended, cancel := context.WithCancel(context.Background())
	cancel()
	for _, s := range shapes {
		t.Run(s.name, func(t *testing.T) {
			live, _ := parsers.ParseCtx(context.Background(), s.data)
			if live == nil {
				t.Fatal("no file under a live ctx")
			}
			if slices.Contains(live.Capped, "deadline") || live.Stopped() {
				t.Fatalf("live parse marked deadline: %v", live.Capped)
			}
			start := time.Now()
			f, _ := parsers.ParseCtx(ended, s.data)
			if el := time.Since(start); el > 5*time.Second {
				t.Fatalf("stopped parse took %s", el)
			}
			if f == nil {
				t.Fatal("no file under an ended ctx")
			}
			if !f.Stopped() || !slices.Contains(f.Capped, "deadline") {
				t.Fatalf("not stopped: Capped %v", f.Capped)
			}
			if len(f.Features) > len(live.Features) {
				t.Fatalf("stopped parse kept more (%d) than the whole one (%d)", len(f.Features), len(live.Features))
			}
		})
	}
}

// TestDocumentCtxLive: a document parsed under a live ctx is the same as
// Document's.
func TestDocumentCtxLive(t *testing.T) {
	data := gen.PDF()
	a, _ := parsers.Document(data)
	b, _ := parsers.DocumentCtx(context.Background(), data)
	if a == nil || b == nil || len(a.Parts) != len(b.Parts) || len(a.Features) != len(b.Features) {
		t.Fatal("DocumentCtx differs from Document")
	}
}
