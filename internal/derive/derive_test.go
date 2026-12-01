package derive

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"os"
	"testing"
	"time"

	"staticbench/internal/evidence"
)

func parent(data []byte) *evidence.Buffer {
	return evidence.NewBuffer(sha256.Sum256(data), data, nil)
}

func TestSlice(t *testing.T) {
	data := []byte("0123456789abcdef\x7fELF\x02\x01\x01\x00more bytes after the header")
	p := parent(data)
	b, err := Slice(p, 16, 8)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(b.Data, data[16:24]) || b.Size != 8 {
		t.Fatalf("data = %q", b.Data)
	}
	if b.ID != sha256.Sum256(data[16:24]) {
		t.Error("ID is not the sha256 of the output")
	}
	if b.Parent == nil || *b.Parent != (evidence.Span{BufferID: p.ID, Offset: 16, Length: 8}) {
		t.Errorf("parent = %+v", b.Parent)
	}
	if b.Lineage == nil || b.Lineage.Recipe != "slice(0x10,0x8)" {
		t.Errorf("lineage = %+v", b.Lineage)
	}
	if cap(b.Data) != 8 {
		t.Errorf("cap = %d: an append could reach the parent's bytes", cap(b.Data))
	}
	if err := b.Close(); err != nil { // nothing of its own to release
		t.Error(err)
	}
	// Run makes the same buffer from the recipe.
	again, err := Run(context.Background(), p, b.Lineage.Recipe)
	if err != nil || again.ID != b.ID {
		t.Errorf("Run = %v, %v", again, err)
	}
	for _, bad := range [][2]int64{{-1, 4}, {0, 0}, {4, -1}, {int64(len(data)), 1}, {1, int64(len(data))}, {1 << 62, 1 << 62}} {
		if _, err := Slice(p, bad[0], bad[1]); !errors.Is(err, ErrRange) {
			t.Errorf("Slice(%d, %d) = %v, want ErrRange", bad[0], bad[1], err)
		}
	}
	if _, err := Slice(nil, 0, 1); !errors.Is(err, ErrRange) {
		t.Errorf("nil parent: %v", err)
	}
}

func TestParseSlice(t *testing.T) {
	for _, c := range []struct {
		in     string
		off, n int64
	}{{"slice(0x10,0x8)", 16, 8}, {" slice( 16 , 8 ) ", 16, 8}, {"slice(0,1)", 0, 1}} {
		off, n, err := ParseSlice(c.in)
		if err != nil || off != c.off || n != c.n {
			t.Errorf("ParseSlice(%q) = %d, %d, %v", c.in, off, n, err)
		}
	}
	for _, in := range []string{"", "slice", "slice(1)", "slice(a,b)", "rc4(1,2)", "slice(1,2", "slice(1,2) | zlib"} {
		if _, _, err := ParseSlice(in); !errors.Is(err, ErrRecipe) {
			t.Errorf("ParseSlice(%q) = %v, want ErrRecipe", in, err)
		}
	}
}

func FuzzParseSlice(f *testing.F) {
	f.Add("slice(0x10,0x8)")
	f.Add("slice(,)")
	f.Fuzz(func(t *testing.T, s string) {
		off, n, err := ParseSlice(s)
		if err != nil {
			return
		}
		data := make([]byte, 64)
		_, _ = Slice(parent(data), off, n) // any numbers: an error, never a panic
	})
}

func TestSourceSpan(t *testing.T) {
	data := make([]byte, 256)
	p := parent(data)
	b, _ := Slice(p, 100, 50)
	got, ok := SourceSpan(b, 10, 4)
	if !ok || got != (evidence.Span{BufferID: p.ID, Offset: 110, Length: 4}) {
		t.Errorf("slice: %+v %v", got, ok)
	}
	if got, _ := SourceSpan(b, 48, 10); got.Offset != 148 || got.Length != 2 {
		t.Errorf("clamped: %+v", got)
	}
	if got, _ := SourceSpan(b, 500, 1); got != *b.Parent {
		t.Errorf("out of range: %+v", got)
	}
	// A recipe that is not a slice maps to the whole source span.
	b.Lineage.Recipe = "slice(0x64,0x32) | zlib"
	if got, _ := SourceSpan(b, 10, 4); got != *b.Parent {
		t.Errorf("transform: %+v", got)
	}
	if _, ok := SourceSpan(p, 0, 1); ok {
		t.Error("a raw file has no source span")
	}
}

func TestStore(t *testing.T) {
	s := Open(t.TempDir())
	data := make([]byte, 256)
	for i := range data {
		data[i] = byte(i)
	}
	p := parent(data)
	if nodes, err := s.Load(p.ID); err != nil || nodes != nil {
		t.Fatalf("empty store: %v %v", nodes, err)
	}
	now := time.Unix(1_700_000_000, 0).UTC()
	a, _ := Slice(p, 0, 64)
	b, _ := Slice(p, 64, 64)
	for _, buf := range []*evidence.Buffer{a, b, a} { // a twice: recorded once
		if _, err := s.Add(NodeOf(buf, now)); err != nil {
			t.Fatal(err)
		}
	}
	nodes, err := s.Load(p.ID)
	if err != nil || len(nodes) != 2 {
		t.Fatalf("nodes = %+v, %v", nodes, err)
	}
	if nodes[0].ID != a.ID || nodes[1].ID != b.ID || nodes[1].Recipe != "slice(0x40,0x40)" || nodes[1].Size != 64 {
		t.Errorf("nodes = %+v", nodes)
	}
	// The record is enough to make the buffer again.
	again, err := Run(context.Background(), p, nodes[1].Recipe)
	if err != nil || again.ID != nodes[1].ID {
		t.Errorf("rebuild: %v", err)
	}
	// The sidecar holds no sample bytes: only the record.
	raw, err := os.ReadFile(s.Path(p.ID))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, data[64:80]) {
		t.Error("sidecar contains sample bytes")
	}
	// A damaged sidecar is an error to Load and is replaced by Add.
	if err := os.WriteFile(s.Path(p.ID), []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Load(p.ID); err == nil {
		t.Error("damaged sidecar loaded")
	}
	if nodes, err := s.Add(NodeOf(a, now)); err != nil || len(nodes) != 1 {
		t.Errorf("Add over a damaged sidecar: %v %v", nodes, err)
	}
}
