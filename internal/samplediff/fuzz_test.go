package samplediff

import (
	"bytes"
	"context"
	"testing"

	"staticbench/internal/parsers"
	"staticbench/testdata/gen"
)

// FuzzBytes: whatever the two inputs, the changes are in order and in
// bounds, they are enough to turn the first into the second, and neither
// input is written to.
func FuzzBytes(f *testing.F) {
	base := gen.Random(600, 1)
	f.Add(base, base)
	f.Add(base, append(append(bytes.Clone(base[:200]), gen.Random(33, 2)...), base[200:]...))
	f.Add(base[:100], base[50:])
	f.Add([]byte{}, base[:5])
	f.Add(bytes.Repeat([]byte("0123456789abcdef"), 40), bytes.Repeat([]byte("0123456789abcdeg"), 37))
	f.Fuzz(func(t *testing.T, a, b []byte) {
		if len(a) > 1<<20 || len(b) > 1<<20 {
			return
		}
		a0, b0 := bytes.Clone(a), bytes.Clone(b)
		ops, _ := Bytes(a, b)
		if !bytes.Equal(a, a0) || !bytes.Equal(b, b0) {
			t.Fatal("input modified")
		}
		if got := apply(t, a, b, ops); !bytes.Equal(got, b) {
			t.Fatal("the changes do not turn a into b")
		}
		if bytes.Equal(a, b) != (len(ops) == 0) {
			t.Fatalf("%d changes between inputs that are equal: %v", len(ops), bytes.Equal(a, b))
		}
	})
}

// FuzzRun: hostile bytes as either sample never panic the diff, are not
// written to, and every section, change and located row is inside them.
func FuzzRun(f *testing.F) {
	for _, v := range gen.Wellformed() {
		f.Add(v.Data)
	}
	for _, v := range gen.Malformed() {
		f.Add(v.Data)
	}
	c := gen.Builds(3)
	f.Add(c.A)
	// Code that is read as instructions against the peer's.
	rc := gen.Recompiled(3)
	f.Add(rc.A)
	f.Add(rc.B)
	// Code whose changes are grouped by function.
	rb := gen.Rebuilt(3)
	f.Add(rb.A)
	f.Add(rb.B)
	peer := Input{Data: c.B}
	peer.File, _ = parsers.Parse(c.B)
	peer2 := Input{Data: rb.B}
	peer2.File, _ = parsers.Parse(rb.B)
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 1<<20 {
			return
		}
		orig := bytes.Clone(data)
		in := Input{Data: data}
		in.File, _ = parsers.Parse(data)
		for _, pair := range [][2]Input{{in, peer}, {peer, in}, {in, in}, {in, peer2}, {peer2, in}} {
			r, err := Run(context.Background(), pair[0], pair[1])
			if err != nil {
				t.Fatal(err)
			}
			check(t, r, pair[0].Data, pair[1].Data)
		}
		if !bytes.Equal(orig, data) {
			t.Fatal("input modified")
		}
	})
}
