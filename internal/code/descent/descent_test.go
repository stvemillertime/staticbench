package descent

import (
	"context"
	"errors"
	"testing"

	"staticbench/internal/code"
	"staticbench/internal/code/funcmap"
	"staticbench/internal/disasm"
	"staticbench/internal/parsers"
	"staticbench/internal/parsers/obj"
	"staticbench/testdata/gen"
)

// Hand-assembled, inert x86-64 code for a PE32+ .text, with .pdata
// ranges. The bytes are only decoded, never run.
//
//	A [0x00,0x20)  4 blocks, a call to B, a jump over a block
//	B [0x40,0x50)  xor eax, eax; ret
//	C [0x60,0x68)  nops running into a 10-byte mov whose tail is past C's end
//	D [0x80,0x90)  jne into its cold chunk [0xa0,0xb0), which tail-jumps to B
func textX64() []byte {
	t := make([]byte, 0xc0)
	for i := range t {
		t[i] = 0xcc
	}
	put := func(at int, b ...byte) { copy(t[at:], b) }
	put(0x00,
		0x55,             // push rbp
		0x48, 0x89, 0xe5, // mov rbp, rsp
		0x85, 0xc0, // test eax, eax
		0x74, 0x07, // je 0x0f
		0xe8, 0x33, 0x00, 0x00, 0x00, // call 0x40
		0xeb, 0x05, // jmp 0x14
		0xb8, 0x01, 0x00, 0x00, 0x00, // mov eax, 1
		0x5d, // pop rbp
		0xc3, // ret
	)
	put(0x18, 0x48, 0xb8, 'A', 'A', 'A', 'A', 'A', 'A', 'A', 'A') // data after A's ret, crossing A's end
	put(0x40, 0x31, 0xc0, 0xc3)
	put(0x60, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x48, 0xb8, 'B', 'B', 'B', 'B', 'B', 'B', 'B', 'B')
	put(0x80,
		0x85, 0xc0, // test eax, eax
		0x75, 0x1c, // jne 0xa0
		0x31, 0xc0, // xor eax, eax
		0xc3, // ret
	)
	put(0xa0,
		0xb8, 0x02, 0x00, 0x00, 0x00, // mov eax, 2
		0xe9, 0x96, 0xff, 0xff, 0xff, // jmp 0x40
	)
	return t
}

type fixture struct {
	in   Input
	text obj.Section
}

func load(t *testing.T, data []byte) fixture {
	t.Helper()
	f, err := parsers.Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	var m *code.Model
	if f.Slices == nil {
		if m, err = funcmap.Build(context.Background(), data, f); err != nil {
			t.Fatal(err)
		}
	}
	s, ok := f.Section(".text")
	if !ok {
		t.Fatal("no .text")
	}
	d, sp, err := disasm.ForFile(f, s.Offset)
	if err != nil {
		t.Fatal(err)
	}
	return fixture{in: Input{Data: data, File: f, Space: sp, Dec: d, Model: m}, text: s}
}

func pe64Funcs(t *testing.T) fixture {
	return load(t, gen.PE(gen.PE64, gen.Section(".text", textX64()), gen.Functions(
		gen.Func{Off: 0x00, Size: 0x20},
		gen.Func{Off: 0x40, Size: 0x10},
		gen.Func{Off: 0x60, Size: 0x08},
		gen.Func{Off: 0x80, Size: 0x10},
		gen.Func{Off: 0xa0, Size: 0x10, Chain: 4},
	)))
}

// noReadPastEnd is the done-when: every instruction's bytes are inside the
// function's range or one of its chunks.
func noReadPastEnd(t *testing.T, r *Result) {
	t.Helper()
	f := r.Graph.Func
	for i, ln := range r.Listing.Lines {
		end := ln.Addr + uint64(ln.Len)
		inside := end <= f.End && ln.Addr >= f.Start
		for _, c := range f.Chunks {
			inside = inside || (ln.Addr >= c.Start && end <= c.End)
		}
		if !inside {
			t.Errorf("line %d %#x+%d (%s) is outside %s [%#x,%#x) %+v", i, ln.Addr, ln.Len, ln.Text(), f.Label(), f.Start, f.End, f.Chunks)
		}
		if got := r.Listing.LineBytes(i); len(got) != ln.Len {
			t.Errorf("line %d: %d bytes kept for a %d-byte instruction", i, len(got), ln.Len)
		}
	}
}

func TestDescentBlocksAndEdges(t *testing.T) {
	fx := pe64Funcs(t)
	va := fx.text.Addr
	r, err := Containing(context.Background(), fx.in, va+0x10) // inside A's third block
	if err != nil {
		t.Fatal(err)
	}
	g := r.Graph
	if g.Func.Start != va || g.Func.End != va+0x20 || g.Func.Source&code.SrcPdata == 0 || g.Func.Source&code.SrcHeuristic != 0 {
		t.Fatalf("func %+v", g.Func)
	}
	wantBlocks := [][2]uint64{{0x00, 0x08}, {0x08, 0x0f}, {0x0f, 0x14}, {0x14, 0x16}}
	if len(g.Blocks) != len(wantBlocks) {
		t.Fatalf("blocks %+v", g.Blocks)
	}
	for i, w := range wantBlocks {
		if b := g.Blocks[i]; b.Start != va+w[0] || b.End != va+w[1] || b.Unreached {
			t.Errorf("block %d = [%#x,%#x), want [%#x,%#x)", i, b.Start-va, b.End-va, w[0], w[1])
		}
	}
	wantEdges := []code.Edge{
		{From: va, To: va + 0x08, Kind: code.EdgeFalse},
		{From: va, To: va + 0x0f, Kind: code.EdgeTrue},
		{From: va + 0x08, To: va + 0x14, Kind: code.EdgeJump},
		{From: va + 0x0f, To: va + 0x14, Kind: code.EdgeFall},
	}
	if len(g.Edges) != len(wantEdges) {
		t.Fatalf("edges %+v", g.Edges)
	}
	for i, w := range wantEdges {
		if g.Edges[i] != w {
			t.Errorf("edge %d = %+v, want %+v", i, g.Edges[i], w)
		}
	}
	if len(g.Calls) != 1 || g.Calls[0] != va+0x40 || g.Returns != 1 || g.Insts != 9 {
		t.Errorf("calls %#x, returns %d, insts %d", g.Calls, g.Returns, g.Insts)
	}
	noReadPastEnd(t, r)
	if bi, ok := g.BlockAt(va + 0x10); !ok || bi != 2 {
		t.Errorf("BlockAt(0x10) = %d, %v", bi, ok)
	}
}

// C's straight-line code runs into a 10-byte instruction whose tail is
// past C's end: the decoder is never handed those bytes, so it is a cut
// instruction and the path ends there.
func TestDescentNoReadPastEnd(t *testing.T) {
	fx := pe64Funcs(t)
	va := fx.text.Addr
	r, err := At(context.Background(), fx.in, va+0x60)
	if err != nil {
		t.Fatal(err)
	}
	noReadPastEnd(t, r)
	l := r.Listing.Lines
	last := l[len(l)-1]
	if len(l) != 7 || last.Flow != disasm.Invalid || !errors.Is(last.Err, disasm.ErrTruncated) || last.Addr != va+0x66 {
		t.Errorf("lines %d, last %#x %s %v", len(l), last.Addr-va, last.Text(), last.Err)
	}
	// A: the data after its ret (which would decode as a mov crossing its
	// end) is never read.
	ra, _ := At(context.Background(), fx.in, va)
	noReadPastEnd(t, ra)
	for _, ln := range ra.Listing.Lines {
		if ln.Addr >= va+0x16 {
			t.Errorf("A decoded %#x past its ret", ln.Addr-va)
		}
	}
}

// D jumps into its chained cold chunk, which tail-jumps to B: the chunk
// is part of D's listing, the jump to B is an edge out, not followed.
func TestDescentChunksAndTailCalls(t *testing.T) {
	fx := pe64Funcs(t)
	va := fx.text.Addr
	r, err := Containing(context.Background(), fx.in, va+0xa2) // a hit in the cold chunk
	if err != nil {
		t.Fatal(err)
	}
	g := r.Graph
	if g.Func.Start != va+0x80 || len(g.Func.Chunks) != 1 {
		t.Fatalf("func %+v", g.Func)
	}
	noReadPastEnd(t, r)
	var out, toChunk bool
	for _, e := range g.Edges {
		out = out || (e.Kind == code.EdgeOut && e.To == va+0x40)
		toChunk = toChunk || (e.Kind == code.EdgeTrue && e.To == va+0xa0)
	}
	if !out || !toChunk || len(g.Blocks) != 3 {
		t.Errorf("blocks %+v edges %+v", g.Blocks, g.Edges)
	}
	for _, ln := range r.Listing.Lines {
		if ln.Addr >= va+0x40 && ln.Addr < va+0x50 {
			t.Errorf("followed the tail call into B: %#x", ln.Addr-va)
		}
	}
}

// A hit the descent does not reach (code behind an indirect jump) is
// decoded anyway, as an unreached block, so the listing holds it.
func TestDescentFillsTheHitGap(t *testing.T) {
	fx := pe64Funcs(t)
	va := fx.text.Addr
	r, err := Containing(context.Background(), fx.in, va+0x84) // D's xor is reached; try B's padding instead
	if err != nil {
		t.Fatal(err)
	}
	if !r.Graph.Contains(va + 0x84) {
		t.Fatal("hit not in listing")
	}
	r, err = Containing(context.Background(), fx.in, va+0x48) // int3 padding inside B's range, after its ret
	if err != nil {
		t.Fatal(err)
	}
	b, ok := r.Graph.BlockAt(va + 0x48)
	if !ok || !r.Graph.Blocks[b].Unreached || r.Graph.Func.Start != va+0x40 {
		t.Fatalf("blocks %+v", r.Graph.Blocks)
	}
	noReadPastEnd(t, r)
}

// textX86 is a PE32 .text with no function map: two frame-pointer
// functions separated by int3 padding.
func textX86() []byte {
	t := make([]byte, 0x40)
	for i := range t {
		t[i] = 0xcc
	}
	copy(t, []byte{
		0x55, 0x8b, 0xec, // push ebp; mov ebp, esp
		0x83, 0xec, 0x08, // sub esp, 8
		0x85, 0xc0, // test eax, eax
		0x74, 0x02, // je 0x0c
		0x31, 0xc0, // xor eax, eax
		0x8b, 0xe5, // mov esp, ebp
		0x5d, // pop ebp
		0xc3, // ret
	})
	copy(t[0x20:], []byte{
		0x55, 0x8b, 0xec, // push ebp; mov ebp, esp
		0xb8, 'A', 'A', 'A', 'A', // mov eax, 0x41414141 (the hit)
		0x5d, // pop ebp
		0xc3, // ret
	})
	return t
}

// With no map, the start is the nearest prologue below the hit
// whose descent reaches it, and the function is marked heuristic.
func TestWalkBack(t *testing.T) {
	fx := load(t, gen.PE(gen.PE32, gen.X86, gen.Section(".text", textX86()), gen.Section(".data", []byte("not code at all"))))
	va := fx.text.Addr
	for _, c := range []struct {
		hit, start, end uint64
		blocks          int
	}{
		{0x24, 0x20, 0x2a, 1},
		{0x0a, 0x00, 0x10, 3},
		{0x00, 0x00, 0x10, 3},
	} {
		r, err := Containing(context.Background(), fx.in, va+c.hit)
		if err != nil {
			t.Fatal(err)
		}
		g := r.Graph
		if g.Func.Start != va+c.start || g.Func.End != va+c.end || g.Func.Source&code.SrcHeuristic == 0 || len(g.Blocks) != c.blocks {
			t.Errorf("hit %#x: func [%#x,%#x) %s, %d blocks (%s)", c.hit, g.Func.Start-va, g.Func.End-va, g.Func.Source, len(g.Blocks), r.Note)
		}
		want := "sub_" + hex(va+c.start)
		if c.start == 0 {
			want = "entry" // the generator's entry point is the start of .text: a seed, so a candidate and a name
		}
		if g.Func.Label() != want || r.Note == "" {
			t.Errorf("label %q note %q", g.Func.Label(), r.Note)
		}
		noReadPastEnd(t, r)
	}
	// In padding no prologue reaches: the listing starts at the hit.
	r, err := Containing(context.Background(), fx.in, va+0x14)
	if err != nil || r.Graph.Func.Start != va+0x14 || r.Graph.Traps != 1 {
		t.Errorf("padding: %+v %v", r, err)
	}
	// Data is not code.
	ds, _ := fx.in.File.Section(".data")
	if _, err := Containing(context.Background(), fx.in, ds.Addr); !errors.Is(err, ErrNotCode) {
		t.Errorf("data: %v", err)
	}
	if _, err := Containing(context.Background(), fx.in, 0x10); !errors.Is(err, ErrNotInFile) {
		t.Errorf("unmapped: %v", err)
	}
}

func hex(v uint64) string {
	const d = "0123456789abcdef"
	if v == 0 {
		return "0"
	}
	var b []byte
	for ; v > 0; v >>= 4 {
		b = append([]byte{d[v&15]}, b...)
	}
	return string(b)
}

// ARM64: an stp x29, x30 prologue at the section start.
func TestWalkBackARM64(t *testing.T) {
	text := []byte{
		0xfd, 0x7b, 0xbf, 0xa9, // stp x29, x30, [sp,#-16]!
		0xfd, 0x03, 0x00, 0x91, // mov x29, sp
		0x40, 0x00, 0x00, 0xb4, // cbz x0, +8
		0x1f, 0x20, 0x03, 0xd5, // nop
		0xfd, 0x7b, 0xc1, 0xa8, // ldp x29, x30, [sp],#16
		0xc0, 0x03, 0x5f, 0xd6, // ret
	}
	fx := load(t, gen.ELF(gen.ELF64, gen.AArch64, gen.Section(".text", text)))
	va := fx.text.Addr
	r, err := Containing(context.Background(), fx.in, va+12)
	if err != nil {
		t.Fatal(err)
	}
	g := r.Graph
	if g.Func.Start != va || g.Func.End != va+24 || len(g.Blocks) != 3 || g.Returns != 1 {
		t.Errorf("func [%#x,%#x) blocks %+v (%s)", g.Func.Start, g.Func.End, g.Blocks, r.Note)
	}
	noReadPastEnd(t, r)
}

// With no decoder there is nothing to descend.
func TestDescentNoDecoder(t *testing.T) {
	if _, err := At(context.Background(), Input{}, 0x1000); !errors.Is(err, disasm.ErrNoDecoder) {
		t.Errorf("%v", err)
	}
}
