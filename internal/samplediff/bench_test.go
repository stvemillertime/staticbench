package samplediff

import (
	"context"
	"slices"
	"testing"

	"staticbench/internal/parsers"
	"staticbench/testdata/gen"
)

// benchBuilds is two builds of about 2 MB: a megabyte of code with a
// function added in the second and operands rewritten after it, and a
// megabyte of data with a run rewritten every 64 KiB.
func benchBuilds() (Input, Input) {
	code := gen.CodeX64(1<<20, 5)
	data := gen.Random(1<<20, 6)
	code2 := slices.Concat(code[:300_000], gen.CodeX64(700, 9), code[300_000:])
	for at := 400_000; at < len(code2)-8; at += 50_000 {
		code2[at] ^= 0x33
	}
	data2 := gen.Mutate(data, 16, 7)
	mk := func(code, data []byte) Input {
		b := gen.PE(gen.PE64, gen.Section(".text", code), gen.Section(".data", data), gen.Imports("KERNEL32.dll", "VirtualAlloc"))
		in := Input{Data: b}
		in.File, _ = parsers.Parse(b)
		return in
	}
	return mk(code, data), mk(code2, data2)
}

// BenchmarkRun2MB is a whole diff of two 2 MB builds: the sections
// hashed, aligned and diffed (one of them moved by an insertion), the
// whole-file TLSH of each, and their strings.
func BenchmarkRun2MB(b *testing.B) {
	x, y := benchBuilds()
	b.SetBytes(int64(len(x.Data) + len(y.Data)))
	for b.Loop() {
		if _, err := Run(context.Background(), x, y); err != nil {
			b.Fatal(err)
		}
	}
}

// BenchmarkBytesMoved is the byte diff alone of a megabyte of code
// against a copy with 700 bytes added a third of the way in.
func BenchmarkBytesMoved(b *testing.B) {
	code := gen.CodeX64(1<<20, 5)
	code2 := slices.Concat(code[:300_000], gen.CodeX64(700, 9), code[300_000:])
	b.SetBytes(int64(len(code)))
	for b.Loop() {
		Bytes(code, code2)
	}
}

// BenchmarkClassify is reading both sides of a megabyte of changed code
// as instructions and sorting its changes into moved addresses and
// changes of the code: what the diff of a changed
// executable section costs over its byte diff.
func BenchmarkClassify(b *testing.B) {
	x, y := benchBuilds()
	sa, _, _ := sectionsOf(context.Background(), &x)
	sb, _, _ := sectionsOf(context.Background(), &y)
	ops, _ := Bytes(sa[0].raw, sb[0].raw)
	b.SetBytes(int64(len(sa[0].raw) + len(sb[0].raw)))
	for b.Loop() {
		if !classify(&Section{Ops: slices.Clone(ops)}, &sa[0], &sb[0]) {
			b.Fatal("not read as instructions")
		}
	}
}
