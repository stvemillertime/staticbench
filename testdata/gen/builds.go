package gen

import (
	"encoding/binary"
	"math/rand/v2"
	"slices"
)

// BuildsInfo describes Builds: two builds of one program and what was
// planted between them.
type BuildsInfo struct {
	A, B       []byte
	LayA, LayB Layout

	// TextChanges are the ranges of .text that B has rewritten in place,
	// as {offset, length} into the section. Every byte of each differs.
	TextChanges [][2]int
	// B's .data has DataInsertLen bytes at DataInsertAt that A lacks, and
	// past them the DataChange range of A (offset, length into A's
	// section) rewritten in place, which is DataInsertLen further on in
	// B.
	DataInsertAt, DataInsertLen int
	DataChange                  [2]int

	// Same is a section both have under one name with the same bytes.
	// RenamedA and RenamedB are one section's two names, its bytes the
	// same; DriftA and DriftB another's, with a few runs of its bytes
	// rewritten in B. LoneA and LoneB are sections only one build has.
	Same               string
	RenamedA, RenamedB string
	DriftA, DriftB     string
	LoneA, LoneB       string

	// Kept and KeptWide are strings both builds have (ASCII, UTF-16LE);
	// OnlyA and OnlyB strings one has.
	Kept, KeptWide, OnlyA, OnlyB string
	// ImportBoth, ImportA and ImportB are imports as pe.imports values
	// ("kernel32.dll!VirtualAlloc"): A's and B's lists differ, so their
	// imphashes do. ExportBoth and ExportB are export names.
	ImportBoth, ImportA, ImportB string
	ExportBoth, ExportB          string
	// ResSame and ResChanged are the names of two resources ("RCDATA/1/1033"):
	// one the same in both, one with other bytes in B.
	ResSame, ResChanged string
}

// buildsRich is both builds' Rich header: the toolchain did not change.
var buildsRich = []RichTool{{ID: 0x0109, Build: 33523, Count: 9}, {ID: 0x0105, Build: 33523, Count: 14}}

// Builds makes the fixture: build A and the later build B of one
// generated PE. B has three operands of its code rewritten, forty bytes
// added to its data with one value changed after them, one string and
// one import replaced, an export added, one resource changed, one
// section renamed, one renamed and changed, and one section dropped for
// another. Both are inert; nothing in them is run.
func Builds(seed uint64) BuildsInfo {
	c := BuildsInfo{
		TextChanges:  [][2]int{{0x400, 4}, {0x1000, 8}, {0x1800, 16}},
		DataInsertAt: 2000, DataInsertLen: 40, DataChange: [2]int{4000, 6},
		Same: ".const", RenamedA: ".cfg0", RenamedB: ".cfg1", DriftA: ".pack", DriftB: ".upx9", LoneA: ".olda", LoneB: ".newb",
		Kept:       `Global\{9D21-40BE}-sbbuilds-mutex`,
		KeptWide:   `\\.\pipe\sbbuilds_ctl_40be`,
		OnlyA:      "sbbuilds: config v1 at %s",
		OnlyB:      "sbbuilds: config v2 key %08x at %s",
		ImportBoth: "kernel32.dll!VirtualAlloc", ImportA: "kernel32.dll!CreateFileW", ImportB: "kernel32.dll!WriteFile",
		ExportBoth: "Run", ExportB: "Stop",
		ResSame: "RCDATA/1/1033", ResChanged: "RCDATA/2/1033",
	}
	flip := func(b []byte, at, n int) {
		for i := at; i < at+n; i++ {
			b[i] ^= 0xa5
		}
	}
	textA := CodeX64(0x2000, seed)
	textB := slices.Clone(textA)
	for _, ch := range c.TextChanges {
		flip(textB, ch[0], ch[1])
	}
	dataA := Random(6000, seed^0xd1)
	ins := Random(c.DataInsertLen, seed^0xd2)
	// The added bytes share no end with their neighbours, so the change
	// is exactly where it was planted.
	if ins[0] == dataA[c.DataInsertAt] {
		ins[0] ^= 0xff
	}
	if ins[len(ins)-1] == dataA[c.DataInsertAt-1] {
		ins[len(ins)-1] ^= 0xff
	}
	dataB := slices.Concat(dataA[:c.DataInsertAt], ins, dataA[c.DataInsertAt:])
	flip(dataB, c.DataChange[0]+c.DataInsertLen, c.DataChange[1])

	konst := Random(700, seed^0xc0)
	cfg := Random(512, seed^0xcf)
	pack := Variants(4096, 1, seed^0x9a)[0]
	drift := Mutate(pack, 3, seed^0x9b)
	loneA := Random(1024, seed^0x01)
	loneB := Variants(1024, 1, seed^0x02)[0]
	res1 := Random(300, seed^0x71)
	res2 := Random(300, seed^0x72)
	res2b := slices.Clone(res2)
	flip(res2b, 100, 20)

	build := func(lay *Layout, text, data []byte, own, cfgName, packName string, packed []byte, loneName string, lone []byte,
		imp string, exports []string, r2 []byte) []byte {
		return PE(PE64, Section(".text", text),
			Section(".rdata", Strings([]string{c.Kept, own}, []string{c.KeptWide}).Data),
			Section(".data", data), Section(c.Same, konst), Section(cfgName, cfg), Section(packName, packed), Section(loneName, lone),
			Rich(buildsRich...), Imports("KERNEL32.dll", "VirtualAlloc", imp), Exports("agent.dll", exports...),
			Resource(10, 1, 1033, res1), Resource(10, 2, 1033, r2), Record(lay))
	}
	c.A = build(&c.LayA, textA, dataA, c.OnlyA, c.RenamedA, c.DriftA, pack, c.LoneA, loneA, "CreateFileW", []string{"Run"}, res2)
	c.B = build(&c.LayB, textB, dataB, c.OnlyB, c.RenamedB, c.DriftB, drift, c.LoneB, loneB, "WriteFile", []string{"Run", "Stop"}, res2b)
	return c
}

// RecompiledInfo is the Recompiled fixture: two builds whose code
// differs the way a recompile makes it differ.
type RecompiledInfo struct {
	A, B []byte
	// Small is how many four-byte operands B has rewritten in place (the
	// targets of calls and rip-relative loads: the addresses that
	// moved), and the section's end, whose fill the insertion pushed
	// out. Larger is how many changes of the code its .text has: an
	// insertion, a longer run replaced, and the Flipped and Consts
	// below.
	Small, Larger int
	// Flipped is how many conditional branches B has inverted (jne to
	// je, one byte) and Consts how many constants it loads another value
	// of (mov eax, imm32, one byte of it): changes of the code no longer
	// than a moved address.
	Flipped, Consts int
	// InsertAt and ReplaceAt are where, in A's .text, the insertion goes
	// and the replaced run starts; FirstSmall, FlipAt and ConstAt where
	// the first rewritten operand, the inverted opcodes and the changed
	// constant bytes are.
	InsertAt, ReplaceAt, FirstSmall int
	FlipAt, ConstAt                 []int
}

// Recompiled makes build A and a build B whose .text has sixteen bytes
// inserted near its start, a run of twenty-four bytes replaced, three
// hundred call and rip-relative operands after them rewritten in place,
// four conditional branches inverted and two constants changed: what a
// byte diff of recompiled code is mostly made of, and the short changes
// of the code that hide among it. Both
// are inert; nothing in them is run.
func Recompiled(seed uint64) RecompiledInfo {
	c := RecompiledInfo{Small: 300, Flipped: 4, Consts: 2, InsertAt: 0x100, ReplaceAt: 0x200}
	// The section's end, which the insertion pushed out, is fill: layout,
	// like a moved address.
	c.Small, c.Larger = c.Small+1, 2+c.Flipped+c.Consts
	ta, items := CodeX64Items(40<<10, seed)
	tb := slices.Clone(ta)
	for i := range 24 {
		tb[c.ReplaceAt+i] ^= 0xff
	}
	// Each change stands clear of the one before it, so that none joins
	// its neighbour into one range.
	last, small := 0x400-32, 0
	for k, at := range items {
		end := len(ta)
		if k+1 < len(items) {
			end = items[k+1]
		}
		if at < last+32 || end > len(ta) {
			continue
		}
		op := -1 // the four operand bytes to rewrite
		switch {
		case ta[at] == 0xe8 && end-at == 5: // call rel32
			op = at + 1
		case ta[at] == 0x48 && ta[at+1] == 0x8d && end-at == 7: // lea rcx, [rip+disp32]
			op = at + 3
		case ta[at] == 0x85 && end-at == 4 && len(c.FlipAt) < c.Flipped && small > 20*len(c.FlipAt): // test eax, eax; jne
			tb[at+2] = 0x74
			c.FlipAt = append(c.FlipAt, at+2)
			last = at
		case ta[at] == 0xb8 && end-at == 5 && len(c.ConstAt) < c.Consts && small > 30*len(c.ConstAt): // mov eax, imm32
			tb[at+1] ^= 0x55
			c.ConstAt = append(c.ConstAt, at+1)
			last = at
		}
		if op >= 0 && small < 300 {
			if small == 0 {
				c.FirstSmall = op
			}
			for i := range 4 {
				tb[op+i] ^= 0xff
			}
			small++
			last = at
		}
	}
	if small != 300 || len(c.FlipAt) != c.Flipped || len(c.ConstAt) != c.Consts {
		panic("gen.Recompiled: the code has too few operands to rewrite")
	}
	tb = slices.Concat(tb[:c.InsertAt], Random(16, seed^0x5eed), tb[c.InsertAt:])
	build := func(text []byte) []byte {
		return PE(PE64, Section(".text", text), Section(".rdata", Strings([]string{"sbrecompiled: both builds have this"}, nil).Data),
			Rich(buildsRich...), Imports("KERNEL32.dll", "VirtualAlloc", "Sleep"))
	}
	c.A, c.B = build(ta), build(tb)
	return c
}

// RebuiltInfo is the Rebuilt fixture: two builds of one program whose
// functions differ the way a later version's do.
type RebuiltInfo struct {
	A, B []byte
	// Funcs is how many functions A has, the dispatcher that calls each
	// of the others among them.
	Funcs int
	// Const, Frame, Gone, New, Swapped and SwappedChanged are indexes of
	// A's functions (New: of B's): the ones B loads another constant in
	// (two each), the one whose frame alone grew, the one B lacks, the
	// one only B has, the adjacent pair B has in the other order, and
	// the adjacent pair B has in the other order with a constant
	// changed in each.
	Const          []int
	Frame          int
	Gone, New      int
	Swapped        [2]int
	SwappedChanged [2]int
	// OldConst and NewConst are the values a changed constant has in A
	// and in B.
	OldConst, NewConst uint32
}

// Rebuilt makes build A, a dispatcher and forty position-independent
// functions it calls, and a build B of the same program: eight
// functions load other constants, one has a larger frame, one is gone,
// one is new, two adjacent ones changed places and two more changed
// places and a constant each. Every call of the dispatcher after the
// first change has another target, as a relink gives. Both are inert;
// nothing in them is run.
func Rebuilt(seed uint64) RebuiltInfo {
	c := RebuiltInfo{Const: []int{3, 8, 13, 18, 23, 28, 33, 38}, Frame: 5, Gone: 25, New: 21, Swapped: [2]int{10, 11},
		SwappedChanged: [2]int{30, 31}, OldConst: 0x1111, NewConst: 0x2222}
	r := rand.New(rand.NewPCG(seed, 0x72656275)) //nolint:gosec // fixture filler, not crypto
	u32 := func(v uint32) []byte { return binary.LittleEndian.AppendUint32(nil, v) }
	// A function is its instructions; frame is the size its prologue
	// reserves, which its stack offsets are counted from.
	type fn struct {
		frame byte
		body  [][]byte
	}
	const n = 40
	fns := make([]fn, n)
	for i := range fns {
		f := fn{frame: 0x40}
		for k := range 12 + r.IntN(10) {
			switch {
			case k == 2 || k == 7: // the constants a later build changes
				f.body = append(f.body, append([]byte{0xb8}, u32(c.OldConst)...))
			case r.IntN(3) == 0: // mov dword [rsp+x], imm32
				f.body = append(f.body, append([]byte{0xc7, 0x44, 0x24, byte(8 + 4*r.IntN(8))}, u32(uint32(0x100+r.IntN(1<<20)))...)) //nolint:gosec // small
			case r.IntN(2) == 0: // mov edx, imm32
				f.body = append(f.body, append([]byte{0xba}, u32(uint32(0x10000+r.IntN(1<<24)))...)) //nolint:gosec // small
			default: // add rax, imm32
				f.body = append(f.body, append([]byte{0x48, 0x05}, u32(uint32(1+r.IntN(1<<16)))...)) //nolint:gosec // small
			}
		}
		fns[i] = f
	}
	emit := func(f fn) []byte {
		out := []byte{0x55, 0x48, 0x89, 0xe5, 0x48, 0x83, 0xec, f.frame} // push rbp; mov rbp, rsp; sub rsp, N
		for _, in := range f.body {
			if in[0] == 0xc7 { // a local: its offset grows with the frame
				in = slices.Clone(in)
				in[3] += f.frame - 0x40
			}
			out = append(out, in...)
		}
		out = append(out, 0x48, 0x83, 0xc4, f.frame, 0x5d, 0xc3) // add rsp, N; pop rbp; ret
		for len(out)%16 != 0 {
			out = append(out, 0xcc)
		}
		return out
	}
	// link lays the dispatcher out before the functions and gives each
	// call its target.
	link := func(fs []fn) []byte {
		head := 5*len(fs) + 1
		for head%16 != 0 {
			head++
		}
		var body []byte
		at := make([]int, len(fs))
		for i, f := range fs {
			at[i] = head + len(body)
			body = append(body, emit(f)...)
		}
		out := make([]byte, 0, head+len(body))
		for i := range fs {
			out = append(out, 0xe8)
			out = append(out, u32(uint32(at[i]-(len(out)+4)))...) //nolint:gosec // a rel32
		}
		out = append(out, 0xc3)
		for len(out) < head {
			out = append(out, 0xcc)
		}
		return append(out, body...)
	}
	reconst := func(f fn) fn {
		f.body = slices.Clone(f.body)
		for k, in := range f.body {
			if in[0] == 0xb8 {
				f.body[k] = append([]byte{0xb8}, u32(c.NewConst)...)
			}
		}
		return f
	}
	later := slices.Clone(fns)
	for _, i := range c.Const {
		later[i] = reconst(later[i])
	}
	later[c.Frame].frame = 0x60
	later[c.Swapped[0]], later[c.Swapped[1]] = later[c.Swapped[1]], later[c.Swapped[0]]
	x, y := c.SwappedChanged[0], c.SwappedChanged[1]
	later[x], later[y] = reconst(later[y]), reconst(later[x])
	fresh := fn{frame: 0x40}
	for range 14 {
		fresh.body = append(fresh.body, append([]byte{0xbb}, u32(uint32(0x7000000+r.IntN(1<<20)))...)) //nolint:gosec // small
	}
	// Gone is after New, so taking it out first keeps New's index.
	later = slices.Delete(later, c.Gone, c.Gone+1)
	later = slices.Insert(later, c.New, fresh)
	c.Funcs = n + 1
	build := func(text []byte) []byte {
		return PE(PE64, Section(".text", text), Section(".rdata", Strings([]string{"sbrebuilt: both builds have this"}, nil).Data),
			Rich(buildsRich...), Imports("KERNEL32.dll", "VirtualAlloc", "Sleep"))
	}
	c.A, c.B = build(link(fns)), build(link(later))
	return c
}
