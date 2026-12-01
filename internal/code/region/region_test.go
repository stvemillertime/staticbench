package region

import (
	"bytes"
	"compress/flate"
	"strings"
	"testing"

	"staticbench/internal/parsers"
	"staticbench/testdata/gen"
)

// TestThresholds holds the classifier's signals apart on generated code
// and on the data that looks most like it: random and compressed bytes,
// ASCII and UTF-16 text, a pointer table.
func TestThresholds(t *testing.T) {
	x64 := scorer{arch: "x86_64", mode: 64}
	arm := scorer{arch: "arm64", arm: true}
	var z bytes.Buffer
	w, _ := flate.NewWriter(&z, 9)
	_, _ = w.Write(gen.CodeX64(200000, 3))
	_ = w.Close()
	text := []byte(strings.Repeat("The quick brown fox jumps over the lazy dog. kernel32.dll GetProcAddress ", 40))
	wide := make([]byte, 0, 2*len(text))
	for _, c := range text {
		wide = append(wide, c, 0)
	}
	ptrs := make([]byte, 4096)
	for i := 0; i+8 <= len(ptrs); i += 8 {
		ptrs[i], ptrs[i+1], ptrs[i+2], ptrs[i+4] = byte(i*7), byte(i>>3), 0x40, 0x01
	}
	type want struct {
		x64, arm bool // code for that decoder
		packed   bool
		text     bool
	}
	for name, c := range map[string]struct {
		b []byte
		w want
	}{
		"x64":    {gen.CodeX64(8192, 1), want{x64: true}},
		"arm64":  {gen.CodeARM64(8192, 1), want{arm: true}},
		"random": {gen.Random(8192, 2), want{packed: true}},
		"flate":  {z.Bytes()[1024 : 1024+8192], want{packed: true}},
		"text":   {text[:2048], want{text: true}},
		"utf16":  {wide[:4096], want{text: true}},
		"ptrs":   {ptrs, want{}},
	} {
		for k := 0; k+MinBlock <= len(c.b); k += MinBlock {
			blk := c.b[k : k+MinBlock]
			var h [256]int
			for _, x := range blk {
				h[x]++
			}
			ent := entropy(&h, len(blk))
			if got := x64.score(blk) >= CodeScore && ent < CodeEntropy && textShare(blk) < TextShare; got != c.w.x64 {
				t.Errorf("%s block %d: x64 code %v (score %.2f)", name, k/MinBlock, got, x64.score(blk))
			}
			if got := arm.score(blk) >= CodeScore && ent < CodeEntropy && textShare(blk) < TextShare; got != c.w.arm {
				t.Errorf("%s block %d: arm64 code %v (score %.2f)", name, k/MinBlock, got, arm.score(blk))
			}
			if got := ent >= PackedEntropy; got != c.w.packed {
				t.Errorf("%s block %d: packed %v (entropy %.2f)", name, k/MinBlock, got, ent)
			}
			if got := textShare(blk) >= TextShare; got != c.w.text {
				t.Errorf("%s block %d: text %v (%.2f)", name, k/MinBlock, got, textShare(blk))
			}
		}
	}
}

// regionPE is a PE32+ with code, text, zero fill, a packed section and an
// overlay holding an embedded PE.
func regionPE(t *testing.T) ([]byte, gen.Layout, int64) {
	t.Helper()
	var lay gen.Layout
	text := []byte(strings.Repeat("Software\\Microsoft\\Windows\\CurrentVersion\\Run %s\x00", 200))
	data := gen.PE(gen.PE64, gen.Section(".text", gen.CodeX64(16384, 7)), gen.Section(".rdata", text),
		gen.Section(".data", make([]byte, 4096)), gen.Section(".ndata", gen.Random(16384, 9)), gen.Record(&lay))
	inner := gen.PE(gen.PE32, gen.Section(".text", gen.CodeX64(2048, 3)))
	at := int64(len(data)) + 512
	data = append(data, make([]byte, 512)...)
	data = append(data, inner...)
	return data, lay, at
}

func TestClassifyPE(t *testing.T) {
	data, lay, inner := regionPE(t)
	f, err := parsers.Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	m := Classify(data, f)
	if m.Arch != "x86_64" || m.BlockSize != MinBlock {
		t.Fatalf("arch %q block %d", m.Arch, m.BlockSize)
	}
	check := func(sec string, want Class) {
		t.Helper()
		s, _ := lay.Section(sec)
		for off := s.Offset; off < s.Offset+s.Size; off += 1024 {
			r, ok := m.At(off)
			if !ok || r.Class != want || r.Section != sec {
				t.Errorf("%s +%#x: %+v, want %s", sec, off-s.Offset, r, want)
				return
			}
		}
	}
	check(".text", Code)
	check(".rdata", Data)
	check(".data", Pad)
	check(".ndata", Packed)
	r, ok := m.At(inner + 100)
	if !ok || r.Class != Payload || r.Off != inner || r.Section != "overlay" || !strings.Contains(r.Why, "MZ/PE") {
		t.Fatalf("payload %+v", r)
	}
	if len(m.Payloads) != 1 || m.Payloads[0].End != int64(len(data)) {
		t.Errorf("payloads %+v (size %d)", m.Payloads, len(data))
	}
	if r, _ := m.At(lay.Sections[0].Offset); !r.Exec || r.Why != "common x86_64 instructions" {
		t.Errorf("text region %+v", r)
	}
	// The regions tile the file.
	var at int64
	for _, r := range m.Regions {
		if r.Off != at || r.End <= r.Off {
			t.Fatalf("regions do not tile at %#x: %+v", at, r)
		}
		at = r.End
	}
	if at != int64(len(data)) {
		t.Errorf("regions end at %#x of %#x", at, len(data))
	}
	s := m.Summary()
	for _, want := range []string{"code", "packed", "1 embedded header"} {
		if !strings.Contains(s, want) {
			t.Errorf("summary %q lacks %q", s, want)
		}
	}
	// Next and Prev step over padding and stop at class changes.
	tx, _ := lay.Section(".text")
	n, ok := m.Next(tx.Offset)
	if !ok || n.Class != Data || n.Section != ".rdata" {
		t.Errorf("next from .text: %+v", n)
	}
	n, ok = m.Next(n.Off)
	if !ok || n.Class != Packed {
		t.Errorf("next from .rdata (over .data's padding): %+v", n)
	}
	p, ok := m.Prev(n.Off)
	if !ok || p.Section != ".rdata" {
		t.Errorf("prev from .ndata: %+v", p)
	}
	if p, ok := m.Prev(tx.Offset + 2000); !ok || p.Off != tx.Offset {
		t.Errorf("prev inside .text: %+v", p)
	}
}

func TestClassifyARM64AndCodeInData(t *testing.T) {
	data := gen.ELF(gen.ELF64, gen.AArch64, gen.Section(".text", gen.CodeARM64(8192, 4)))
	f, err := parsers.Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	m := Classify(data, f)
	s, _ := f.Section(".text")
	if r, ok := m.At(s.Offset + 1024); !ok || r.Class != Code || m.Arch != "arm64" {
		t.Errorf("arm64 text %+v (arch %s)", r, m.Arch)
	}
	// x64 code in a data section is code, and says so.
	data = gen.PE(gen.PE64, gen.Section(".data", gen.CodeX64(8192, 5)))
	f, _ = parsers.Parse(data)
	m = Classify(data, f)
	ds, _ := f.Section(".data")
	if r, ok := m.At(ds.Offset + 1024); !ok || r.Class != Code || r.Exec || r.Why != "code outside an executable section" {
		t.Errorf("code in .data %+v", r)
	}
}

// No parse: blocks are still classified (as x86-64), with no sections.
func TestClassifyRaw(t *testing.T) {
	data := append(gen.CodeX64(4096, 1), gen.Random(4096, 1)...)
	m := Classify(data, nil)
	if r, _ := m.At(100); r.Class != Code {
		t.Errorf("raw code %+v", r)
	}
	if r, _ := m.At(5000); r.Class != Packed {
		t.Errorf("raw random %+v", r)
	}
	if m := Classify(nil, nil); len(m.Regions) != 0 || m.Summary() != "no regions" {
		t.Errorf("empty %+v", m)
	}
}

// Big files get bigger blocks, never more than MaxBlocks.
func TestBlockCap(t *testing.T) {
	data := make([]byte, 8<<20)
	m := Classify(data, nil)
	if len(m.Blocks) > MaxBlocks || m.BlockSize != 4096 {
		t.Errorf("%d blocks of %d", len(m.Blocks), m.BlockSize)
	}
	if len(m.Regions) != 1 || m.Regions[0].Class != Pad {
		t.Errorf("regions %+v", m.Regions)
	}
}

// Every generated fixture, well formed or not, classifies without a
// panic, and its regions tile the file.
func TestFixtures(t *testing.T) {
	for _, v := range append(gen.Wellformed(), gen.Malformed()...) {
		f, _ := parsers.Parse(v.Data)
		m := Classify(v.Data, f)
		var at int64
		for _, r := range m.Regions {
			if r.Off != at {
				t.Fatalf("%s: gap at %#x", v.Name, at)
			}
			at = r.End
		}
		if at != int64(len(v.Data)) {
			t.Errorf("%s: regions end at %d of %d", v.Name, at, len(v.Data))
		}
	}
}

// A fat Mach-O's slices are each scored by their own decoder: the arm64
// slice's code is code, though the first slice is x86-64.
func TestClassifyFatPerSlice(t *testing.T) {
	data := gen.Fat(gen.MachO(gen.X86_64, gen.Section(".text", gen.CodeX64(8192, 2))), gen.MachO(gen.ARM64, gen.Section(".text", gen.CodeARM64(8192, 4))))
	f, err := parsers.Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	m := Classify(data, f)
	for _, sl := range f.Slices {
		s, ok := sl.Section("__text")
		if !ok {
			t.Fatalf("slice %s has no __text", sl.Arch)
		}
		r, ok := m.At(s.Offset + 1024)
		if !ok || r.Class != Code || !strings.Contains(r.Why, archName(sl.Arch)) {
			t.Errorf("slice %s text %+v", sl.Arch, r)
		}
	}
}
