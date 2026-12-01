package cryptoconst

import (
	"context"
	"slices"
	"testing"

	"staticbench/internal/code/funcmap"
	"staticbench/internal/code/xref"
	"staticbench/internal/parsers"
	"staticbench/testdata/gen"
)

func TestTables(t *testing.T) {
	sb := AESSbox()
	if sb[0] != 0x63 || sb[1] != 0x7c || sb[0x53] != 0xed || sb[0xff] != 0x16 {
		t.Errorf("S-box %x %x %x %x", sb[0], sb[1], sb[0x53], sb[0xff])
	}
	// The classic shellcode hashes.
	for name, want := range map[string]uint32{"LoadLibraryA": 0xec0e4e8e, "GetProcAddress": 0x7c0dfcaa} {
		if got := Ror13(name); got != want {
			t.Errorf("ror13(%s) = %#x, want %#x", name, got, want)
		}
	}
	names := map[string]bool{}
	for _, s := range Sigs() {
		if names[s.Name] || len(s.Bytes) < 4 || s.Len < len(s.Bytes) {
			t.Errorf("signature %+v", s)
		}
		names[s.Name] = true
	}
}

func sigName(h Hit) string { return Sigs()[h.Sig].Name }

func TestDetectPE(t *testing.T) {
	data, in := gen.DetectPE()
	f, err := parsers.Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	m, err := funcmap.Build(context.Background(), data, f)
	if err != nil {
		t.Fatal(err)
	}
	x, err := xref.Scan(data, f, m)
	if err != nil {
		t.Fatal(err)
	}
	r := Find(data, f, m, x)
	got := map[string]Hit{}
	for _, h := range r.Hits {
		if _, dup := got[sigName(h)]; dup {
			t.Errorf("%s found twice: %+v", sigName(h), r.Hits)
		}
		got[sigName(h)] = h
	}
	for name, want := range map[string]struct {
		va    uint64
		code  bool
		funcs []uint64
	}{
		"AES S-box":             {in.Sbox, false, []uint64{in.Main}},
		"CRC32 table":           {in.CRC, false, []uint64{in.Main, in.Crypt}},
		"TEA/RC5 golden ratio":  {in.TEA, true, []uint64{in.Main}},
		"ror13(LoadLibraryA)":   {in.Ror13, true, []uint64{in.Main}},
		"FNV-1 32 offset basis": {in.FNV, true, []uint64{in.Main}},
		"MurmurHash2 m":         {in.Murmur, true, []uint64{in.Crypt}},
	} {
		h, ok := got[name]
		if !ok {
			t.Errorf("missing %s", name)
			continue
		}
		if h.VA != want.va || h.Code != want.code || len(h.Funcs) != len(want.funcs) {
			t.Errorf("%s: %+v, want VA %#x funcs %#x", name, h, want.va, want.funcs)
			continue
		}
		for i := range h.Funcs {
			if h.Funcs[i] != want.funcs[i] {
				t.Errorf("%s funcs %#x, want %#x", name, h.Funcs, want.funcs)
			}
		}
	}
	if h := got["CRC32 table"]; h.Len != 1024 || h.Refs != 2 {
		t.Errorf("CRC table %+v", h)
	}
	if len(got) != 6 {
		t.Errorf("%d kinds of hits: %+v", len(got), r.Hits)
	}
}

// An immediate's bytes that do not end an instruction are not a hit;
// the same bytes in data are not an immediate.
func TestImmediateMustEndInstruction(t *testing.T) {
	code := []byte{0x90, 0xb9, 0x79, 0x37, 0x9e, 0x90, 0x90, 0xb8, 0xb9, 0x79, 0x37, 0x9e, 0xc3}
	// The first copy is "b9 79 37 9e" after a nop: mov ecx, imm32 would
	// need 4 more bytes, so only the second (mov eax, 0x9e3779b9) counts.
	data := gen.PE(gen.PE64, gen.Section(".text", code), gen.Section(".data", []byte{0xb9, 0x79, 0x37, 0x9e}))
	f, _ := parsers.Parse(data)
	r := Find(data, f, nil, nil)
	n := 0
	for _, h := range r.Hits {
		if sigName(h) == "TEA/RC5 golden ratio" {
			n++
			s, _ := f.Section(".text")
			if h.Off != s.Offset+8 {
				t.Errorf("hit at %d, want %d", h.Off, s.Offset+8)
			}
		}
	}
	if n != 1 {
		t.Errorf("%d hits: %+v", n, r.Hits)
	}
}

func TestNoParseAndFixtures(t *testing.T) {
	sb := AESSbox()
	r := Find(append([]byte("junk"), sb[:]...), nil, nil, nil)
	if len(r.Hits) != 1 || r.Hits[0].Off != 4 || len(r.Hits[0].Funcs) != 0 {
		t.Errorf("raw: %+v", r.Hits)
	}
	for _, v := range append(gen.Wellformed(), gen.Malformed()...) {
		f, _ := parsers.Parse(v.Data)
		for _, h := range Find(v.Data, f, nil, nil).Hits {
			if h.Off < 0 || h.Off+h.Len > int64(len(v.Data)) {
				t.Errorf("%s: %+v", v.Name, h)
			}
		}
	}
}

// TestARM64: immediates built with movz/movk are found and linked to
// the function holding them; the CRC table is linked to both functions
// through their ADRP pairs.
func TestARM64(t *testing.T) {
	data, in := gen.DetectARM64()
	f, err := parsers.Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	m, err := funcmap.Build(context.Background(), data, f)
	if err != nil {
		t.Fatal(err)
	}
	x, err := xref.Scan(data, f, m)
	if err != nil {
		t.Fatal(err)
	}
	r := Find(data, f, m, x)
	got := map[string]Hit{}
	for _, h := range r.Hits {
		got[sigName(h)] = h
	}
	for name, want := range map[string]struct {
		va    uint64
		n     int64
		funcs []uint64
	}{
		"ror13(LoadLibraryA)":   {in.Ror13, 8, []uint64{in.Main}},
		"FNV-1 64 offset basis": {in.FNV, 16, []uint64{in.Main}},
		"CRC32 table":           {in.CRC, 1024, []uint64{in.Main, in.Other}},
	} {
		h, ok := got[name]
		if !ok {
			t.Errorf("%s: not found in %d hits", name, len(r.Hits))
			continue
		}
		if h.VA != want.va || h.Len != want.n || !slices.Equal(h.Funcs, want.funcs) {
			t.Errorf("%s: va %#x len %d funcs %#x; want %#x %d %#x", name, h.VA, h.Len, h.Funcs, want.va, want.n, want.funcs)
		}
	}
	// The stack strings' halfwords and the filler are no constants.
	if len(r.Hits) != 3 {
		for _, h := range r.Hits {
			t.Logf("hit %s at %#x", sigName(h), h.VA)
		}
		t.Errorf("%d hits, want 3", len(r.Hits))
	}
	// A partial build (movz alone) is not the constant.
	part := gen.ELF(gen.ELF64, gen.AArch64, gen.Section(".text", []byte{0xc8, 0xd1, 0x89, 0x52, 0xc0, 0x03, 0x5f, 0xd6}))
	pf, _ := parsers.Parse(part)
	if r := Find(part, pf, nil, nil); len(r.Hits) != 0 {
		t.Errorf("movz alone: %+v", r.Hits)
	}
}
