package stackstr

import (
	"encoding/binary"
	"slices"
	"testing"

	"staticbench/internal/parsers"
	"staticbench/internal/parsers/obj"
	"staticbench/testdata/gen"
)

func xor55(s string) []byte {
	b := []byte(s)
	for i := range b {
		b[i] ^= 0x55
	}
	return b
}

// pe32 builds a PE32 of .text and .rdata. code is given .rdata's VA, so
// it is built twice: the layout does not depend on the bytes.
func pe32(t *testing.T, rdata []byte, code func(rdataVA uint32) []byte) ([]byte, *obj.File, obj.Section, obj.Section) {
	t.Helper()
	var va uint32
	for range 2 {
		data := gen.PE(gen.PE32, gen.Section(".text", append(code(va), make([]byte, 64)...)), gen.Section(".rdata", rdata))
		f, err := parsers.Parse(data)
		if err != nil {
			t.Fatal(err)
		}
		text, _ := f.Section(".text")
		rd, ok := f.Section(".rdata")
		v, ok2 := f.Space().OffsetToVA(rd.Offset)
		if !ok || !ok2 {
			t.Fatal("no .rdata")
		}
		if uint32(v) == va { //nolint:gosec // a PE32 address
			return data, f, text, rd
		}
		va = uint32(v) //nolint:gosec // a PE32 address
	}
	t.Fatal("the layout moved")
	return nil, nil, obj.Section{}, obj.Section{}
}

// A long name's first 16 bytes come from the file's data through an SSE
// register, XORed with a mask on the way, and its tail from immediate
// stores of another run (gallium_tool's
// NtQueryInformationProcess). join reads the whole name, and says where
// the file holds it: the data, then the instructions.
func TestJoinDataHead(t *testing.T) {
	rdata := append(xor55("NtQueryInformati"), slices.Repeat([]byte{0x55}, 16)...)
	for _, tc := range []struct {
		name         string
		tail         func(string) []byte
		key, dataKey byte
	}{
		{"tail under the key, for a loop to decode", xor55, 0x55, 0},
		{"tail as text", func(s string) []byte { return []byte(s) }, 0, 0x55},
	} {
		var tailAt, storeAt int
		data, f, text, rd := pe32(t, rdata, func(va uint32) []byte {
			abs := func(v uint32) []byte { return binary.LittleEndian.AppendUint32(nil, v) }
			c := []byte{0x55, 0x89, 0xe5}                             // push ebp; mov ebp, esp
			c = append(append(c, 0x66, 0x0f, 0x6f, 0x0d), abs(va)...) // movdqa xmm1, [head]
			tailAt = len(c)
			c = append(append(c, 0xc7, 0x45, 0xe0), tc.tail("onPr")...)        // mov dword [ebp-0x20], …
			c = append(append(c, 0xc7, 0x45, 0xe4), tc.tail("oces")...)        // mov dword [ebp-0x1c], …
			c = append(append(c, 0x66, 0xc7, 0x45, 0xe8), tc.tail("s\x00")...) // mov word [ebp-0x18], …
			c = append(c, slices.Repeat([]byte{0x90}, 40)...)                  // another run
			c = append(append(c, 0x66, 0x0f, 0x6f, 0x05), abs(va+16)...)       // movdqa xmm0, [mask]
			c = append(c, 0x66, 0x0f, 0xef, 0xc8)                              // pxor xmm1, xmm0
			storeAt = len(c)
			return append(c, 0xf3, 0x0f, 0x7f, 0x4d, 0xd0, 0xc3) // movdqu [ebp-0x30], xmm1; ret
		})
		r := Find(data, f, nil)
		i := slices.IndexFunc(r.Strings, func(s String) bool { return s.Text == "NtQueryInformationProcess" })
		if i < 0 {
			t.Fatalf("%s: not joined: %+v", tc.name, r.Strings)
		}
		s := r.Strings[i]
		want := []Piece{
			{Off: rd.Offset, Len: 16, Data: true},
			{Off: text.Offset + int64(tailAt), Len: 20},
			{Off: text.Offset + int64(storeAt), Len: 5},
		}
		if !slices.Equal(s.Parts, want) || s.Key != tc.key || s.DataKey != tc.dataKey || s.Off != want[1].Off {
			t.Errorf("%s: parts %+v key %#x data key %#x off %#x, want %+v", tc.name, s.Parts, s.Key, s.DataKey, s.Off, want)
		}
		if tc.key == 0 {
			continue
		}
		// FLOSS reports such a name too: Locate finds the same ranges.
		ps, kind, key, ok := r.Locate([]byte("NtQueryInformationProcess"), 0, ^uint64(0))
		if !ok || kind != KeyXOR || key != 0x55 || !slices.Equal(ps, want) {
			t.Errorf("Locate: %+v %s %#x %v", ps, kind, key, ok)
		}
	}
}

// A plain copy of the file's data to the stack is a static string, not
// a built one: no string, though its frame is kept for Locate.
func TestPlainDataCopyIsNoString(t *testing.T) {
	data, f, _, rd := pe32(t, []byte("a plain literal!"), func(va uint32) []byte {
		c := []byte{0x55, 0x89, 0xe5}
		c = append(binary.LittleEndian.AppendUint32(append(c, 0x0f, 0x10, 0x05), va), 0x0f, 0x11, 0x45, 0xd0) // movups xmm0, [lit]; movups [ebp-0x30], xmm0
		return append(c, 0xc3)
	})
	r := Find(data, f, nil)
	if len(r.Strings) != 0 {
		t.Errorf("strings: %+v", r.Strings)
	}
	ps, _, key, ok := r.Locate([]byte("plain literal"), 0, ^uint64(0))
	if !ok || key != 0 || len(ps) < 1 || ps[0] != (Piece{Off: rd.Offset + 2, Len: 13, Data: true}) {
		t.Errorf("Locate: %+v key %#x %v", ps, key, ok)
	}
}

// Other instructions between a string's stores end the run: its bytes
// are in two frames, and Locate reads them as one image of the stack.
func TestLocateAcrossRuns(t *testing.T) {
	c := []byte{0x55, 0x89, 0xe5}
	store := func(disp byte, s string) { c = append(append(c, 0xc7, 0x45, disp), xor55(s)...) }
	store(0xd0, "GetD")
	store(0xd4, "ateF")
	c = append(c, slices.Repeat([]byte{0x90}, MaxGap+8)...)
	second := len(c)
	store(0xd8, "orma")
	store(0xdc, "tW\x00\x00")
	c = append(c, 0xc3)
	data, f, text, _ := pe32(t, []byte("unused"), func(uint32) []byte { return c })
	r := Find(data, f, nil)
	if len(r.Frames) != 2 {
		t.Fatalf("frames %d, want the two runs'", len(r.Frames))
	}
	ps, kind, key, ok := r.Locate([]byte("GetDateFormatW"), 0, ^uint64(0))
	want := []Piece{{Off: text.Offset + 3, Len: 14}, {Off: text.Offset + int64(second), Len: 14}}
	if !ok || kind != KeyXOR || key != 0x55 || !slices.Equal(ps, want) {
		t.Errorf("Locate: %+v %s %#x %v, want %+v", ps, kind, key, ok, want)
	}
}

// LocateData finds a string in the data a function refers to: a part of
// one literal, the parts of two, or one under a key; nothing outside the
// function, and no part shorter than MinLen characters.
func TestLocateData(t *testing.T) {
	wide := func(s string) []byte {
		var b []byte
		for _, c := range []byte(s) {
			b = append(b, c, 0)
		}
		return b
	}
	lit := slices.Concat(wide("\\win.com\x00"), make([]byte, 6), wide("\\system32\\tapi32.dll\x00"), make([]byte, 6), wide("\\notepad.exe\x00"), xor55("secret-config"))
	r := &Result{
		chunks: []chunk{{off: 0x1000, b: lit}},
		reads:  []read{{at: 0x401010, off: 0x1000}, {at: 0x401020, off: 0x1000 + 24}, {at: 0x401030, off: 0x1000 + 72}, {at: 0x401040, off: 0x1000 + 98}},
	}
	ps, _, key, ok := r.LocateData(wide("\\tapi32"), 2, 0x401000, 0x401100)
	if !ok || key != 0 || !slices.Equal(ps, []Piece{{Off: 0x1000 + 24 + 18, Len: 14, Data: true}}) {
		t.Errorf("a part of a literal: %+v %v", ps, ok)
	}
	ps, _, _, ok = r.LocateData(wide("\\win.com\\notepad"), 2, 0x401000, 0x401100)
	if !ok || !slices.Equal(ps, []Piece{{Off: 0x1000, Len: 16, Data: true}, {Off: 0x1000 + 72, Len: 16, Data: true}}) {
		t.Errorf("the parts of two: %+v %v", ps, ok)
	}
	ps, kind, key, ok := r.LocateData([]byte("secret-config"), 1, 0x401000, 0x401100)
	if !ok || kind != KeyXOR || key != 0x55 || !slices.Equal(ps, []Piece{{Off: 0x1000 + 98, Len: 13, Data: true}}) {
		t.Errorf("under a key: %+v %s %#x %v", ps, kind, key, ok)
	}
	if _, _, _, ok := r.LocateData(wide("\\tapi32"), 2, 0x401000, 0x40100f); ok {
		t.Error("found in data the range does not refer to")
	}
	if _, _, _, ok := r.LocateData(wide("\\win.comXY\\notepad"), 2, 0x401000, 0x401100); ok {
		t.Error("covered a string with a part of two characters missing")
	}
	if _, _, _, ok := (*Result)(nil).LocateData([]byte("anything"), 1, 0, 1); ok {
		t.Error("a nil result found something")
	}
}
