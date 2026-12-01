package stackstr

import (
	"context"
	"slices"
	"testing"

	"staticbench/internal/code/funcmap"
	"staticbench/internal/parsers"
	"staticbench/testdata/gen"
)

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
	r := Find(data, f, m)
	got := map[string]String{}
	for _, s := range r.Strings {
		got[s.Text] = s
	}
	for _, want := range in.Stack {
		s, ok := got[want]
		if !ok {
			t.Errorf("missing %q; got %+v", want, r.Strings)
			continue
		}
		if !s.HasFunc || s.Func != in.Main || s.VA < in.Main || s.VA >= in.Main+0x180 || s.Stores < 2 {
			t.Errorf("%q: %+v", want, s)
		}
		enc := EncASCII
		if want == "kernel32" {
			enc = EncUTF16LE
		}
		if s.Enc != enc {
			t.Errorf("%q encoding %s", want, s.Enc)
		}
	}
	// The filler code (random compiler-shaped stores of small values)
	// builds no strings.
	if len(r.Strings) != len(in.Stack) {
		t.Errorf("%d strings, want %d: %+v", len(r.Strings), len(in.Stack), r.Strings)
	}
}

// x86: esp/ebp stores, no REX; a store of one dword is a constant.
func TestX86AndConstants(t *testing.T) {
	code := []byte{
		0x55, 0x89, 0xe5, // push ebp; mov ebp, esp
		0xc7, 0x45, 0xf0, 'n', 'e', 't', ' ', // mov dword [ebp-0x10], "net "
		0xc7, 0x45, 0xf4, 'u', 's', 'e', 'r', // mov dword [ebp-0xc], "user"
		0xc6, 0x45, 0xf8, 0, // mov byte [ebp-8], 0
		0x90, 0x90,
		0xc7, 0x44, 0x24, 0x10, 'a', 'b', 'c', 'd', // one store: a constant
		0xc3,
	}
	data := gen.PE(gen.PE32, gen.Section(".text", append(code, make([]byte, 64)...)))
	f, err := parsers.Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	r := Find(data, f, nil)
	if len(r.Strings) != 1 || r.Strings[0].Text != "net user" || r.Strings[0].HasFunc {
		t.Fatalf("got %+v", r.Strings)
	}
	s, _ := f.Section(".text")
	// The two stores that write its characters: not the NUL's store.
	if r.Strings[0].Off != s.Offset+3 || r.Strings[0].Len != 14 {
		t.Errorf("span %d+%d, want %d+14", r.Strings[0].Off, r.Strings[0].Len, s.Offset+3)
	}
}

// Two strings built in one run each get the range of their own stores:
// Enter on one shows its instructions, not both's.
func TestSpanPerString(t *testing.T) {
	code := []byte{
		0x55, 0x89, 0xe5, // push ebp; mov ebp, esp
		0xc7, 0x45, 0xd0, 'c', 'm', 'd', '.', // mov dword [ebp-0x30], "cmd."
		0xc7, 0x45, 0xd4, 'e', 'x', 'e', 0, // mov dword [ebp-0x2c], "exe\0"
		0xc7, 0x45, 0xe0, 'n', 'e', 't', ' ', // mov dword [ebp-0x20], "net "
		0xc7, 0x45, 0xe4, 'u', 's', 'e', 'r', // mov dword [ebp-0x1c], "user"
		0xc6, 0x45, 0xe8, 0, // mov byte [ebp-0x18], 0
		0xc3,
	}
	data := gen.PE(gen.PE32, gen.Section(".text", append(code, make([]byte, 64)...)))
	f, err := parsers.Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	r := Find(data, f, nil)
	s, _ := f.Section(".text")
	want := map[string][2]int64{"cmd.exe": {s.Offset + 3, 14}, "net user": {s.Offset + 17, 14}}
	if len(r.Strings) != len(want) {
		t.Fatalf("got %+v", r.Strings)
	}
	for _, x := range r.Strings {
		if w, ok := want[x.Text]; !ok || x.Off != w[0] || x.Len != w[1] {
			t.Errorf("%q span %d+%d, want %v", x.Text, x.Off, x.Len, w)
		}
	}
}

// A run breaks at a gap of more than MaxGap bytes and at a change of
// frame register.
func TestRunBreaks(t *testing.T) {
	st := func(disp byte, w string) []byte { return append([]byte{0xc7, 0x44, 0x24, disp}, w...) }
	var code []byte
	code = append(code, st(0x20, "abcd")...)
	code = append(code, make([]byte, MaxGap+1)...)
	code = append(code, st(0x24, "efgh")...)
	code = append(code, 0xc7, 0x45, 0x10, 'i', 'j', 'k', 'l') // [rbp+0x10]: another frame
	code = append(code, 0xc3)
	data := gen.PE(gen.PE64, gen.Section(".text", code))
	f, _ := parsers.Parse(data)
	if r := Find(data, f, nil); len(r.Strings) != 0 {
		t.Errorf("broken runs gave %+v", r.Strings)
	}
}

// Compiler-shaped ARM64 filler and files with no parse give nothing,
// without a fault.
func TestOtherArches(t *testing.T) {
	data := gen.ELF(gen.ELF64, gen.AArch64, gen.Section(".text", gen.CodeARM64(4096, 1)))
	f, _ := parsers.Parse(data)
	if r := Find(data, f, nil); len(r.Strings) != 0 {
		t.Errorf("arm64: %+v", r.Strings)
	}
	if r := Find(data, nil, nil); len(r.Strings) != 0 {
		t.Error("nil file")
	}
}

func TestFixtures(t *testing.T) {
	for _, v := range append(gen.Wellformed(), gen.Malformed()...) {
		f, _ := parsers.Parse(v.Data)
		r := Find(v.Data, f, nil)
		for _, s := range r.Strings {
			if s.Off < 0 || s.Len <= 0 || s.Off+s.Len > int64(len(v.Data)) || len(s.Text) < MinLen {
				t.Errorf("%s: %+v", v.Name, s)
			}
		}
	}
}

// TestARM64: movz/movk runs stored off sp and x29 rebuild an ASCII and a
// UTF-16LE string; the hash constants and the frame setup build nothing.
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
	r := Find(data, f, m)
	var got []string
	for _, s := range r.Strings {
		got = append(got, s.Text+"/"+s.Enc)
		if !s.HasFunc || s.Func != in.Main || s.Stores < MinStores {
			t.Errorf("%q: func %#x (%v), %d stores", s.Text, s.Func, s.HasFunc, s.Stores)
		}
	}
	want := []string{in.Strings[0] + "/" + EncASCII, in.Strings[1] + "/" + EncUTF16LE}
	if !slices.Equal(got, want) {
		t.Errorf("strings %q, want %q", got, want)
	}
}

// 66 REX.W C7 /0: REX.W overrides the operand-size prefix, so the
// immediate is 4 bytes, sign-extended to 8 (a sample's code had it, and
// the scanner took it for a 2-byte one and read past it).
func TestWordPrefixUnderREXW(t *testing.T) {
	s := scanner{data: []byte{0x66, 0x48, 0xc7, 0x44, 0x24, 0x20, 'a', 'b', 'c', 0x80}, mode: 64}
	st, ok := s.match(0)
	if !ok {
		t.Fatal("no match")
	}
	if want := []byte{'a', 'b', 'c', 0x80, 0xff, 0xff, 0xff, 0xff}; !slices.Equal(st.val, want) || st.end != 10 {
		t.Errorf("val % x end %d, want % x end 10", st.val, st.end, want)
	}
	// Cut short, it is no store (and no panic).
	s.data = s.data[:8]
	if _, ok := s.match(0); ok {
		t.Error("a cut immediate matched")
	}
}

// A string put on the stack under a one-byte key (a tight string's
// encoded form) is no text, but its frame is kept and Locate finds the
// stores that wrote it.
func TestLocateEncoded(t *testing.T) {
	x := func(s string) []byte {
		b := []byte(s)
		for i := range b {
			b[i] ^= 0x55
		}
		return b
	}
	code := []byte{0x55, 0x89, 0xe5} // push ebp; mov ebp, esp
	for i, part := range []string{"Load", "Libr", "aryA"} {
		code = append(code, 0xc7, 0x45, byte(0xd0+4*i)) // mov dword [ebp-0x30+4i], imm32
		code = append(code, x(part)...)
	}
	code = append(code, 0xc3)
	data := gen.PE(gen.PE32, gen.Section(".text", append(code, make([]byte, 64)...)))
	f, err := parsers.Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	r := Find(data, f, nil)
	s, _ := f.Section(".text")
	ps, kind, key, ok := r.Locate([]byte("LoadLibraryA"), 0, ^uint64(0))
	if !ok || len(ps) != 1 || ps[0] != (Piece{Off: s.Offset + 3, Len: 21}) || kind != KeyXOR || key != 0x55 {
		t.Fatalf("Locate: %+v %s %#x %v (frames %d)", ps, kind, key, ok, len(r.Frames))
	}
	// A part of it, as FLOSS sometimes reports: its own stores only.
	if ps, _, _, ok := r.Locate([]byte("LibraryA"), 0, ^uint64(0)); !ok || len(ps) != 1 || ps[0] != (Piece{Off: s.Offset + 10, Len: 14}) {
		t.Errorf("part: %+v %v", ps, ok)
	}
	// Not there, too short to look for, or outside the range asked.
	if _, _, _, ok := r.Locate([]byte("VirtualAlloc"), 0, ^uint64(0)); ok {
		t.Error("found a string no run builds")
	}
	if _, _, _, ok := r.Locate([]byte("Loa"), 0, ^uint64(0)); ok {
		t.Error("looked for three bytes")
	}
	if _, _, _, ok := r.Locate([]byte("LoadLibraryA"), 0, 1); ok {
		t.Error("found it outside the range")
	}
}
