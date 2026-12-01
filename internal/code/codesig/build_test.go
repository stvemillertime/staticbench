package codesig

import (
	"encoding/binary"
	"testing"
)

// MaskFrame keeps an immediate and wildcards a displacement: the
// immediates of a stack string's stores are its characters, and the
// displacements are where this build's frame has them.
func TestNormalizeFrame(t *testing.T) {
	cases := []struct{ arch, in, want string }{
		{"x86_64", "C7 45 FC 63 6D 64 2E", "C7 45 ?? 63 6D 64 2E"},
		{"x86_64", "C6 44 24 20 41", "C6 44 24 ?? 41"},
		{"x86_64", "C7 84 24 00 01 00 00 63 6D 64 2E", "C7 84 24 ?? ?? ?? ?? 63 6D 64 2E"},
		{"x86_64", "48 B8 6B 65 72 6E 65 6C 33 32", "48 B8 6B 65 72 6E 65 6C 33 32"},
		{"x86_64", "48 89 45 E0", "48 89 45 ??"},
		{"x86_64", "66 0F 6F 05 10 20 00 00", "66 0F 6F 05 ?? ?? ?? ??"}, // movdqa xmm0, [rip+d]
		{"x86_64", "0F 11 44 24 30", "0F 11 44 24 ??"},
		{"x86_64", "E8 10 20 30 40", "E8 ?? ?? ?? ??"},
		{"x86", "C7 45 FC 63 6D 64 2E", "C7 45 ?? 63 6D 64 2E"},
		{"x86", "66 0F 6F 05 00 20 40 00", "66 0F 6F 05 ?? ?? ?? ??"}, // movdqa xmm0, [abs]
		{"x86", "A1 00 10 40 00", "A1 ?? ?? ?? ??"},
		{"x86", "68 63 6D 64 00", "68 63 6D 64 00"},
	}
	for _, c := range cases {
		b := unhex(t, c.in)
		n := Normalizer{Arch: c.arch, Level: MaskFrame}
		p, st := n.Inst(b, 0x401000)
		if got := p.Hex(); got != c.want || p.Len() != len(b) || st.Insts != 1 {
			t.Errorf("%s %s: %q, want %q (%+v)", c.arch, c.in, got, c.want, st)
		}
		if !p.Match(b) {
			t.Errorf("%s %s: does not match its bytes", c.arch, c.in)
		}
	}
	// An immediate that is an address of the image is wildcarded, unless
	// its bytes read as text: they are then taken for characters.
	image := func(v uint64) bool { return v >= 0x400000 && v < 0x500000 }
	for _, c := range []struct{ arch, in, want string }{
		{"x86_64", "BF D1 04 41 00", "BF ?? ?? ?? ??"},             // mov edi, 0x4104d1
		{"x86", "68 D1 04 41 00", "68 ?? ?? ?? ??"},                // push 0x4104d1
		{"x86", "C7 45 F0 58 00 40 00", "C7 45 ?? 58 00 40 00"},    // u"X@"
		{"x86_64", "B9 25 73 00 00", "B9 25 73 00 00"},             // "%s"
		{"x86_64", "48 B8 D1 04 41 00 00 00 00 00", "48 B8 [8]"},   // movabs rax, 0x4104d1
		{"x86_64", "C7 45 F0 D1 04 41 00", "C7 45 [5]"},            // an address stored
		{"x86_64", "C7 45 F0 D1 04 41 7F", "C7 45 ?? D1 04 41 7F"}, // not of the image
	} {
		b := unhex(t, c.in)
		n := Normalizer{Arch: c.arch, Level: MaskFrame, IsAddr: image}
		if p, _ := n.Inst(b, 0x401000); p.Hex() != c.want || !p.Match(b) {
			t.Errorf("%s %s: %q, want %q", c.arch, c.in, p.Hex(), c.want)
		}
	}
	if l, err := ParseLevel("frame"); err != nil || l != MaskFrame || l.String() != "frame" {
		t.Errorf("ParseLevel: %v %v", l, err)
	}
	// The level is no stop of the cycle a code signature has.
	for _, l := range []Level{MaskOperands, MaskAddresses, MaskFrame} {
		for _, step := range []int{1, -1} {
			if l.Next(step) == MaskFrame {
				t.Errorf("%v.Next(%d) is frame", l, step)
			}
		}
	}
}

// stackBuild is a string built on an x64 stack: two dword stores, an
// unrelated lea, a byte store, an SSE load from the file's data and its
// store. disp shifts the frame and rip moves the data.
func stackBuild(disp byte, rip uint32, between []byte) []byte {
	b := []byte{0xC7, 0x45, 0xE0 + disp, 'c', 'm', 'd', '.'}
	b = append(b, 0xC7, 0x45, 0xE4+disp, 'e', 'x', 'e', ' ')
	b = append(b, between...)
	b = append(b, 0xC6, 0x45, 0xE8+disp, '/')
	b = append(b, 0x66, 0x0F, 0x6F, 0x05)
	b = binary.LittleEndian.AppendUint32(b, rip)
	return append(b, 0x0F, 0x11, 0x44, 0x24, 0x30+disp, 0x90)
}

// A stack string's pattern matches the next build: the frame moved, the
// data moved, and the instruction between the stores is another one of
// the same length.
func TestBuildPattern(t *testing.T) {
	lea := unhex(t, "48 8D 4D E0 E8 10 00 00 00") // lea rcx, [rbp-0x20]; call
	a := stackBuild(0, 0x2010, lea)
	n := Normalizer{Arch: "x86_64"} // its level is not the one used
	p, st := n.BuildPattern(a, 0x401000)
	if p.Len() != len(a) || !p.Match(a) || st.Insts != 8 {
		t.Fatalf("pattern %q (%+v)", p.Hex(), st)
	}
	tp, _ := p.Trim()
	const want = "C7 45 ?? 63 6D 64 2E C7 45 ?? 65 78 65 20 [9] C6 45 ?? 2F 66 0F 6F 05 ?? ?? ?? ?? 0F 11 44 24"
	if got := tp.Hex(); got != want {
		t.Errorf("pattern\n got %s\nwant %s", got, want)
	}
	other := unhex(t, "48 8B 55 10 E8 77 66 55 00") // mov rdx, [rbp+0x10]; call
	if b := stackBuild(8, 0x7F40, other); !p.Match(b) {
		t.Error("the next build does not match")
	}
	// The exact bytes, what the cart wrote before, do not.
	if fixed(a).Match(stackBuild(8, 0x2010, lea)) {
		t.Error("the exact bytes match a moved frame")
	}
	// Another string does not match.
	c := stackBuild(0, 0x2010, lea)
	c[3] = 'C'
	if p.Match(c) {
		t.Error("another string matches")
	}
}

func TestBuildPatternX86(t *testing.T) {
	// mov eax, "cmd."; mov [ebp-8], eax; push ebx; mov byte [esp+4], 0
	b := unhex(t, "B8 63 6D 64 2E 89 45 F8 53 C6 44 24 04 00")
	n := Normalizer{Arch: "x86"}
	p, _ := n.BuildPattern(b, 0x401000)
	if got, want := p.Hex(), "B8 63 6D 64 2E 89 45 ?? ?? C6 44 24 ?? 00"; got != want {
		t.Errorf("got %s, want %s", got, want)
	}
}

func TestBuildPatternARM64(t *testing.T) {
	word := func(ws ...uint32) []byte {
		var b []byte
		for _, w := range ws {
			b = binary.LittleEndian.AppendUint32(b, w)
		}
		return b
	}
	// movz w8, #0x6d63; movk w8, #0x2e64, lsl 16; add x0, sp, #16;
	// str w8, [sp, #16]; strb wzr, [sp, #20]; ldr w9, [sp, #16]
	a := word(0x528DAC68, 0x72A5CC88, 0x910043E0, 0xB90013E8, 0x390053FF, 0xB94013E9)
	n := Normalizer{Arch: "arm64"}
	p, st := n.BuildPattern(a, 0x100000)
	if p.Len() != len(a) || !p.Match(a) || st.Insts != 6 {
		t.Fatalf("pattern %q (%+v)", p.Hex(), st)
	}
	// The immediates are whole, the add and the load are skipped.
	for i, fixedWord := range []bool{true, true, false, false, false, false} {
		got := p.Slice(4*i, 4*i+4).Fixed() == 4
		if got != fixedWord {
			t.Errorf("word %d: fixed %v in %q", i, got, p.Hex())
		}
	}
	if p.Slice(8, 12).Fixed() != 0 || p.Slice(20, 24).Fixed() != 0 {
		t.Errorf("the add or the load is kept: %q", p.Hex())
	}
	if p.Slice(12, 16).Fixed() == 0 || p.Slice(16, 20).Fixed() == 0 {
		t.Errorf("a store is skipped: %q", p.Hex())
	}
	// The frame moved by 16: str w8, [sp, #32]; strb wzr, [sp, #36].
	b := word(0x528DAC68, 0x72A5CC88, 0x910083E0, 0xB90023E8, 0x390093FF, 0xB94023E9)
	if !p.Match(b) {
		t.Errorf("a moved frame does not match %q", p.Hex())
	}
}

// Stretches of code that lie apart are one pattern with a bounded jump
// over the gap, as Build writes a gap between blocks; a stretch's
// wildcards stay, and the pattern's ends are trimmed.
func TestJoin(t *testing.T) {
	pat := func(s string) Pattern { // "." is a wildcard byte
		p := fixed([]byte(s))
		for i, c := range s {
			if c == '.' {
				p.wild(i, i+1)
			}
		}
		return p
	}
	for _, c := range []struct {
		ps   []string
		gaps []int
		want string
		n, f int
	}{
		{[]string{"ab.cd"}, []int{0}, "61 62 ?? 63 64", 5, 4},
		{[]string{".ab.", "cd"}, []int{0, 0}, "61 62 ?? 63 64", 5, 4},
		{[]string{"ab", "cd"}, []int{0, 40}, "61 62 [30-50] 63 64", 34, 4},
		{[]string{"ab.", "......", ".cd."}, []int{0, 8, 8}, "61 62 ?? [6-12] [6] [6-12] ?? 63 64", 24, 4},
		{[]string{"..", "ab"}, []int{0, 16}, "61 62", 2, 2},
		{[]string{"..", ".."}, []int{0, 16}, "", 0, 0},
	} {
		var ps []Pattern
		for _, s := range c.ps {
			ps = append(ps, pat(s))
		}
		hex, n, f, _ := Join(ps, c.gaps)
		if hex != c.want || n != c.n || f != c.f {
			t.Errorf("%q %v: %q, %d bytes, %d fixed; want %q, %d, %d", c.ps, c.gaps, hex, n, f, c.want, c.n, c.f)
		}
	}
}
