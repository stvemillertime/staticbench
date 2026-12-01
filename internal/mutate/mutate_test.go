package mutate

import (
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"strconv"
	"strings"
	"testing"
	"time"

	"staticbench/internal/rulesets"
)

func one(t *testing.T, id, s string) Out {
	t.Helper()
	m := Lookup(id)
	if m == nil {
		t.Fatalf("no mutation %s", id)
	}
	o := m.Apply(s)
	if len(o) != 1 {
		t.Fatalf("%s(%q): %d patterns, want 1", id, s, len(o))
	}
	return o[0]
}

// TestCerebroOutputs pins outputs to Cerebro's (cerebro.html and the
// README's legacy examples, with the legacy bugs fixed).
func TestCerebroOutputs(t *testing.T) {
	for _, c := range []struct{ id, in, want string }{
		{"flipflop", "kernel32.dll", "eknrle23d.ll"},
		{"reverse", "kernel32.dll", "lld.23lenrek"},
		{"hex", "kernel32.dll", "6b65726e656c33322e646c6c"},
		{"decspace", "kernel32.dll", "107 101 114 110 101 108 51 50 46 100 108 108"},
		{"fallchill", "kernel32.dll", "pvimvo32.woo"},
		{"fallchill", "abcz.dll", "zyxa.woo"}, // the legacy off-by-one skipped a and z
		{"rot13", "kernel32.dll", "xreary32.qyy"},
		{"stackpush", "kernel32.dll", "h.dllhel32hkern"},
		{"stackpush_null", "kernel32.dll", "j\x00h.dllhel32hkern"},
		{"stackpush_null", "cmd.exe", "hexe\x00hcmd."},
		{"stackpush_2null", "cmd.exe", "j\x00hexe\x00hcmd."},
		{"swap4", "abcdefgh", "dcbahgfe"},
		{"halves", "abcdef", "defabc"},
		{"atbash", "Abz", "Zya"},
		{"rot47", "Hello", "w6==@"},
		{"xesc", "AB", `\x41\x42`},
		{"hex0xsp", "AB", "0x41, 0x42"},
		{"oct", "A", `\101`},
		{"percentu", "AB", "%u0041%u0042"},
		{"htmlhex", "A", "&#x41;"},
		{"fromcharcode", "AB", "String.fromCharCode(65,66)"},
		{"vbachr", "AB", "Chr(65) & Chr(66)"},
		{"pschar", "AB", "[char]65+[char]66"},
		{"split_dq", "abcd", `ab"+"cd`},
		{"caret", "cmd", "c^m^d"},
		{"backtick", "invoke", "inv`o`k`e"}, // no ` before n or v (escapes)
		{"b58", "hello", "Cn8eVZg"},
		{"a85", "hello", "BOu!r"},
		{"utf16be", "AB", "\x00A\x00B"},
		{"add1", "AB", "BC"},
		{"rol1", "A", "\x82"},
	} {
		o := one(t, c.id, c.in)
		if o.Kind != Text || string(o.Bytes) != c.want {
			t.Errorf("%s(%q) = %q (kind %d), want %q", c.id, c.in, o.Bytes, o.Kind, c.want)
		}
	}
}

func TestHexOutputs(t *testing.T) {
	for _, c := range []struct{ id, in, want string }{
		{"movebp", "ab", "c6 (45 | 85) [1-4] 61 [0-24] c6 (45 | 85) [1-4] 62"},
		{"smallstack", "ab", "c6 (45 | 85 | 04 24 | 44 24 | 84 24) [0-4] 61 [0-24] c6 (45 | 85 | 04 24 | 44 24 | 84 24) [0-4] 62"},
		{"mov4_ebp", "ntdll", "c7 (45 | 85) [1-4] 6e 74 64 6c"},       // the tail is left out
		{"mov4_esp", "cmd", "c7 (04 | 44 | 84) 24 [0-4] 63 6d 64 00"}, // short: with its NUL
		{"mov2_ebp", "ab", "66 (c7 | 4? c7) (45 | 85) [1-4] 61 62"},
		{"register", "ab", "b? 61 00 00 00 66 (89 | 4? 89) [2-16] b? 62 00 00 00 66 (89 | 4? 89)"},
		{"wide_mov4_ebp", "ab", "c7 (45 | 85) [1-4] 61 00 62 00"},
		{"calloverstring", "ab", "e8 (02 00 00 00 61 62 | 03 00 00 00 61 62 00) 5?"},
		{"movabs_x64", "abcdefghij", "4? b? 61 62 63 64 65 66 67 68"},
		{"movabs_x64", "abcdefghABCDEFGH", "4? b? 61 62 63 64 65 66 67 68 [3-24] 4? b? 41 42 43 44 45 46 47 48"},
		{"pushpop", "abc", "6a 61 5? 6a 62 66 89 ?? ?? 5?"},
	} {
		o := one(t, c.id, c.in)
		if o.Kind != Hex || o.Hex != c.want {
			t.Errorf("%s(%q) = %q, want %q", c.id, c.in, o.Hex, c.want)
		}
	}
	if o := Lookup("movabs_x64").Apply("short"); o != nil {
		t.Errorf("movabs on 5 bytes: %v, want none", o)
	}
}

// The stack forms match what compilers write:
// other instructions between the stores, a REX prefix (mov qword, r8-r15),
// 32-bit displacements, [esp] with none. The code is from real builds
// (the string's stores as the detector found them), parsed, never run.
// Every one of these was missed: the stores had to be one after another,
// with no prefix, and the byte forms took an 8-bit displacement only.
func TestStackFormsMatchRealCode(t *testing.T) {
	for _, c := range []struct{ name, id, in, code string }{
		{"instructions between the stores", "mov4_ebp", "winhttp.dll",
			"c7 45 b0 77 69 6e 68 48 8d 3d 87 9b ff ff 33 d8 c7 45 b4 74 74 70 2e 89 1d 68 36 02 00 33 c9 c7 45 b8 64 6c 6c 00"},
		{"a 32-bit displacement, byte stores", "movebp", "ONOOOOOO",
			"c6 85 34 ff ff ff 4f c6 85 35 ff ff ff 4e c6 85 36 ff ff ff 4f c6 85 37 ff ff ff 4f c6 85 38 ff ff ff 4f c6 85 39 ff ff ff 4f c6 85 3a ff ff ff 4f c6 85 3b ff ff ff 4f"},
		{"a 32-bit displacement, byte stores", "smallstack", "ONOOOOOO",
			"c6 85 34 ff ff ff 4f c6 85 35 ff ff ff 4e c6 85 36 ff ff ff 4f c6 85 37 ff ff ff 4f c6 85 38 ff ff ff 4f c6 85 39 ff ff ff 4f c6 85 3a ff ff ff 4f c6 85 3b ff ff ff 4f"},
		{"[esp] with no displacement", "mov4_esp", "FastTrac",
			"c7 04 24 46 61 73 74 89 44 24 0e 8b 46 08 c7 44 24 04 54 72 61 63"},
		{"wide, instructions between", "wide_mov4_esp", "Soft",
			"c7 44 24 40 53 00 6f 00 48 8b d9 c7 44 24 44 66 00 74 00 41 bd 5c 00 00 00"},
		{"mov qword [rbp], imm32 (REX.W)", "mov4_ebp", "abcdefgh",
			"48 c7 45 d0 61 62 63 64 48 c7 45 d4 65 66 67 68"},
		{"a word store off r13 (66, then REX.B)", "mov2_ebp", "abcd",
			"66 41 c7 45 00 61 62 66 41 c7 45 02 63 64"},
		{"mov r8d, char; mov word [rbp], r8w", "register", "ab",
			"41 b8 61 00 00 00 66 44 89 45 d0 41 b8 62 00 00 00 66 44 89 45 d2"},
		{"movabs, a store with a 32-bit displacement between", "movabs_x64", "abcdefghABCDEFGH",
			"48 b8 61 62 63 64 65 66 67 68 48 89 84 24 d0 01 00 00 49 b8 41 42 43 44 45 46 47 48"},
	} {
		o := one(t, c.id, c.in)
		rules, err := rulesets.CompileBare("mut", "rule t { strings: $a = "+pattern(o)+" condition: $a }")
		if err != nil {
			t.Errorf("%s: %s(%q): %v", c.name, c.id, c.in, err)
			continue
		}
		var data []byte
		for _, h := range strings.Fields(c.code) {
			v, _ := strconv.ParseUint(h, 16, 8)
			data = append(data, byte(v))
		}
		ms, err := rulesets.NewPool(rules, 1, 10*time.Second).Scan(context.Background(), append([]byte("\x90\x90"), data...))
		if err != nil || len(ms) == 0 {
			t.Errorf("%s: %s(%q) = %s misses % x (%v)", c.name, c.id, c.in, o.Hex, data, err)
		}
	}
}

// TestBitOffsets: each alignment's characters are the ones the real
// encoding of the string after o bytes holds.
func TestBitOffsets(t *testing.T) {
	in := []byte("VirtualAlloc")
	for _, v := range bitOffsets(in, 6, 3, B64) {
		off, _ := strconv.Atoi(strings.TrimPrefix(v.Variant, "o"))
		for _, pre := range []string{"\x00\x00", "\xff\xfe", "zz"} {
			enc := base64.StdEncoding.EncodeToString(append([]byte(pre[:off]), in...))
			if !strings.Contains(enc, string(v.Bytes)) {
				t.Errorf("offset %d prefix %q: %q not in %q", off, pre[:off], v.Bytes, enc)
			}
		}
	}
	if n := len(bitOffsets(in, 5, 5, B32)); n != 5 {
		t.Errorf("base32 alignments: %d, want 5", n)
	}
}

func TestNoPlaintextNoCase(t *testing.T) {
	// A mutation that leaves the string as it is (FALLCHILL on capitals)
	// is the plaintext: left out.
	if o := Lookup("fallchill").Apply("KERNEL32"); o != nil {
		t.Errorf("fallchill(KERNEL32) = %v, want none", o)
	}
	for _, m := range All() {
		for _, bad := range []string{"xor", "nocase", "fullword", "lower", "upper", "title", "alternate"} {
			if strings.Contains(m.ID, bad) {
				t.Errorf("%s is in the catalogue: no single-byte xor or case variants", m.ID)
			}
		}
	}
}

func TestResolve(t *testing.T) {
	ids, bad := Resolve([]string{"flipflop", "Base-N", "nope"})
	if len(bad) != 1 || bad[0] != "nope" {
		t.Errorf("bad = %v", bad)
	}
	if ids[0] != "flipflop" || !strings.HasPrefix(strings.Join(ids, ","), "flipflop,revb64,b32") {
		t.Errorf("ids = %v", ids)
	}
	if d := Default(); len(d) == 0 || len(d) == len(All()) {
		t.Errorf("default picks %d of %d", len(d), len(All()))
	}
}

// --- planted samples ---

// instance is one concrete byte sequence a hex string matches: ?? and
// nibble wildcards filled, the first alternative taken, each jump its
// shortest.
func instance(t *testing.T, h string) []byte {
	t.Helper()
	toks := strings.Fields(strings.NewReplacer("(", " ( ", ")", " ) ", "|", " | ").Replace(h))
	var out []byte
	depth, skip := 0, -1 // skip: in the rest of an alternative at this depth
	for _, tk := range toks {
		switch {
		case tk == "(":
			depth++
		case tk == ")":
			if skip == depth {
				skip = -1
			}
			depth--
		case tk == "|":
			if skip < 0 {
				skip = depth
			}
		case skip >= 0:
		case strings.HasPrefix(tk, "["):
			lo, _ := strconv.Atoi(strings.SplitN(strings.Trim(tk, "[]"), "-", 2)[0])
			out = append(out, make([]byte, lo)...)
		default:
			v, err := strconv.ParseUint(strings.ReplaceAll(tk, "?", "0"), 16, 8)
			if err != nil {
				t.Fatalf("token %q of %q", tk, h)
			}
			out = append(out, byte(v))
		}
	}
	return out
}

func widen(b []byte) []byte {
	o := make([]byte, 0, 2*len(b))
	for _, c := range b {
		o = append(o, c, 0)
	}
	return o
}

// plant is the bytes o must match, one buffer per case.
func plant(t *testing.T, o Out) [][]byte {
	t.Helper()
	if o.Kind == Hex {
		return [][]byte{instance(t, o.Hex)}
	}
	b64s := func(enc *base64.Encoding, v []byte) [][]byte {
		var bs [][]byte
		for off := range 3 {
			bs = append(bs, []byte(enc.EncodeToString(append(make([]byte, off), v...))))
		}
		return bs
	}
	switch {
	case o.Mods == "":
		return [][]byte{o.Bytes}
	case o.Mods == "wide":
		return [][]byte{widen(o.Bytes)}
	case o.Mods == "base64":
		return b64s(base64.StdEncoding, o.Bytes)
	case o.Mods == "wide base64":
		return b64s(base64.StdEncoding, widen(o.Bytes))
	case o.Mods == "base64wide":
		var bs [][]byte
		for _, b := range b64s(base64.StdEncoding, o.Bytes) {
			bs = append(bs, widen(b))
		}
		return bs
	case strings.HasPrefix(o.Mods, "base64("):
		return b64s(base64.URLEncoding, o.Bytes)
	}
	t.Fatalf("no planter for %q", o.Mods)
	return nil
}

// TestMutationsMatchPlanted: every pattern of every mutation compiles
// against the prelude and matches its real encoded form, planted between
// random-looking bytes, and none matches the plaintext alone.
func TestMutationsMatchPlanted(t *testing.T) {
	for _, in := range []string{"VirtualAlloc", "kernel32.dll", "cmd.exe /c whoami", "ab", "Ünïcode"} {
		for _, m := range All() {
			outs := m.Apply(in)
			for i, o := range outs {
				name := fmt.Sprintf("%s/%s/%d", in, m.ID, i)
				src := "rule t { strings: $a = " + pattern(o) + " condition: $a }"
				chk, err := rulesets.CheckRule(rulesets.DefaultPrelude, src)
				if err != nil || !chk.OK() {
					t.Errorf("%s: %s does not compile: %v %v", name, pattern(o), err, chk.Errors)
					continue
				}
				rules, err := rulesets.CompileBare("mut", src)
				if err != nil {
					t.Fatalf("%s: %v", name, err)
				}
				pool := rulesets.NewPool(rules, 1, 10*time.Second)
				hit := func(data []byte) bool {
					ms, err := pool.Scan(context.Background(), data)
					if err != nil {
						t.Fatalf("%s: scan: %v", name, err)
					}
					return len(ms) > 0
				}
				for _, p := range plant(t, o) {
					buf := bytes.Join([][]byte{[]byte("\x13\x37 filler ~~"), p, []byte("~~ more \x99")}, nil)
					if !hit(buf) {
						t.Errorf("%s: %s misses its planted form %q", name, pattern(o), p)
					}
				}
				if hit([]byte("\x13\x37 "+in+" \x99")) && o.Mods == "" {
					t.Errorf("%s: %s matches the plaintext", name, pattern(o))
				}
			}
		}
	}
}

func TestRule(t *testing.T) {
	text, st := Rule([]string{"kernel32.dll", "VirtualAlloc", "kernel32.dll", ""}, Default(), Opts{N: 2, PE: true})
	if st.Inputs != 2 || st.Skipped != 2 || st.Patterns == 0 || st.Dupes == 0 {
		t.Errorf("stats %+v", st)
	}
	chk, err := rulesets.CheckRule(rulesets.DefaultPrelude, text)
	if err != nil || !chk.OK() {
		t.Fatalf("rule does not compile: %v %v\n%s", err, chk.Errors, text)
	}
	for _, want := range []string{"rule NEW_Mutations", `$kernel32dll_flipflop`, `// flipflop (swap byte pairs) of "kernel32.dll"`, "is_pe and 2 of them"} {
		if !strings.Contains(text, want) {
			t.Errorf("rule lacks %q:\n%s", want, text)
		}
	}
	// Two inputs with one word get distinct identifiers.
	text, _ = Rule([]string{"a.b.c", "abc"}, []string{"reverse"}, Opts{})
	if !strings.Contains(text, "$abc_reverse ") || !strings.Contains(text, "$abc_reverse_2 ") {
		t.Errorf("collision not resolved:\n%s", text)
	}
	if text, st := Rule([]string{"x"}, []string{"movabs_x64"}, Opts{}); text != "" || st.Skipped != 1 {
		t.Errorf("no pattern: %q %+v", text, st)
	}
}

func TestAppendStrings(t *testing.T) {
	base := "rule R\n{\n    meta:\n        author = \"x\"\n    strings:\n        $s1 = \"abc\"\n    condition:\n        $s1\n}\n"
	out, st, widened, err := AppendStrings(base, []string{"VirtualAlloc"}, []string{"flipflop", "reverse"})
	if err != nil || st.Patterns != 2 || !widened {
		t.Fatalf("%v %+v %v", err, st, widened)
	}
	if !strings.Contains(out, `$s1 = "abc"`) || !strings.Contains(out, "$mut_VirtualAlloc_flipflop") || !strings.HasSuffix(out, "    condition:\n        ($s1) or any of ($mut_*)\n}\n") {
		t.Errorf("appended:\n%s", out)
	}
	if chk, _ := rulesets.CheckRule(rulesets.DefaultPrelude, out); !chk.OK() {
		t.Errorf("does not compile: %v\n%s", chk.Errors, out)
	}
	// No strings section: one is added.
	out, _, widened, err = AppendStrings("rule R { condition:\n any of them }", []string{"abcd"}, []string{"reverse"})
	if err != nil || widened || !strings.Contains(out, "strings:\n        $mut_abcd_reverse") {
		t.Errorf("%v %v\n%s", err, widened, out)
	}
	if chk, _ := rulesets.CheckRule(rulesets.DefaultPrelude, out); !chk.OK() {
		t.Errorf("does not compile: %v\n%s", chk.Errors, out)
	}
	if _, _, _, err := AppendStrings("rule R { }", []string{"abcd"}, []string{"reverse"}); err == nil {
		t.Error("no condition: no error")
	}
}

// TestPatternLimit records what YARA-X 1.25.0 does with a large rule:
// MaxPatterns compiles.
func TestPatternLimit(t *testing.T) {
	var b strings.Builder
	b.WriteString("rule big { strings:\n")
	for i := range MaxPatterns {
		fmt.Fprintf(&b, "  $a%d = \"pattern number %06d\"\n", i, i)
	}
	b.WriteString(" condition: any of them }")
	if _, err := rulesets.CompileBare("big", b.String()); err != nil {
		t.Fatalf("%d patterns: %v", MaxPatterns, err)
	}
}

func FuzzMutate(f *testing.F) {
	for _, s := range []string{"VirtualAlloc", "a", "ab\x00c", "\"\\", "Ünï", strings.Repeat("x", 300)} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		text, st := Rule([]string{s}, ids(), Opts{})
		if text == "" {
			return
		}
		if chk, err := rulesets.CheckRule(rulesets.DefaultPrelude, text); err != nil || !chk.OK() {
			t.Fatalf("%q: %d patterns do not compile: %v %v", s, st.Patterns, err, chk.Errors)
		}
	})
}

func ids() []string {
	var o []string
	for _, m := range All() {
		o = append(o, m.ID)
	}
	return o
}

// TestRuleLayout: the "=" are lined up and each comment is two spaces
// after its pattern, so a long pattern does not push the others' comments
// off the panel.
func TestRuleLayout(t *testing.T) {
	text, _ := Rule([]string{"kernel32.dll"}, Default(), Opts{})
	eq := -1
	for _, l := range strings.Split(text, "\n") {
		if !strings.HasPrefix(l, "        $") {
			continue
		}
		at := strings.Index(l, " = ")
		if eq < 0 {
			eq = at
		}
		c := strings.LastIndex(l, "  // ")
		if at != eq || c < 0 || l[c-1] == ' ' {
			t.Errorf("line laid out wrong: %q", l)
		}
	}
	if eq < 0 {
		t.Fatal("no string lines")
	}
}
