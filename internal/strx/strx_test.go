package strx

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"staticbench/internal/buffer"
	"staticbench/testdata/gen"
)

// Planted values. The 4-character ones sit below the default minimum and
// must not be found.
var (
	plantASCII = []string{
		"kernel32.dll", "VirtualAlloc", "http://example.invalid/gate.php",
		"five5", "cmd.exe /c whoami", "Mozilla/5.0 (Windows NT 10.0; Win64; x64)",
	}
	plantWide = []string{
		"Software\\Microsoft\\Windows\\CurrentVersion\\Run", "wide5", "C:\\Users\\Public\\x.dat",
	}
	tooShort = []string{"abcd"}
)

func all(t *testing.T, data []byte, o Options) []String {
	t.Helper()
	got, err := All(context.Background(), data, o)
	if err != nil {
		t.Fatal(err)
	}
	return got
}

func TestPlantedStringsAtExactOffsets(t *testing.T) {
	blob := gen.Strings(append(slices.Clone(plantASCII), tooShort...), append(slices.Clone(plantWide), tooShort...))
	cases := []struct {
		name, section string
		build         func(...gen.Option) []byte
		opts          []gen.Option
	}{
		{"pe64", ".rdata", gen.PE, []gen.Option{gen.PE64}},
		{"pe32", ".rdata", gen.PE, []gen.Option{gen.PE32, gen.Imports("kernel32.dll", "GetLastError")}},
		{"elf64", ".rodata", gen.ELF, []gen.Option{gen.ELF64}},
		{"elf32-arm", ".rodata", gen.ELF, []gen.Option{gen.ELF32, gen.ARM}},
		{"macho-x86_64", "__cstring", gen.MachO, []gen.Option{gen.X86_64}},
		{"macho-arm64", "__cstring", gen.MachO, []gen.Option{gen.ARM64}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var lay gen.Layout
			data := tc.build(append(tc.opts, gen.Section(tc.section, blob.Data), gen.Record(&lay))...)
			sec, ok := lay.Section(tc.section)
			if !ok {
				t.Fatalf("section %s not in layout %+v", tc.section, lay.Sections)
			}
			planted := blob.At(sec.Offset)
			// The answer must not depend on where region boundaries fall.
			for _, region := range []int{0, 1, 7, 64, 4096} {
				got := all(t, data, Options{RegionSize: region})
				byOff := map[[2]int64]String{}
				for _, s := range got {
					byOff[[2]int64{s.Offset, int64(s.Kind)}] = s
				}
				for _, p := range planted {
					kind := ASCII
					if p.Wide {
						kind = Wide
					}
					s, found := byOff[[2]int64{p.Offset, int64(kind)}]
					if p.Value == "abcd" {
						if found {
							t.Errorf("region %d: 4-char %s %q found at %#x", region, kind, p.Value, p.Offset)
						}
						continue
					}
					if !found {
						t.Errorf("region %d: %s %q not found at %#x", region, kind, p.Value, p.Offset)
						continue
					}
					if s.Value != p.Value || s.Len != p.Len {
						t.Errorf("region %d at %#x: got %q len %d, want %q len %d", region, p.Offset, s.Value, s.Len, p.Value, p.Len)
					}
				}
			}
		})
	}
}

// reference is a deliberately different, whole-buffer implementation (regular
// expressions) used to check the streaming scanner. Runs never overlap within
// a kind: ASCII runs are maximal, and wide runs at the two parities cannot
// share a byte because a code unit's high byte (NUL) is not printable.
var (
	refASCII = regexp.MustCompile(`[\t\x20-\x7e]+`)
	refWide  = regexp.MustCompile(`(?:[\t\x20-\x7e]\x00)+`)
)

func reference(data []byte, minLen int) []String {
	var out []String
	for _, m := range refASCII.FindAllIndex(data, -1) {
		if m[1]-m[0] >= minLen {
			out = append(out, String{int64(m[0]), int64(m[1] - m[0]), ASCII, string(data[m[0]:m[1]])})
		}
	}
	// Wide runs at the two parities never share a byte, so one leftmost,
	// greedy pass finds every maximal run of either parity.
	for _, m := range refWide.FindAllIndex(data, -1) {
		lo, hi := m[0], m[1]
		if (hi-lo)/2 < minLen {
			continue
		}
		var v strings.Builder
		for k := lo; k < hi; k += 2 {
			v.WriteByte(data[k])
		}
		if refRising(v.String(), hi+1 >= len(data) || data[hi] == 0 && data[hi+1] == 0) {
			continue
		}
		out = append(out, String{int64(lo), int64(hi - lo), Wide, v.String()})
	}
	slices.SortFunc(out, func(a, b String) int {
		return cmp.Or(cmp.Compare(a.Offset, b.Offset), cmp.Compare(a.Kind, b.Kind))
	})
	return out
}

// checkStream extracts data and checks it against the reference, plus the
// batch invariants: contiguous regions, no duplicates, sorted batches, and
// every string's bytes really at its offset.
func checkStream(t *testing.T, data []byte, region, minLen int) {
	t.Helper()
	var got []String
	var next int64
	seen := map[[2]int64]bool{}
	err := Extract(context.Background(), data, Options{RegionSize: region, MinLen: minLen, MaxLen: 1 << 30}, func(b Batch) error {
		if b.Start != next || b.End < b.Start || (b.End == b.Start && len(data) > 0) {
			return fmt.Errorf("batch %d covers [%d,%d), want start %d", b.Seq, b.Start, b.End, next)
		}
		next = b.End
		if b.Final != (b.End == int64(len(data))) {
			return fmt.Errorf("batch %d: Final=%v at End=%d of %d", b.Seq, b.Final, b.End, len(data))
		}
		for i, s := range b.Strings {
			k := [2]int64{s.Offset, int64(s.Kind)}
			if seen[k] {
				return fmt.Errorf("duplicate %s at %#x in batch %d", s.Kind, s.Offset, b.Seq)
			}
			seen[k] = true
			// A string is reported where its terminator was seen: its end
			// lies in [Start, End], or End+1 for a wide MaxLen split.
			if s.End() > b.End+1 || (!b.Final && s.End() < b.Start) {
				return fmt.Errorf("batch %d [%d,%d) reports %s ending at %d", b.Seq, b.Start, b.End, s.Kind, s.End())
			}
			if i > 0 && s.Offset < b.Strings[i-1].Offset {
				return fmt.Errorf("batch %d not sorted", b.Seq)
			}
		}
		got = append(got, b.Strings...)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if next != int64(len(data)) {
		t.Fatalf("batches covered %d of %d bytes", next, len(data))
	}
	slices.SortFunc(got, func(a, b String) int {
		return cmp.Or(cmp.Compare(a.Offset, b.Offset), cmp.Compare(a.Kind, b.Kind))
	})
	want := reference(data, minLen)
	if !slices.Equal(got, want) {
		t.Fatalf("region %d min %d: got %d strings, want %d\n got: %v\nwant: %v", region, minLen, len(got), len(want), got, want)
	}
}

func TestStraddlingRegionBoundaries(t *testing.T) {
	// Put an ASCII and a wide string across a 64-byte boundary at every
	// shift, including each start parity, and check they are found once.
	const region = 64
	for shift := 0; shift <= region; shift++ {
		var b bytes.Buffer
		b.Write(make([]byte, region-shift))
		b.WriteString("straddle-ascii")
		b.WriteByte(0)
		for _, c := range []byte("straddle-wide") {
			b.Write([]byte{c, 0})
		}
		b.Write(make([]byte, 3))
		checkStream(t, b.Bytes(), region, DefaultMinLen)
	}
}

func TestMatchesReferenceOnMixedData(t *testing.T) {
	// Seeded data dense with short printable runs, NUL gaps and wide runs.
	rnd := gen.Random(1<<16, 7)
	data := make([]byte, len(rnd))
	for i, r := range rnd {
		switch {
		case r < 0x40:
			data[i] = 0
		case r < 0xe0:
			data[i] = 0x20 + r%0x5f
		default:
			data[i] = r
		}
	}
	// Splice in wide runs at both parities.
	for off := 100; off+40 < len(data); off += 997 {
		for k := range 15 {
			data[off+2*k], data[off+2*k+1] = 'a'+byte(k), 0
		}
	}
	for _, region := range []int{1, 2, 3, 63, 64, 65, 4096, DefaultRegionSize} {
		for _, minLen := range []int{1, 4, 5, 16} {
			checkStream(t, data, region, minLen)
		}
	}
}

func TestEdges(t *testing.T) {
	for _, tc := range []struct {
		name string
		data []byte
	}{
		{"empty", nil},
		{"one byte", []byte("A")},
		{"all printable", bytes.Repeat([]byte("x"), 300)},
		{"ends mid wide", []byte("h\x00e\x00l\x00l\x00o\x00w")},
		{"wide missing last nul", []byte("h\x00e\x00l\x00l\x00o")},
		{"odd wide", []byte("\x01h\x00e\x00l\x00l\x00o\x00")},
		{"high bytes", bytes.Repeat([]byte{0x80, 0xff, 0x7f}, 50)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, region := range []int{1, 2, 5, 1000} {
				checkStream(t, tc.data, region, DefaultMinLen)
			}
		})
	}
}

func TestEmptyInputYieldsOneFinalBatch(t *testing.T) {
	var batches []Batch
	if err := Extract(context.Background(), nil, Options{}, func(b Batch) error {
		batches = append(batches, b)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if len(batches) != 1 || !batches[0].Final || len(batches[0].Strings) != 0 {
		t.Fatalf("got %+v", batches)
	}
}

func TestMaxLenSplitsLongRuns(t *testing.T) {
	data := append(bytes.Repeat([]byte("A"), 10000), 0)
	for _, region := range []int{0, 1, 100, 4096} {
		got := all(t, data, Options{RegionSize: region})
		want := []String{
			{0, 4096, ASCII, strings.Repeat("A", 4096)},
			{4096, 4096, ASCII, strings.Repeat("A", 4096)},
			{8192, 1808, ASCII, strings.Repeat("A", 1808)},
		}
		if !slices.Equal(got, want) {
			t.Fatalf("region %d: got %d strings %v", region, len(got), got)
		}
	}
	// A split-off tail shorter than MinLen is dropped.
	got := all(t, []byte("abcdefghij"), Options{MinLen: 3, MaxLen: 4})
	if len(got) != 2 || got[0].Value != "abcd" || got[1].Value != "efgh" {
		t.Fatalf("got %v", got)
	}
}

func TestSkipKinds(t *testing.T) {
	data := []byte("ascii-only\x00\x00w\x00i\x00d\x00e\x00!\x00\x00\x00")
	if got := all(t, data, Options{SkipWide: true}); len(got) != 1 || got[0].Kind != ASCII {
		t.Fatalf("SkipWide: %v", got)
	}
	if got := all(t, data, Options{SkipASCII: true}); len(got) != 1 || got[0].Kind != Wide || got[0].Value != "wide!" {
		t.Fatalf("SkipASCII: %v", got)
	}
}

func TestInvalidOptions(t *testing.T) {
	for _, o := range []Options{{MinLen: -1}, {MinLen: 10, MaxLen: 5}, {RegionSize: -4}} {
		err := Extract(context.Background(), []byte("hello"), o, func(Batch) error { return nil })
		if !errors.Is(err, ErrOptions) {
			t.Errorf("%+v: err %v, want ErrOptions", o, err)
		}
	}
	// A large MinLen with MaxLen unset raises the default MaxLen.
	if got := all(t, bytes.Repeat([]byte("z"), 5000), Options{MinLen: 4500}); len(got) != 1 || got[0].Len != 4500 {
		t.Fatalf("got %d strings", len(got))
	}
}

func TestCancellation(t *testing.T) {
	data := bytes.Repeat([]byte("hello world\x00"), 1000)
	ctx, cancel := context.WithCancel(context.Background())
	n := 0
	err := Extract(ctx, data, Options{RegionSize: 100}, func(Batch) error {
		n++
		cancel()
		return nil
	})
	if !errors.Is(err, context.Canceled) || n != 1 {
		t.Fatalf("err %v after %d batches, want context.Canceled after 1", err, n)
	}
	stop := errors.New("stop")
	if err := Extract(context.Background(), data, Options{RegionSize: 100}, func(Batch) error { return stop }); !errors.Is(err, stop) {
		t.Fatalf("callback error not returned: %v", err)
	}
}

func TestTruncatedMappingFaultsCleanly(t *testing.T) {
	p := filepath.Join(t.TempDir(), "s.bin")
	if err := os.WriteFile(p, bytes.Repeat([]byte("strings!\x00"), 1<<14), 0o600); err != nil {
		t.Fatal(err)
	}
	b, err := buffer.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = b.Close() }()
	if err := os.Truncate(p, 0); err != nil {
		t.Fatal(err)
	}
	_, err = All(context.Background(), b.Data, Options{})
	var fe *buffer.FaultError
	if !errors.As(err, &fe) {
		t.Fatalf("got %v, want *buffer.FaultError", err)
	}
}

// refRising is the reference's own table rule (risingTable): a run that
// rises throughout with three characters that are not a letter, a digit,
// a space or a tab; and, with no terminator after it, one character
// repeated that no rule or padding is drawn with, or a run that never
// falls or never rises with three such characters, all different.
func refRising(v string, ended bool) bool {
	b := []byte(v)
	punct := map[byte]bool{}
	for _, c := range b {
		if !strings.ContainsRune(" \t0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ", rune(c)) {
			punct[c] = true
		}
	}
	if len(punct) >= 3 && slices.IsSorted(b) && len(slices.Compact(slices.Clone(b))) == len(b) {
		return true
	}
	if ended {
		return false
	}
	if len(v) > 1 && strings.Count(v, v[:1]) == len(v) {
		return !strings.ContainsRune("-=*#_.~ \t0x", rune(v[0]))
	}
	rev := slices.Clone(b)
	slices.Reverse(rev)
	return len(punct) >= 3 && (slices.IsSorted(b) || slices.IsSorted(rev))
}

func wideLE(s string) []byte {
	b := make([]byte, 0, 2*len(s)+2)
	for _, r := range s {
		b = append(b, byte(r), byte(r>>8))
	}
	return b
}

// TestRisingTable: a table of 16-bit numbers is not a wide string (the
// primes and character maps, the fills and
// ramps); text, rules and alphabets are.
func TestRisingTable(t *testing.T) {
	drop := []string{"%)+/5;=CGIOSYaegkmq", "\"#$&,", "+,-./<", "#$%&'", "-./012", " !\"#$%&'()*+,-./0123456789:;<=>?@",
		// One character repeated, and runs that never
		// fall or never rise (a map with each entry twice, a falling ramp).
		"jjjjj", "@@@@@@@@", ",,,,,,", "AAAAA", "  !!\"\"##$$%%&&''(())", "~ysmhb\\VPJD>82,&", "__^^^]", "zupkfb^ZVSOLIEB@=:7520-+)&$\" "}
	keep := []string{"&Help", " Copy", "!GHIM", "abcdefghijklmnopqrstuvwxyz", "0123456789ABCDEF", "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/", "C:\\Windows", "%s: %d", "+,-./<a<",
		"%%%02X", "0.####", "-----", "=====", "*****", "#####", "_____", ".....", "~~~~~", "     ", "\t\t\t\t\t", "00000", "xxxxx", "AAAAB", "zyxwvutsrq", "!!!!!!??"}
	for _, v := range drop {
		data := append(append([]byte{0xff, 0xff}, wideLE(v)...), 0xff, 0xff)
		for _, uni := range []bool{false, true} {
			ss, err := All(context.Background(), data, Options{SkipASCII: true, Unicode: uni})
			if err != nil || len(ss) != 0 {
				t.Errorf("%q (unicode %v): %v %v", v, uni, ss, err)
			}
		}
	}
	for _, v := range keep {
		data := append(append([]byte{0xff, 0xff}, wideLE(v)...), 0xff, 0xff)
		ss, err := All(context.Background(), data, Options{SkipASCII: true})
		if err != nil || len(ss) != 1 || ss[0].Value != v {
			t.Errorf("%q: %v %v", v, ss, err)
		}
	}
	// A C string of one of the new shapes is a literal and stays (read
	// in PEs: placeholders, "ffffffff", "://..."); a rising table does
	// not, terminator or none.
	for v, want := range map[string]int{"?????": 1, "AAAAAAAAAAAAAAA": 1, "ffffffff": 1, "://...": 1, "__^^^]": 1, "\"#$&,": 0, "%)+/5;=CGIOSYaegkmq": 0} {
		data := append(append([]byte{0xff, 0xff}, wideLE(v)...), 0, 0, 0xff, 0xff)
		ss, err := All(context.Background(), data, Options{SkipASCII: true})
		if err != nil || len(ss) != want {
			t.Errorf("%q with a terminator: %v %v, want %d", v, ss, err, want)
		}
		if got := (Options{}).BarsWide(data, 2, v); got != (want == 0) {
			t.Errorf("BarsWide(%q) with a terminator = %v", v, got)
		}
	}
}

// TestNoWide: no wide string, plain or Unicode, starts in a barred range;
// ASCII there and wide strings outside it are found as ever.
func TestNoWide(t *testing.T) {
	var data []byte
	pad := func() { data = append(data, 0x00, 0x00, 0xff, 0xff, 0x00, 0x00) }
	pad()
	codeFrom := int64(len(data))
	data = append(data, wideLE("in the code")...)
	pad()
	data = append(data, wideLE("\u8fd9\u662f\u4e00\u4e2a\u6d4b\u8bd5")...) // common Han, NULs both sides
	pad()
	data = append(data, "ascii in code"...)
	pad()
	codeTo := int64(len(data))
	data = append(data, wideLE("in the data")...)
	pad()
	data = append(data, wideLE("\u8fd9\u662f\u4e00\u4e2a\u6d4b\u8bd5")...)
	pad()

	values := func(o Options) (wide []string, ascii int) {
		ss, err := All(context.Background(), data, o)
		if err != nil {
			t.Fatal(err)
		}
		for _, s := range ss {
			if s.Kind == Wide {
				wide = append(wide, s.Value)
			} else if s.Value == "ascii in code" {
				ascii++
			}
		}
		return
	}
	if w, _ := values(Options{Unicode: true}); len(w) != 4 {
		t.Fatalf("with nothing barred: %q", w)
	}
	for _, region := range []int{0, 1, 7} {
		w, a := values(Options{Unicode: true, RegionSize: region, NoWide: [][2]int64{{0, 2}, {codeFrom, codeTo}, {int64(len(data)) + 10, int64(len(data)) + 20}}})
		if !slices.Equal(w, []string{"in the data", "\u8fd9\u662f\u4e00\u4e2a\u6d4b\u8bd5"}) || a != 1 {
			t.Errorf("region %d: wide %q, ascii in code %d", region, w, a)
		}
	}
}

// TestWideNUL: with WideNUL a wide string, plain or Unicode, is kept only
// when a zero code unit or the end of the input follows it.
func TestWideNUL(t *testing.T) {
	han := "\u8fd9\u662f\u4e00\u4e2a\u6d4b\u8bd5"
	var data []byte
	add := func(v string, tail ...byte) { data = append(append(data, wideLE(v)...), tail...) }
	add("ends in a NUL", 0, 0, 0xff, 0xff)
	add("ends in a byte", 0xff, 0xff, 0, 0)
	add("ends in half a NUL", 0, 0xff, 0, 0)
	add(han, 0, 0, 0xff, 0xff, 0, 0)
	add(han, 0x01, 0, 0xff, 0xff, 0, 0) // a control: an edge for CJK, no terminator
	add("caf\u00e9 au lait", 0, 0, 0xff, 0xff)
	add("caf\u00e9 au lait", 0xff, 0xff, 0, 0)
	add("ntldr") // the end of the input

	wides := func(o Options) (out []string) {
		ss, err := All(context.Background(), data, o)
		if err != nil {
			t.Fatal(err)
		}
		for _, s := range ss {
			if s.Kind == Wide {
				out = append(out, s.Value)
			}
		}
		return
	}
	if w := wides(Options{Unicode: true}); len(w) != 8 {
		t.Fatalf("without WideNUL: %q", w)
	}
	want := []string{"ends in a NUL", han, "caf\u00e9 au lait", "ntldr"}
	for _, region := range []int{0, 1, 7} {
		if w := wides(Options{Unicode: true, WideNUL: true, RegionSize: region}); !slices.Equal(w, want) {
			t.Errorf("region %d: %q, want %q", region, w, want)
		}
	}
	if w := wides(Options{WideNUL: true}); !slices.Equal(w, []string{"ends in a NUL", " au lait", "ntldr"}) {
		t.Errorf("no Unicode: %q", w)
	}
	// One odd byte before the end is the end.
	data = append(data, 0x41)
	if w := wides(Options{WideNUL: true}); !slices.Equal(w, []string{"ends in a NUL", " au lait", "ntldr"}) {
		t.Errorf("an odd last byte: %q", w)
	}
	// A run MaxLen cut is not asked: its tail is.
	data = append(wideLE(strings.Repeat("ab", 7)), 0xff, 0xff)
	if w := wides(Options{WideNUL: true, MaxLen: 8}); !slices.Equal(w, []string{"abababab"}) {
		t.Errorf("cut run: %q", w)
	}
	// BarsWide gives the same answers.
	data = append(append(wideLE("kept here"), 0, 0), append(wideLE("not here"), 0xff, 0xff)...)
	o := Options{WideNUL: true}
	if o.BarsWide(data, 0, "kept here") || !o.BarsWide(data, 20, "not here") || (Options{}).BarsWide(data, 20, "not here") {
		t.Error("BarsWide and WideNUL")
	}
}

// TestNoUTF8: no UTF-8 string starts in a barred range, and the ASCII
// strings inside the run it would have been are reported as ASCII.
func TestNoUTF8(t *testing.T) {
	var data []byte
	pad := func() { data = append(data, 0x00, 0x01, 0x00) }
	pad()
	from := int64(len(data))
	data = append(data, "\u00d0RPC_E_FAULT"...) // a RET's operand before the text
	pad()
	data = append(data, "YY\u00cbD$"...) // no ASCII piece of five
	pad()
	to := int64(len(data))
	data = append(data, "Gr\u00f6\u00dfe und L\u00e4nge"...)
	pad()
	for _, region := range []int{0, 1, 7} {
		ss, err := All(context.Background(), data, Options{Unicode: true, RegionSize: region})
		if err != nil || len(ss) != 3 || ss[0].Value != "\u00d0RPC_E_FAULT" || ss[1].Value != "YY\u00cbD$" || ss[2].Kind != UTF8 {
			t.Fatalf("region %d, nothing barred: %v %v", region, ss, err)
		}
		ss, err = All(context.Background(), data, Options{Unicode: true, RegionSize: region, NoUTF8: [][2]int64{{from, to}}})
		if err != nil || len(ss) != 2 || ss[0] != (String{from + 2, 11, ASCII, "RPC_E_FAULT"}) || ss[1].Value != "Gr\u00f6\u00dfe und L\u00e4nge" {
			t.Errorf("region %d, code barred: %v %v", region, ss, err)
		}
	}
}
