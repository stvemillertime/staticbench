package strx

import (
	"context"
	"fmt"
	"slices"
	"testing"
	"unicode/utf8"

	"staticbench/testdata/gen"
)

// refUnicode is a whole-buffer implementation of the Unicode lanes, to
// check the streaming one: it finds the maximal runs by decoding the
// buffer (utf8.DecodeRune, one parity of code units at a time), cuts them
// every max characters, and judges them with the same rule (accept).
func refUnicode(data []byte, minLen, maxLen int) []String {
	s := scanner{data: data, min: minLen, max: maxLen, cls: classes()}
	var out []String
	type ch struct {
		r   rune
		off int
	}
	judge := func(run []ch, end int, wide bool) {
		whole := -1
		if len(run) > 0 {
			whole = run[0].off
		}
		for len(run) > 0 {
			n := min(len(run), maxLen)
			piece, cut := run[:n], n == maxLen
			non := false
			for _, c := range piece {
				non = non || c.r >= 0x80
			}
			pend := end
			if n < len(run) {
				pend = run[n].off
			}
			if len(piece) >= minLen && non {
				start := piece[0].off
				s.rs = s.rs[:0]
				offs := []int{}
				for _, c := range piece {
					s.rs = append(s.rs, c.r)
					offs = append(offs, c.off)
				}
				offs = append(offs, pend)
				var left, right bool
				first := start == whole
				if wide {
					left = !first || start < 2 || data[start-1] == 0
					right = cut || pend+1 >= len(data) || data[pend+1] == 0
				} else {
					left = !first || start == 0 || data[start-1] < 0x20
					right = cut || pend == len(data) || data[pend] < 0x20
				}
				s.accept(left, right, !wide, func(lo, hi int) {
					a, b := offs[lo], offs[hi]
					if wide {
						out = append(out, String{int64(a), int64(b - a), Wide, string(s.rs[lo:hi])})
					} else {
						out = append(out, String{int64(a), int64(b - a), UTF8, string(data[a:b])})
					}
				})
			}
			run = run[n:]
		}
	}
	for p := range 2 {
		var run []ch
		k := p
		for ; k+1 < len(data); k += 2 {
			u := rune(data[k]) | rune(data[k+1])<<8
			if s.cls[u]&cAllowed != 0 {
				run = append(run, ch{u, k})
				continue
			}
			judge(run, k, true)
			run = nil
		}
		judge(run, k, true)
	}
	var run []ch
	for i := 0; i < len(data); {
		r, n := utf8.DecodeRune(data[i:])
		ok := n == 1 && printable[data[i]] || n > 1 && n < 4 && r != utf8.RuneError && s.cls[r]&cAllowed != 0
		if ok {
			run = append(run, ch{r, i})
		} else {
			judge(run, i, false)
			run = nil
		}
		i += n
	}
	judge(run, len(data), false)
	return out
}

// checkUnicode extracts data with Unicode and checks it against the
// plain extraction (it only adds) and against refUnicode, plus the batch
// invariants and every string's bytes at its offset.
func checkUnicode(t *testing.T, data []byte, region, minLen int) {
	t.Helper()
	const maxLen = 64
	var got []String
	err := Extract(context.Background(), data, Options{RegionSize: region, MinLen: minLen, MaxLen: max(maxLen, minLen), Unicode: true}, func(b Batch) error {
		for i, s := range b.Strings {
			if i > 0 && compareStrings(b.Strings[i-1], s) >= 0 {
				return fmt.Errorf("batch %d not sorted or duplicate at %#x", b.Seq, s.Offset)
			}
			// A piece cut from a run, or a UTF-8 run a broken sequence
			// ended, can end before the batch's region: only the run's
			// end is the batch's.
			if s.End() > b.End+1 {
				return fmt.Errorf("batch %d [%d,%d) reports %s ending at %d", b.Seq, b.Start, b.End, s.Kind, s.End())
			}
		}
		got = append(got, b.Strings...)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	slices.SortFunc(got, compareStrings)
	var old, uni []String
	for _, s := range got {
		if s.Kind == UTF8 || !isASCII(s.Value) {
			uni = append(uni, s)
			raw := data[s.Offset:s.End()]
			if s.Kind == UTF8 && string(raw) != s.Value || s.Kind == Wide && string(utf16Runes(raw)) != s.Value {
				t.Fatalf("%s at %#x: value %q is not its bytes %x", s.Kind, s.Offset, s.Value, raw)
			}
		} else {
			old = append(old, s)
		}
	}
	plain, err := All(context.Background(), data, Options{MinLen: minLen, MaxLen: max(maxLen, minLen)})
	if err != nil {
		t.Fatal(err)
	}
	if want := subsume(plain, uni); !slices.Equal(old, want) {
		t.Fatalf("region %d min %d: Unicode changed the ASCII strings: %d, want %d", region, minLen, len(old), len(want))
	}
	want := refUnicode(data, minLen, max(maxLen, minLen))
	slices.SortFunc(want, compareStrings)
	if !slices.Equal(uni, want) {
		t.Fatalf("region %d min %d: got %d Unicode strings, want %d\n got: %v\nwant: %v", region, minLen, len(uni), len(want), uni, want)
	}
}

func utf16Runes(b []byte) []rune {
	var rs []rune
	for k := 0; k+1 < len(b); k += 2 {
		rs = append(rs, rune(b[k])|rune(b[k+1])<<8)
	}
	return rs
}

func TestUnicodeMatchesReference(t *testing.T) {
	wide, _ := plant(t, true)
	u8, _ := plant(t, false)
	long := append(append([]byte{0}, []byte("Привет мир, это очень длинная строка про файлы и папки, ещё и ещё и ещё раз")...), 0)
	for name, data := range map[string][]byte{"wide": wide, "utf8": u8, "long": long, "random": gen.Random(1<<15, 4)} {
		for _, region := range []int{1, 2, 3, 7, 64, 4096} {
			for _, minLen := range []int{1, 5, 9} {
				t.Run(fmt.Sprint(name, region, minLen), func(t *testing.T) { checkUnicode(t, data, region, minLen) })
			}
		}
	}
}

// FuzzExtractUnicode checks the Unicode lanes never panic and agree with
// the whole-buffer reference whatever the region size.
func FuzzExtractUnicode(f *testing.F) {
	wide, _ := plant(f, true)
	u8, _ := plant(f, false)
	f.Add(wide[:600], uint16(7), uint8(5))
	f.Add(u8[:600], uint16(64), uint8(5))
	f.Add([]byte("\x00Ф\x00а\x00й\x00л\x00"), uint16(1), uint8(3))
	f.Add([]byte("ab\xe0\x81\x81cd\xed\xa0\x80Файл\xd0"), uint16(2), uint8(2))
	for _, v := range gen.Malformed() {
		f.Add(v.Data, uint16(len(v.Data)%61+1), uint8(5))
	}
	f.Fuzz(func(t *testing.T, data []byte, region uint16, minLen uint8) {
		checkUnicode(t, data, int(region%4096)+1, int(minLen%32)+1)
	})
}
