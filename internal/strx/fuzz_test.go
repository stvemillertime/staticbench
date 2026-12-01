package strx

import (
	"context"
	"testing"

	"staticbench/testdata/gen"
)

// FuzzExtract checks that the streaming scanner never panics and always
// agrees with the whole-buffer reference, whatever the region size.
func FuzzExtract(f *testing.F) {
	for _, v := range gen.Wellformed() {
		f.Add(v.Data, uint16(64), uint8(5))
	}
	for i, v := range gen.Malformed() {
		f.Add(v.Data, uint16(i+1), uint8(i%8))
	}
	f.Add([]byte("a\x00b\x00c\x00d\x00e\x00f\x00"), uint16(3), uint8(5))
	f.Fuzz(func(t *testing.T, data []byte, region uint16, minLen uint8) {
		checkStream(t, data, int(region%4096)+1, int(minLen%32)+1)
		// A barred range (Options.NoWide): no wide string starts in it.
		lo, hi := int64(len(data)/4), int64(len(data)/2)
		ss, err := All(context.Background(), data, Options{Unicode: true, RegionSize: int(region%4096) + 1, MinLen: int(minLen%32) + 1, NoWide: [][2]int64{{lo, hi}}})
		if err != nil {
			t.Fatal(err)
		}
		for _, s := range ss {
			if s.Kind == Wide && s.Offset >= lo && s.Offset < hi {
				t.Fatalf("wide string %q at %d in the barred range [%d,%d)", s.Value, s.Offset, lo, hi)
			}
		}
		// WideNUL and NoUTF8: every wide string ends at a zero unit or
		// the end, no UTF-8 string starts in the range, and every string
		// is still its bytes.
		ss, err = All(context.Background(), data, Options{Unicode: true, RegionSize: int(region%4096) + 1, MinLen: int(minLen%32) + 1, MaxLen: 1 << 30, WideNUL: true, NoUTF8: [][2]int64{{lo, hi}}})
		if err != nil {
			t.Fatal(err)
		}
		for _, s := range ss {
			end := s.End()
			if s.Offset < 0 || end > int64(len(data)) {
				t.Fatalf("string %q at [%d,%d) of %d", s.Value, s.Offset, end, len(data))
			}
			switch s.Kind {
			case Wide:
				if end+1 < int64(len(data)) && (data[end] != 0 || data[end+1] != 0) {
					t.Fatalf("wide string %q at %d: % x follows it", s.Value, s.Offset, data[end:end+2])
				}
			case UTF8:
				if s.Offset >= lo && s.Offset < hi {
					t.Fatalf("UTF-8 string %q at %d in the barred range [%d,%d)", s.Value, s.Offset, lo, hi)
				}
				if string(data[s.Offset:end]) != s.Value {
					t.Fatalf("UTF-8 string %q at %d is not its bytes", s.Value, s.Offset)
				}
			case ASCII:
				if string(data[s.Offset:end]) != s.Value {
					t.Fatalf("ASCII string %q at %d is not its bytes", s.Value, s.Offset)
				}
			}
		}
	})
}
