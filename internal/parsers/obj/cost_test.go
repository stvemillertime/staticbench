package obj

import (
	"math/rand/v2"
	"testing"
)

// TestSectionAtIndexMatchesScan: the index Finish builds gives what the
// table-order scan gives, for overlapping, nested, empty and repeated
// sections.
func TestSectionAtIndexMatchesScan(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2)) //nolint:gosec // a test's shuffle
	for round := range 200 {
		f := NewFile(1 << 12)
		for i := range 1 + r.IntN(40) {
			off, n := int64(r.IntN(256)), int64(r.IntN(64))
			if round%5 == 0 {
				off, n = 16, 32 // all one range
			}
			f.Sections = append(f.Sections, Section{Name: string(rune('a' + i%26)), Offset: off, Size: n})
		}
		scan := &File{Sections: f.Sections}
		f.Finish()
		for off := int64(-2); off < 330; off++ {
			got, gok := f.SectionAt(off)
			want, wok := scan.SectionAt(off)
			if gok != wok || got != want {
				t.Fatalf("round %d off %d: index %v %v, scan %v %v", round, off, got, gok, want, wok)
			}
		}
	}
}

// TestBudgetKeepsPartsPrefix: Finish keeps the parts that fit and counts
// the rest in one row.
func TestBudgetKeepsPartsPrefix(t *testing.T) {
	f := NewFile(0)
	big := make([]Part, 0, 1<<15)
	for range cap(big) {
		big = append(big, Part{Label: "part", Detail: string(make([]byte, 200))})
	}
	f.Parts = []Part{{Label: "list", Children: big}}
	f.Finish()
	kids := f.Parts[0].Children
	if len(kids) >= len(big) || len(kids) < 2 {
		t.Fatalf("%d of %d parts kept", len(kids), len(big))
	}
	if last := kids[len(kids)-1].Label; last != "… "+itoa(len(big)-len(kids)+1)+" more (output budget)" {
		t.Errorf("last row %q", last)
	}
	if f.Cost().Over(MaxCost(0)) {
		t.Errorf("cost %+v over %+v", f.Cost(), MaxCost(0))
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for ; n > 0; n /= 10 {
		b = append([]byte{byte('0' + n%10)}, b...)
	}
	return string(b)
}
