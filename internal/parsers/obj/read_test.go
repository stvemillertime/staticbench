package obj

import (
	"slices"
	"strings"
	"testing"
	"unicode/utf16"
)

// utf16Ref is the decoder UTF16 replaced: via []uint16 and utf16.Decode.
func utf16Ref(b []byte) string {
	u := make([]uint16, len(b)/2)
	for i := range u {
		u[i] = uint16(b[2*i]) | uint16(b[2*i+1])<<8
	}
	return string(utf16.Decode(u))
}

func le16(units ...uint16) []byte {
	b := make([]byte, 0, 2*len(units))
	for _, u := range units {
		b = append(b, byte(u), byte(u>>8))
	}
	return b
}

func TestUTF16MatchesDecode(t *testing.T) {
	for _, b := range [][]byte{
		nil,
		{0x41},                        // odd trailing byte
		le16('M', 'A', 'I', 'N'),      // ASCII
		le16(0x7f, 0x80, 0xff, 0x100), // Latin-1 edge
		le16(0x4e2d, 0x6587),          // BMP
		le16(0xd83d, 0xde00, 'x'),     // a surrogate pair
		le16(0xd83d, 'x'),             // unpaired high
		le16(0xde00, 'x'),             // unpaired low
		le16('x', 0xd83d),             // high at the end
		le16(0xd83d, 0xd83d, 0xde00),  // high, then a pair
		le16(0xfffd, 0xffff, 0, 'a'),  // NUL and non-characters
	} {
		if got, want := UTF16(b), utf16Ref(b); got != want {
			t.Errorf("UTF16(% x) = %q, want %q", b, got, want)
		}
	}
}

func FuzzUTF16(f *testing.F) {
	f.Add(le16(0xd83d, 0xde00, 'x'))
	f.Add(le16('a', 0xdc00, 0xd800))
	f.Fuzz(func(t *testing.T, b []byte) {
		if got, want := UTF16(b), utf16Ref(b); got != want {
			t.Fatalf("UTF16(% x) = %q, want %q", b, got, want)
		}
	})
}

func BenchmarkUTF16ASCII64Ki(b *testing.B) {
	u := make([]uint16, 1<<16-1)
	for i := range u {
		u[i] = 'A' + uint16(i%26)
	}
	data := le16(u...)
	b.SetBytes(int64(len(data)))
	for b.Loop() {
		_ = UTF16(data)
	}
}

func TestClip(t *testing.T) {
	for _, c := range []struct {
		in   string
		n    int
		want string
		full int
	}{
		{"abc", 3, "abc", 0},
		{"abcd", 3, "abc" + Cut, 4},
		{"a\x00b", 3, "a\x00b", 0}, // a control character is kept
		{"ééééé", 3, "ééé" + Cut, 5},
		{"ééé", 4, "ééé", 0}, // six bytes, three characters
		{"a\xffbcd", 2, "a\xff" + Cut, 5},
	} {
		got, full := Clip(c.in, c.n)
		if got != c.want || full != c.full {
			t.Errorf("Clip(%q, %d) = %q, %d; want %q, %d", c.in, c.n, got, full, c.want, c.full)
		}
	}
}

// TestOutputBudget: a File from NewFile keeps features and regions up to
// MaxCost of its buffer, then nothing more, and says so once.
func TestOutputBudget(t *testing.T) {
	f := NewFile(100)
	most := MaxCost(100)
	long := strings.Repeat("x", 1000)
	for range 2 * most.Bytes / 1000 {
		f.Add("sb.test.value", long, "", L(0, 1, "x"))
		f.AddRegion("resource", "r", 0, 1)
	}
	if c := f.Cost(); c.Over(most) {
		t.Errorf("the File holds %+v, over %+v", c, most)
	}
	if !slices.Contains(f.Capped, "output") {
		t.Errorf("Capped %v: no output", f.Capped)
	}
	n := 0
	for _, a := range f.Anomalies {
		if a.Code == "output-capped" {
			n++
		}
	}
	if n != 1 {
		t.Errorf("%d output-capped anomalies, want 1", n)
	}
	// A File made otherwise has no budget.
	g := &File{}
	for range 2 * most.Items {
		g.AddRegion("resource", "r", 0, 1)
	}
	if len(g.Regions) != 2*most.Items {
		t.Errorf("a File with no budget kept %d regions", len(g.Regions))
	}
}
