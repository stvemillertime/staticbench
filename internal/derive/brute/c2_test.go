package brute

import (
	"context"
	"slices"
	"strings"
	"testing"

	"staticbench/testdata/gen"
)

// plantC2 writes s under key at off, and after it the bytes of tail as
// they are.
func plantC2(data []byte, off int, s string, key []byte, tail ...byte) {
	copy(data[off:], xor([]byte(s), key...))
	copy(data[off+len(s):], tail)
}

func scanC2(t *testing.T, data []byte) []C2Hit {
	t.Helper()
	hits, err := ScanC2(context.Background(), data)
	if err != nil {
		t.Fatal(err)
	}
	for _, h := range hits {
		if got := string(Decode(data[h.Offset:h.Offset+h.Length], h.Key)); got != h.Text {
			t.Errorf("%#x: the span decodes to %q, the hit says %q", h.Offset, got, h.Text)
		}
	}
	return hits
}

func c2Texts(hits []C2Hit) []string {
	var out []string
	for _, h := range hits {
		out = append(out, h.Kind+" "+h.Text)
	}
	return out
}

func TestScanC2(t *testing.T) {
	data := gen.Random(1<<20, 11)
	// A NUL encoded with the string (the key), a plain one, and none.
	plantC2(data, 0x1000, "185.220.101.47", []byte{0x5a}, 0x5a)
	plantC2(data, 0x2000, "update.microsoft-cdn.net", []byte{0x37}, 0x37)
	plantC2(data, 0x3000, "https://evil.example.com/gate.php?id=1", []byte{0xa1}, 0)
	plantC2(data, 0x4000, "http://c2.badhost.ru:8080/in", []byte{0xde, 0xad, 0xbe, 0xef}, 0)
	plantC2(data, 0x5000, "https://panel.badhost.top/a", []byte{0x11, 0x22, 0x33}, 0)
	plantC2(data, 0x6000, "cdn.badhost-panel.ru", []byte{0x99}, 0)
	plantC2(data, 0x7000, "45.9.148.3:443", []byte{0xc3}, 0xc3)
	plantC2(data, 0x8000, "stats.badhost-panel.com", []byte{0x91}, 0x91^0x07) // no NUL: a control byte follows
	plantC2(data, 0x9000, "cdn.badhost-panel.ru", []byte{0x66}, 0x66)         // small numbers in the file, its NUL encoded
	plantC2(data, 0xa000, "cdn.badhost-panel.com", []byte{0x66}, 0)           // and a long TLD needs none
	want := []string{
		"ip 185.220.101.47", "domain update.microsoft-cdn.net", "url https://evil.example.com/gate.php?id=1",
		"url http://c2.badhost.ru:8080/in", "url https://panel.badhost.top/a", "domain cdn.badhost-panel.ru",
		"ip 45.9.148.3", "domain stats.badhost-panel.com", "domain cdn.badhost-panel.ru", "domain cdn.badhost-panel.com",
	}
	hits := scanC2(t, data)
	if got := c2Texts(hits); !slices.Equal(got, want) {
		t.Fatalf("hits:\n got %q\nwant %q", got, want)
	}
	if h := hits[3]; h.Offset != 0x4000 || string(h.Key) != "\xde\xad\xbe\xef" {
		t.Errorf("the 4-byte key: %#x %x", h.Offset, h.Key)
	}
}

// What is not believed: each of these is in the file under a key, and
// each breaks one rule.
func TestScanC2Rules(t *testing.T) {
	for _, c := range []struct {
		name, s string
		key     byte
		tail    []byte
	}{
		{"a two-letter TLD with no NUL after it", "cdn.badhost-panel.ru", 0x99, []byte{0x99 ^ 0x07}},
		{"a name of 8 characters", "evil.com", 0x99, []byte{0x99}},
		{"a name that counts up", "cdefghica2.no", 0xb0, []byte{0}},
		{"a two-letter TLD, small numbers in the file, a plain NUL", "cdn.badhost-panel.ru", 0x66, []byte{0}},
		{"a name in two cases", "Update.Microsoft-cdn.net", 0x37, []byte{0x37}},
		{"a name of few letters", "aaaaabaaa.com", 0x99, []byte{0x99}},
		{"a TLD that is not listed", "update.microsoft-cdn.zzz", 0x37, []byte{0x37}},
		{"a name with the key in it (a 0x00 in the file)", "update.microsoft-cdn.net", 'e', []byte{'e'}},
		{"an address with no NUL or port after it", "185.220.101.47", 0x5a, []byte{0x5a ^ 0x07}},
		{"a short address", "3.0.5.28", 0x5a, []byte{0x5a}},
		{"an address of one number", "111.111.111.111", 0x5a, []byte{0x5a}},
		{"a URL with no host", "https://////////", 0xa1, []byte{0xa1}},
		{"text that goes on", "update.microsoft-cdn.net", 0x37, []byte{0x37 ^ '_'}},
	} {
		data := gen.Random(64<<10, 12)
		plantC2(data, 0x1000, c.s, []byte{c.key}, c.tail...)
		if hits := scanC2(t, data); len(hits) != 0 {
			t.Errorf("%s: %q", c.name, c2Texts(hits))
		}
	}
}

// A URL of a scheme that is not known is still its host's name.
func TestScanC2UnknownScheme(t *testing.T) {
	data := gen.Random(64<<10, 19)
	plantC2(data, 0x1000, "zzzz://evil.example.com/a", []byte{0xa1}, 0xa1)
	if got := c2Texts(scanC2(t, data)); !slices.Equal(got, []string{"domain evil.example.com"}) {
		t.Errorf("%q", got)
	}
}

// Plain text is not a name under a key: under 0x01 a '/' is a dot and
// under 0x0e a space is, and a file's own paths and prose read as names
// (most of what a loose scan finds in a Go binary).
func TestScanC2PlainText(t *testing.T) {
	paths := strings.Repeat("golang.org/x/text/transform\x00vendor/golang.org/x/net/idna\x00internal/syscall/windows/registry\x00", 200)
	for _, text := range []string{paths, strings.Repeat(english, 20), strings.ToUpper(strings.Repeat(english, 20))} {
		if hits := scanC2(t, []byte(text)); len(hits) != 0 {
			t.Errorf("plain text: %q", c2Texts(hits))
		}
	}
	// The same key on a real string is found by the NUL encoded with it.
	data := gen.Random(64<<10, 13)
	plantC2(data, 0x1000, "update.microsoft-cdn.net", []byte{0x01}, 0x01)
	if got := c2Texts(scanC2(t, data)); !slices.Equal(got, []string{"domain update.microsoft-cdn.net"}) {
		t.Errorf("under 0x01, before an encoded NUL: %q", got)
	}
}

// Random bytes and zero bytes hold nothing, and neither does a file of
// one byte repeated.
func TestScanC2Nothing(t *testing.T) {
	for name, data := range map[string][]byte{
		"random": gen.Random(4<<20, 14), "zeros": make([]byte, 1<<20), "empty": nil, "short": {0x2e, 0x2f},
		"one byte": []byte(strings.Repeat("\x45", 1<<16)),
	} {
		if hits := scanC2(t, data); len(hits) != 0 {
			t.Errorf("%s: %q", name, c2Texts(hits))
		}
	}
}

func TestScanC2Stops(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := ScanC2(ctx, gen.Random(1<<20, 15)); err == nil {
		t.Fatal("a cancelled scan returned no error")
	}
}

func TestScanC2Cap(t *testing.T) {
	data := gen.Random(1<<20, 16)
	for i := range 2 * MaxC2 {
		plantC2(data, 0x400*(i+1), "update.microsoft-cdn.net", []byte{0x37}, 0x37)
	}
	if hits := scanC2(t, data); len(hits) != MaxC2 {
		t.Fatalf("%d hits, the cap is %d", len(hits), MaxC2)
	}
}

func FuzzScanC2(f *testing.F) {
	seed := gen.Random(4096, 17)
	plantC2(seed, 0x100, "https://evil.example.com/gate.php", []byte{0xa1}, 0)
	plantC2(seed, 0x200, "185.220.101.47", []byte{0x5a}, 0x5a)
	plantC2(seed, 0x300, "http://c2.badhost.ru:8080/in", []byte{0xde, 0xad}, 0)
	f.Add(seed)
	f.Add([]byte("\x00.\x00://"))
	f.Fuzz(func(t *testing.T, data []byte) {
		hits, _ := ScanC2(context.Background(), data)
		for _, h := range hits {
			if h.Offset < 0 || h.Length <= 0 || h.Offset+h.Length > int64(len(data)) || len(h.Key) == 0 {
				t.Fatalf("a hit outside the buffer: %+v", h)
			}
			if got := string(Decode(data[h.Offset:h.Offset+h.Length], h.Key)); got != h.Text {
				t.Fatalf("%#x decodes to %q, not %q", h.Offset, got, h.Text)
			}
		}
	})
}

func BenchmarkScanC2(b *testing.B) {
	data := gen.Random(2<<20, 18)
	b.SetBytes(int64(len(data)))
	for b.Loop() {
		_, _ = ScanC2(context.Background(), data)
	}
}
