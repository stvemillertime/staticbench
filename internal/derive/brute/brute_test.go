package brute

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"math"
	"slices"
	"strings"
	"testing"

	"staticbench/internal/derive"
	"staticbench/internal/evidence"
	"staticbench/testdata/gen"
)

const english = `The loader reads its configuration from the last section of the image and
then waits for the operator. Each request carries the host name, the user
name and a short list of the running processes. When the server answers
with a task, the loader writes the next stage to a temporary file, checks
its length against the header and starts it. Nothing else is kept on disk,
and the mutex name is derived from the volume serial number so that only
one copy runs at a time on the same machine.`

func xor(data []byte, key ...byte) []byte { return gen.XOR(data, key) }

// configBlob is a small binary structure the way a config is stored:
// lengths, zero padding and a few short strings, none of them in the
// known-string list.
func configBlob() []byte {
	var b bytes.Buffer
	for i, s := range []string{"10.20.30.40", "8443", "campaign-07", "mtx_91c4e0", "update.bin"} {
		b.Write([]byte{byte(len(s)), 0, 0, 0, byte(i), 0, 0, 0})
		b.WriteString(s)
		b.Write(make([]byte, 32-len(s)))
	}
	b.Write(make([]byte, 96))
	return b.Bytes()
}

func wantFirst(t *testing.T, name string, cs []Candidate, key ...byte) Candidate {
	t.Helper()
	if len(cs) == 0 {
		t.Fatalf("%s: no candidates", name)
	}
	if !bytes.Equal(cs[0].Key, key) {
		var got []string
		for _, c := range cs {
			got = append(got, fmt.Sprintf("%s %.1f", Step(c.Key), c.Score))
		}
		t.Fatalf("%s: want %x first, got %s", name, key, strings.Join(got, ", "))
	}
	if len(cs) > Top {
		t.Errorf("%s: %d candidates, over Top", name, len(cs))
	}
	for i := 1; i < len(cs); i++ {
		if cs[i].Score > cs[i-1].Score {
			t.Errorf("%s: candidate %d outranks %d", name, i, i-1)
		}
	}
	return cs[0]
}

// TestSingle: the right one-byte key ranks first on text, on a PE, on a
// PE with no stub message, on a slice from the middle of a PE's strings
// and on a config blob with nothing recognizable in it.
func TestSingle(t *testing.T) {
	st := gen.XORed([]byte{0x5a})
	plainPE := gen.PE(gen.PE64, gen.Seed(3))
	for _, tc := range []struct {
		name  string
		plain []byte
		key   byte
		magic string
		known string
	}{
		{"text", []byte(english), 0x5a, "", ""},
		// Key 0x20 swaps case: the wrong key 0x00 is not tried, and the
		// keys that leave the letters readable in the other case must lose.
		{"text, key 0x20", []byte(english), 0x20, "", ""},
		{"upper-case text", []byte(strings.ToUpper(english)), 0x41, "", ""},
		{"pe", st.Inner, 0x5a, "MZ", "This program cannot be run in DOS mode"},
		{"pe without a stub", plainPE, 0xc3, "MZ", ""},
		{"config blob", configBlob(), 0x77, "", ""},
		// No magic and no known string: the padding has to say it.
		{"pe from the middle", plainPE[0x90:], 0x3c, "", ""},
		// Base64 of data that uses the whole alphabet. (Base64 of mostly
		// zero bytes is "AAAA…", which the keys that differ from the right
		// one in the low five bits decode to other letters just as well.)
		{"base64", []byte(base64.StdEncoding.EncodeToString(gen.Random(900, 8))), 0x6b, "", ""},
		{"hex digits", []byte(hex.EncodeToString(gen.Random(600, 9))), 0x0f, "", ""},
		{"imports", []byte("\x00\x00kernel32.dll\x00\x00\x00\x00LoadLibraryA\x00\x00GetProcAddress\x00\x00\x00\x00VirtualAlloc\x00\x00\x00\x00\x00\x00\x00\x00"), 0x9e, "", "GetProcAddress"},
	} {
		enc := xor(tc.plain, tc.key)
		keep := bytes.Clone(enc)
		c := wantFirst(t, tc.name, Single(enc), tc.key)
		if !bytes.Equal(enc, keep) {
			t.Fatalf("%s: Single wrote to its input", tc.name)
		}
		if c.Magic != tc.magic {
			t.Errorf("%s: magic %q, want %q", tc.name, c.Magic, tc.magic)
		}
		if tc.known != "" && !slices.Contains(c.Known, tc.known) {
			t.Errorf("%s: known %q, want %q among them", tc.name, c.Known, tc.known)
		}
		if !bytes.Equal(c.Preview, tc.plain[:min(len(tc.plain), PreviewLen)]) {
			t.Errorf("%s: preview %q", tc.name, c.Preview)
		}
	}
	if got := Single(nil); got != nil {
		t.Errorf("no bytes: %v", got)
	}
	if got := Single([]byte{0x41}); len(got) != Top {
		t.Errorf("one byte: %d candidates", len(got))
	}
}

// TestSingleMatchesMeasure: the histogram scoring of Single gives each
// key exactly what scoring its decoded output directly gives.
func TestSingleMatchesMeasure(t *testing.T) {
	st := gen.XORed([]byte{0x5a})
	for name, data := range map[string][]byte{
		"text":   xor([]byte(english), 0x33),
		"pe":     st.Outer[st.Off : st.Off+st.Len],
		"random": gen.Random(4096, 7),
		"config": xor(configBlob(), 0x10),
		"tie":    {1, 1, 2, 2, 3},
		"short":  {0x17},
	} {
		got := map[byte]Candidate{}
		for _, c := range singleAll(data) {
			got[c.Key[0]] = c
		}
		if len(got) != 255 {
			t.Fatalf("%s: %d keys", name, len(got))
		}
		for k := 1; k < 256; k++ {
			f := measure(Decode(data, []byte{byte(k)}))
			c := got[byte(k)]
			if c.Printable != f.printable || c.Bigram != f.bigram || c.Magic != f.magic || !slices.Equal(c.Known, f.known) || math.Abs(c.Score-f.score()) > 1e-9 {
				t.Fatalf("%s key %#x: single %+v, measured %+v (score %v)", name, k, c, f, f.score())
			}
		}
	}
}

// singleAll is Single without the cut to Top.
func singleAll(data []byte) []Candidate {
	saved := topN
	topN = 255
	defer func() { topN = saved }()
	return Single(data)
}

// TestMulti: the right key of 2 to 16 bytes ranks first, on text and on
// a PE, and a key that is a shorter key repeated is listed as the
// shorter one.
func TestMulti(t *testing.T) {
	inner := gen.XORed([]byte{1}).Inner
	text := []byte(strings.Repeat(english+"\n", 4))
	for _, key := range [][]byte{
		{0xde, 0xad, 0xbe, 0xef},
		{0x13, 0x37},
		{0x01, 0x02, 0x03},
		[]byte("k3y-of-7"),
		{0x10, 0x32, 0x54, 0x76, 0x98, 0xba, 0xdc, 0xfe, 0x0f, 0x1e, 0x2d, 0x3c, 0x4b, 0x5a, 0x69, 0x78},
	} {
		for name, plain := range map[string][]byte{"pe": inner, "text": text, "pe from the middle": inner[0x90:]} {
			enc := gen.XOR(plain, key)
			keep := bytes.Clone(enc)
			name = name + " " + Step(key)
			c := wantFirst(t, name, Multi(enc), key...)
			if !bytes.Equal(enc, keep) {
				t.Fatalf("%s: Multi wrote to its input", name)
			}
			if !bytes.Equal(c.Preview, plain[:PreviewLen]) {
				t.Errorf("%s: preview %q", name, c.Preview)
			}
			// And in the merged list.
			wantFirst(t, name+" (all)", run(enc).All(), key...)
		}
	}
	// A one-byte key is Single's: Multi does not list it under 2 to 16.
	for _, c := range Multi(xor(inner, 0x5a)) {
		if len(Reduce(c.Key)) != len(c.Key) || len(c.Key) < MinKeyLen || len(c.Key) > MaxKeyLen {
			t.Errorf("Multi lists %x", c.Key)
		}
	}
	wantFirst(t, "single in the merged list", run(xor(inner, 0x5a)).All(), 0x5a)
	if got := Multi([]byte{1, 2, 3}); len(got) != 0 {
		t.Errorf("3 bytes: %v", got)
	}
}

func TestReduce(t *testing.T) {
	for in, want := range map[string]string{"abab": "ab", "aaaa": "a", "abc": "abc", "abcabc": "abc", "aab": "aab", "abaab": "abaab", "": "", "abababab": "ab"} {
		if got := string(Reduce([]byte(in))); got != want {
			t.Errorf("Reduce(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestAddRules(t *testing.T) {
	c := Candidate{Key: []byte{1}, Score: 5}
	c.AddRules([]string{"a"})
	c.AddRules([]string{"a", "b", "c"})
	if c.Score != 5+wRule*maxRules || len(c.Rules) != 3 {
		t.Errorf("%+v", c)
	}
	c.AddRules(nil)
	if c.Score != 5 {
		t.Errorf("rules removed: %v", c.Score)
	}
}

// TestScan: the whole-file scan finds an XOR-encoded PE inside another
// file with keys of 1 to 16 bytes, gives the span and the key that
// decode it, and reports nothing for plain files.
func TestScan(t *testing.T) {
	for _, key := range [][]byte{
		{0x5a},
		{0xde, 0xad, 0xbe, 0xef},
		{0x01, 0x02, 0x03},
		[]byte("k3y-of-7"),
		{0x10, 0x32, 0x54, 0x76, 0x98, 0xba, 0xdc, 0xfe, 0x0f, 0x1e, 0x2d, 0x3c, 0x4b, 0x5a, 0x69, 0x78},
	} {
		st := gen.XORed(key)
		keep := bytes.Clone(st.Outer)
		hits := scan(st.Outer)
		if !bytes.Equal(st.Outer, keep) {
			t.Fatal("Scan wrote to its input")
		}
		if len(hits) != 1 {
			t.Fatalf("key %x: %d hits: %+v", key, len(hits), hits)
		}
		h := hits[0]
		if h.Kind != KindPE || h.Offset != st.Off || h.Length != int64(len(st.Inner)) || !bytes.Equal(h.Key, key) || h.Stub != st.Off+0x4e {
			t.Fatalf("key %x: hit %+v, want the image at %#x+%#x", key, h, st.Off, len(st.Inner))
		}
		// The hit's recipe makes the inner PE.
		parent := evidence.NewBuffer(sha256.Sum256(st.Outer), st.Outer, nil)
		b, err := derive.Run(context.Background(), parent, h.Recipe())
		if err != nil || !bytes.Equal(b.Data, st.Inner) || b.Format.Format != "pe" {
			t.Fatalf("key %x: recipe %q: %v", key, h.Recipe(), err)
		}
	}

	// No stub message: a one-byte key is still found by its headers, a
	// longer one is not.
	plain := gen.PE(gen.PE64, gen.Seed(3))
	blob := slices.Concat(gen.Random(301, 1), xor(plain, 0x77), gen.Random(64, 2))
	hits := scan(blob)
	if len(hits) != 1 || hits[0].Kind != KindPE || hits[0].Offset != 301 || hits[0].Length != int64(len(plain)) || !bytes.Equal(hits[0].Key, []byte{0x77}) || hits[0].Stub != -1 {
		t.Fatalf("no stub, one byte: %+v", hits)
	}
	if hits := scan(slices.Concat(gen.Random(301, 1), xor(plain, 0x77, 0x78))); len(hits) != 0 {
		t.Errorf("no stub, two bytes: %+v", hits)
	}

	// The message alone (its header overwritten): reported from the
	// message on, with the key as it stands there.
	st := gen.XORed([]byte{0xa1, 0xb2, 0xc3})
	cut := bytes.Clone(st.Outer)
	copy(cut[st.Off:], make([]byte, 0x40))
	hits = scan(cut)
	at := st.Off + 0x4e
	if len(hits) != 1 || hits[0].Kind != KindStub || hits[0].Offset != at || hits[0].Length != int64(len(cut))-at {
		t.Fatalf("stub only: %+v", hits)
	}
	if dec := Decode(cut[at:at+12], hits[0].Key); string(dec) != "This program" {
		t.Errorf("stub only: key %x decodes %q", hits[0].Key, dec)
	}

	// Plain files and noise: nothing.
	for name, data := range map[string][]byte{
		"plain pe with a stub": gen.XORed([]byte{1}).Inner,
		"random":               gen.Random(1<<16, 5),
		"zeros":                make([]byte, 1<<16),
		"empty":                nil,
		"short":                []byte("MZ"),
	} {
		if hits := scan(data); len(hits) != 0 {
			t.Errorf("%s: %+v", name, hits)
		}
	}

	// Two images, and one that straddles the scan's chunks.
	a, b := gen.XORed([]byte{0x11}), gen.XORed([]byte{0x22, 0x33})
	enc := func(s gen.XORStage) []byte { return s.Outer[s.Off : s.Off+s.Len] }
	pad := make([]byte, scanChunk-len(enc(a))-0x4e-9)
	two := slices.Concat(enc(a), pad, enc(b))
	hits = scan(two)
	if len(hits) != 2 || hits[0].Offset != 0 || hits[1].Offset != int64(len(enc(a))+len(pad)) || !bytes.Equal(hits[1].Key, []byte{0x22, 0x33}) || hits[1].Kind != KindPE {
		t.Fatalf("two images: %+v", hits)
	}
}

func FuzzScan(f *testing.F) {
	st := gen.XORed([]byte{0xde, 0xad, 0xbe, 0xef})
	f.Add(st.Outer[st.Off : st.Off+0x200])
	f.Add(xor([]byte("MZ"+strings.Repeat("\x00", 0x3a)+"\x40\x00\x00\x00PE\x00\x00"+strings.Repeat("\xff", 64)), 0x41))
	f.Add([]byte("This program cannot be run in DOS mode"))
	f.Fuzz(func(t *testing.T, data []byte) {
		for _, h := range scan(data) {
			if h.Offset < 0 || h.Length <= 0 || h.Offset+h.Length > int64(len(data)) || len(h.Key) == 0 || len(h.Key) > MaxKeyLen {
				t.Fatalf("hit out of bounds: %+v of %d bytes", h, len(data))
			}
			if _, err := derive.Parse(h.Recipe()); err != nil {
				t.Fatalf("recipe %q: %v", h.Recipe(), err)
			}
		}
	})
}

func FuzzRun(f *testing.F) {
	f.Add(xor([]byte(english), 0x5a))
	f.Add([]byte{0})
	f.Fuzz(func(t *testing.T, data []byte) {
		r := run(data)
		for _, c := range slices.Concat(r.Single, r.Multi, r.All()) {
			if len(c.Key) == 0 || len(c.Key) > MaxKeyLen || len(c.Preview) > PreviewLen || math.IsNaN(c.Score) {
				t.Fatalf("candidate %+v", c)
			}
		}
		if len(r.Single) > Top || len(r.Multi) > Top {
			t.Fatalf("%d and %d candidates", len(r.Single), len(r.Multi))
		}
	})
}

func BenchmarkRun(b *testing.B) {
	data := gen.XOR(gen.XORed([]byte{1}).Inner, []byte{0xde, 0xad, 0xbe, 0xef})
	data = bytes.Repeat(data, SampleMax/len(data)+1)[:SampleMax]
	b.SetBytes(int64(len(data)))
	for b.Loop() {
		run(data)
	}
}

func BenchmarkScan(b *testing.B) {
	data := slices.Concat(gen.Random(16<<20, 3), gen.XORed([]byte{0x5a}).Outer)
	b.SetBytes(int64(len(data)))
	for b.Loop() {
		if len(scan(data)) != 1 {
			b.Fatal("no hit")
		}
	}
}

// run and scan are Run and Scan with no deadline.
func run(data []byte) *Result {
	r, err := Run(context.Background(), data)
	if err != nil {
		panic(err)
	}
	return r
}

func scan(data []byte) []Hit {
	h, err := Scan(context.Background(), data)
	if err != nil {
		panic(err)
	}
	return h
}
