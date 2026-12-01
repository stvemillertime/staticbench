package transform

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"testing"

	"staticbench/testdata/gen"
)

// olestream reads a stream by entry or by path, from the mini stream or
// from sectors of its own, in one piece or in several.
func TestOLEStream(t *testing.T) {
	spec := mustSpec(t, "olestream")
	data := gen.OLEMacros()
	word := gen.Random(5000, 20)
	run := func(in []byte, p Params) ([]byte, error) {
		t.Helper()
		before := bytes.Clone(in)
		out, err := spec.Fn(in, p)
		if !bytes.Equal(in, before) {
			t.Fatal("olestream changed its input")
		}
		return out, err
	}
	for _, tc := range []struct {
		note string
		in   []byte
		p    Params
		want []byte
		err  error
	}{
		{note: "by path", in: data, p: Params{"path": sv("WordDocument")}, want: word},
		{note: "a path is not case-sensitive", in: data, p: Params{"path": sv("worddocument")}, want: word},
		{note: "a mini stream by path", in: data, p: Params{"path": sv("Macros/VBA/_VBA_PROJECT")}, want: []byte{0xcc, 0x61, 0xff, 0xff, 0, 0, 0}},
		{note: "in pieces", in: gen.OLEFragment(data, 3), p: Params{"path": sv("/WordDocument")}, want: word},
		{note: "a storage", in: data, p: Params{"path": sv("Macros/VBA")}, err: ErrInput},
		{note: "no such path", in: data, p: Params{"path": sv("Macros/nothing")}, err: ErrInput},
		{note: "the root", in: data, p: Params{"entry": nv(0)}, err: ErrInput},
		{note: "past the directory", in: data, p: Params{"entry": nv(1 << 20)}, err: ErrInput},
		{note: "neither", in: data, p: Params{}, err: ErrParam},
		{note: "both", in: data, p: Params{"entry": nv(1), "path": sv("WordDocument")}, err: ErrParam},
		{note: "not a compound file", in: make([]byte, 4096), p: Params{"entry": nv(1)}, err: ErrInput},
	} {
		got, err := run(tc.in, tc.p)
		if tc.err != nil {
			if !errors.Is(err, tc.err) {
				t.Errorf("%s: got %v, want %v", tc.note, err, tc.err)
			}
			continue
		}
		if err != nil || !bytes.Equal(got, tc.want) {
			t.Errorf("%s: %d bytes, %v", tc.note, len(got), err)
		}
	}

	// A chain that loops is an error, not a hang: point WordDocument's
	// second sector back at its first.
	cyc := bytes.Clone(data)
	first := firstSector(t, cyc, "WordDocument")
	binary.LittleEndian.PutUint32(cyc[512+4*(first+1):], first)
	if _, err := run(cyc, Params{"path": sv("WordDocument")}); !errors.Is(err, ErrInput) {
		t.Errorf("a looping chain: %v", err)
	}
}

// firstSector is the start sector of the stream at name in a file from
// gen.OLE (its directory is sector nFAT, right after the one FAT sector).
func firstSector(t *testing.T, data []byte, name string) uint32 {
	t.Helper()
	c, err := openCFB(data)
	if err != nil {
		t.Fatal(err)
	}
	dir := c.directory()
	i, ok := lookup(dir, name)
	if !ok {
		t.Fatalf("no %s", name)
	}
	return dir[i].start
}

// rtf_hex reads hex past the tricks that hide it, and agrees with the
// hex step on plain hex.
func TestRTFHex(t *testing.T) {
	spec := mustSpec(t, "rtf_hex")
	for _, tc := range []struct{ in, want string }{
		{"0102 0a\r\n0b", "01020a0b"},
		{`01{\*\x 9999}02`, "0102"},
		{`01{\*\x {9999}{\*\y 88}77}02`, "0102"},
		{`01{02}03{}04`, "01020304"},
		{`01\par 02\'ff03\bin2 99\{04`, "01020304"},
		{`01zz02,03`, "010203"},
		{`0102}0304`, "0102"},
		{`010`, "01"},
		{`\bin99999 01`, ""},
	} {
		got, err := spec.Fn([]byte(tc.in), nil)
		if tc.want == "" {
			if !errors.Is(err, ErrInput) {
				t.Errorf("%q: got %x, %v", tc.in, got, err)
			}
			continue
		}
		if err != nil || hex.EncodeToString(got) != tc.want {
			t.Errorf("%q: got %x, %v, want %s", tc.in, got, err, tc.want)
		}
	}
	plain := []byte("d0cf11e0a1b11ae1\r\n0001 0203")
	want, _ := mustSpec(t, "hex").Fn(plain, nil)
	if got, _ := spec.Fn(plain, nil); !bytes.Equal(got, want) {
		t.Errorf("plain hex: %x, the hex step %x", got, want)
	}
	head, total := RTFHex([]byte("00112233"), 2)
	if !bytes.Equal(head, []byte{0, 0x11}) || total != 4 {
		t.Errorf("RTFHex keep 2: %x, %d", head, total)
	}
}

// FuzzOLEStream: on any bytes olestream returns, without touching its
// input, an ErrInput, ErrParam or at most the input's length.
func FuzzOLEStream(f *testing.F) {
	f.Add(gen.OLEMacros(), int64(1), []byte("WordDocument"))
	f.Add(gen.OLEFragment(gen.OLEMacros(), 3), int64(3), []byte("Macros/VBA/dir"))
	f.Add(gen.OLEMSI(), int64(4), []byte{})
	f.Fuzz(func(t *testing.T, in []byte, entry int64, path []byte) {
		spec := mustSpec(t, "olestream")
		before := bytes.Clone(in)
		for _, p := range []Params{{"entry": nv(entry)}, {"path": bv(path)}} {
			out, err := spec.Fn(in, p)
			if !bytes.Equal(in, before) {
				t.Fatal("olestream changed its input")
			}
			if err != nil && !errors.Is(err, ErrInput) && !errors.Is(err, ErrParam) && !errors.Is(err, ErrTooLarge) {
				t.Fatalf("an error that is not ErrInput, ErrParam or ErrTooLarge: %v", err)
			}
			if len(out) > len(in) {
				t.Fatalf("%d bytes from %d", len(out), len(in))
			}
		}
	})
}

// FuzzRTFHex: rtf_hex never writes more than half its input and keeps
// what RTFHex says.
func FuzzRTFHex(f *testing.F) {
	f.Add([]byte(`01{\*\x {9999}}02\'ff\bin2 99 03`))
	f.Add([]byte(`{{{{}}}}\bin-5 \bin999999999999999999 ab`))
	f.Fuzz(func(t *testing.T, in []byte) {
		out, err := mustSpec(t, "rtf_hex").Fn(in, nil)
		if err != nil && !errors.Is(err, ErrInput) {
			t.Fatal(err)
		}
		if len(out) > len(in)/2 {
			t.Fatalf("%d bytes from %d", len(out), len(in))
		}
		head, total := RTFHex(in, 16)
		if int64(len(out)) != total || !bytes.Equal(head, out[:min(16, len(out))]) {
			t.Fatalf("rtf_hex %x, RTFHex %x of %d", out, head, total)
		}
	})
}
