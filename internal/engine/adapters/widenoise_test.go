package adapters

import (
	"bytes"
	"context"
	"encoding/binary"
	"slices"
	"testing"

	"staticbench/internal/engine"
	"staticbench/internal/engine/adapters/flosstest"
	"staticbench/internal/evidence"
	"staticbench/testdata/gen"
)

func wideLE(s string) []byte {
	b := make([]byte, 0, 2*len(s)+4)
	for _, r := range s {
		b = append(b, byte(r), byte(r>>8))
	}
	return append(b, 0, 0, 0xff, 0xff)
}

// wideOf are the UTF-16LE strings strx gives for data.
func wideOf(t *testing.T, data []byte) []string {
	t.Helper()
	var out []string
	for _, e := range runAll(t, NewStrx(), memBuf(data), "").Evidence {
		if e.Meta["encoding"] == evidence.EncUTF16LE {
			out = append(out, e.Value)
		}
	}
	slices.Sort(out)
	return out
}

// TestWideNoise (found on a PowerPC Cyclops Blink):
// a big-endian file has no UTF-16LE strings, so its 16-bit tables read one
// byte off are not strings; an ELF's code sections have none either, so
// instruction words are not CJK text. Wide strings in a little-endian
// ELF's data and anywhere in a PE stay.
func TestWideNoise(t *testing.T) {
	// A big-endian 16-bit tolower table: " !\"#…" from an odd offset.
	table := []byte{0xff}
	for c := uint16(0x20); c < 0x7f; c++ {
		lc := c
		if c >= 'A' && c <= 'Z' {
			lc += 0x20
		}
		table = binary.BigEndian.AppendUint16(table, lc)
	}
	table = append(table, 0xff, 0xff, 0xff)
	// MIPS-like little-endian words that read as Han with ASCII between
	// ("lw ra,36(sp)" is 24 00 bf 8f), NULs on both sides.
	code := []byte{0, 0, 0, 0}
	for _, w := range []uint32{0x8fd98fbf, 0x4e00662f, 0x6d4b4e2a, 0x8bd58fd9, 0x4e2a662f} {
		code = binary.LittleEndian.AppendUint32(code, w)
	}
	code = append(code, 0, 0, 0, 0)
	text := wideLE("wide text here")

	t.Run("big-endian ELF", func(t *testing.T) {
		data := gen.ELF(gen.PPC64, gen.Section(".text", code), gen.Section(".rodata", append(append([]byte{}, table...), text...)))
		if b := memBuf(data); b.Format.Endian != "be" {
			t.Fatalf("fixture is %+v", b.Format)
		}
		if w := wideOf(t, data); len(w) != 0 {
			t.Errorf("wide strings in a big-endian file: %q", w)
		}
	})
	t.Run("little-endian ELF", func(t *testing.T) {
		data := gen.ELF(gen.X86_64, gen.Section(".text", append(append([]byte{}, code...), text...)), gen.Section(".rodata", append(append([]byte{}, code...), wideLE("wide in rodata")...)))
		w := wideOf(t, data)
		if !slices.Contains(w, "wide in rodata") || slices.Contains(w, "wide text here") {
			t.Errorf("want the .rodata string and not the .text one: %q", w)
		}
		// The same words in .rodata are still read: only code is barred.
		if len(w) != 2 {
			t.Errorf("want 2 wide strings (the text and the Han in .rodata), got %q", w)
		}
	})
	t.Run("PE keeps wide strings in code", func(t *testing.T) {
		data := gen.PE(gen.Section(".text", text))
		if w := wideOf(t, data); !slices.Contains(w, "wide text here") {
			t.Errorf("a PE's .text wide string is gone: %q", w)
		}
	})
}

// stringsOf are strx's strings for data, as "encoding value".
func stringsOf(t *testing.T, data []byte) []string {
	t.Helper()
	var out []string
	for _, e := range runAll(t, NewStrx(), memBuf(data), "").Evidence {
		out = append(out, e.Meta["encoding"]+" "+e.Value)
	}
	return out
}

// TestStringNoise2: a fat Mach-O has its wide
// strings again; in an ELF and a Mach-O a wide string has a zero code unit
// after it; and x86 code is not UTF-8 text in an ELF or a native PE, where
// the ASCII inside it is an ASCII string.
func TestStringNoise2(t *testing.T) {
	ended := wideLE("wide text here")
	open := append(append([]byte{0, 0}, wideLE("counted text")[:24]...), 0xff, 0xff, 0, 0)
	both := gen.Section(".rodata", append(append([]byte{}, ended...), open...))
	const yes, no = "utf-16le wide text here", "utf-16le counted text"

	t.Run("fat Mach-O", func(t *testing.T) {
		data := gen.Fat(gen.MachO(gen.X86_64, both), gen.MachO(gen.ARM64, both))
		if b := memBuf(data); b.Format.Format != "macho-fat" {
			t.Fatalf("fixture is %+v", b.Format)
		}
		if s := stringsOf(t, data); !slices.Contains(s, yes) || slices.Contains(s, no) {
			t.Errorf("want the terminated wide string of the slices and not the other: %q", s)
		}
	})
	for name, data := range map[string][]byte{"Mach-O": gen.MachO(both), "ELF": gen.ELF(gen.X86_64, both)} {
		t.Run(name, func(t *testing.T) {
			if s := stringsOf(t, data); !slices.Contains(s, yes) || slices.Contains(s, no) {
				t.Errorf("want the terminated wide string and not the other: %q", s)
			}
		})
	}
	t.Run("PE", func(t *testing.T) {
		if s := stringsOf(t, gen.PE(both)); !slices.Contains(s, yes) || !slices.Contains(s, no) {
			t.Errorf("a PE keeps both: %q", s)
		}
	})

	// A RET's opcode before a string in code, and real UTF-8 in data.
	code := append([]byte{0, 1, 0}, "\u00d0RPC_E_FAULT\x00\x01\x00"...)
	real := append([]byte{0, 1, 0}, "Gr\u00f6\u00dfe und L\u00e4nge\x00"...)
	for name, data := range map[string][]byte{
		"ELF": gen.ELF(gen.X86_64, gen.Section(".text", code), gen.Section(".rodata", real)),
		"PE":  gen.PE(gen.Section(".text", code), gen.Section(".rdata", real)),
	} {
		t.Run(name+" code is not UTF-8", func(t *testing.T) {
			s := stringsOf(t, data)
			if !slices.Contains(s, "ascii RPC_E_FAULT") || slices.Contains(s, "utf-8 \u00d0RPC_E_FAULT") || !slices.Contains(s, "utf-8 Gr\u00f6\u00dfe und L\u00e4nge") {
				t.Errorf("want RPC_E_FAULT as ASCII and the .rdata text as UTF-8: %q", s)
			}
		})
	}
	t.Run("Mach-O code is not barred", func(t *testing.T) {
		if s := stringsOf(t, gen.MachO(gen.Section(".text", code))); !slices.Contains(s, "utf-8 \u00d0RPC_E_FAULT") {
			t.Errorf("got %q", s)
		}
	})
}

// TestWideNoiseFLOSS: FLOSS's own static strings go by the same rule.
// flogg reads UTF-16LE in a big-endian file as strx did, and its string
// must not bring back the one strx no longer reports.
func TestWideNoiseFLOSS(t *testing.T) {
	text := wideLE("wide text here")
	data := gen.ELF(gen.PPC64, gen.Section(".rodata", append([]byte{0, 0, 0, 0}, text...)))
	off := int64(bytes.Index(data, text))
	if off < 0 {
		t.Fatal("fixture has no wide text")
	}
	t.Setenv("FAKEFLOSS_DIALECT", "go")
	flosstest.Canned(t, string(gen.FLOSS4JSON(gen.FLOSS4{Deob: true, Stack: []string{"be-stack"},
		Static: []gen.FLOSS4Static{{String: "wide text here", Offset: off, Encoding: "UTF-16LE", Section: ".rodata"}}})))
	fl, _ := fakeFLOSS(t, FLOSSOptions{})
	buf := memBuf(data)
	res, err := engine.Run(context.Background(), fl, nil, buf, engine.Hints{Format: buf.Format}, nil)
	if err != nil {
		t.Fatal(err)
	}
	stack := false
	for _, e := range res.Evidence {
		if e.Meta["encoding"] == evidence.EncUTF16LE {
			t.Errorf("a wide string in a big-endian file, from %s: %q", e.Source, e.Value)
		}
		stack = stack || e.Value == "be-stack"
	}
	if !stack {
		t.Error("flogg's stack string is missing")
	}
}
