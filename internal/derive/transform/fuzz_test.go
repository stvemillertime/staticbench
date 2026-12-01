package transform

import (
	"archive/zip"
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"errors"
	"io"
	"testing"

	"github.com/klauspost/compress/zstd"
	"github.com/ulikunitz/xz"
	"github.com/ulikunitz/xz/lzma"
)

// bombEncoders compress with the encoders Go has, for the cap tests. (The
// known-answer vectors come from other implementations.)
func bombEncoders() map[string]func([]byte) ([]byte, error) {
	via := func(open func(io.Writer) (io.WriteCloser, error)) func([]byte) ([]byte, error) {
		return func(in []byte) ([]byte, error) {
			var b bytes.Buffer
			w, err := open(&b)
			if err != nil {
				return nil, err
			}
			if _, err := w.Write(in); err != nil {
				return nil, err
			}
			err = w.Close()
			return b.Bytes(), err
		}
	}
	return map[string]func([]byte) ([]byte, error){
		// One DEFLATE member, written by archive/zip.
		"unzip": func(in []byte) ([]byte, error) {
			var b bytes.Buffer
			zw := zip.NewWriter(&b)
			w, err := zw.Create("zeros")
			if err != nil {
				return nil, err
			}
			if _, err := w.Write(in); err != nil {
				return nil, err
			}
			err = zw.Close()
			return b.Bytes(), err
		},
		"zlib":     via(func(w io.Writer) (io.WriteCloser, error) { return zlib.NewWriter(w), nil }),
		"zlib_lax": via(func(w io.Writer) (io.WriteCloser, error) { return zlib.NewWriter(w), nil }),
		"gzip":     via(func(w io.Writer) (io.WriteCloser, error) { return gzip.NewWriter(w), nil }),
		"deflate":  via(func(w io.Writer) (io.WriteCloser, error) { return flate.NewWriter(w, flate.BestCompression) }),
		"lzma":     via(func(w io.Writer) (io.WriteCloser, error) { return lzma.NewWriter(w) }),
		"xz":       via(func(w io.Writer) (io.WriteCloser, error) { return xz.NewWriter(w) }),
		"zstd":     via(func(w io.Writer) (io.WriteCloser, error) { return zstd.NewWriter(w) }),
		// Go has no bzip2 encoder: 64 KiB of zeros from Python's bz2.
		"bzip2": func([]byte) ([]byte, error) {
			return []byte("BZh91AY&SY\xd7q\xe9\xeb\x00\x00\x80\xc0\x00\xc0\x00\x00\x08 \x000\x80)\x1a\x01\xa4\x03\x8b\xb9\"\x9c(Hk\xb8\xf4\xf5\x80"), nil
		},
	}
}

// fuzzDecompressor is the done-when's "every decompressor is fuzzed": on
// any input the transform returns without panicking, leaves its input
// alone, and gives either an error or at most MaxOutput bytes.
func fuzzDecompressor(f *testing.F, name string) {
	spec, ok := Lookup(name)
	if !ok || !spec.Expands {
		f.Fatalf("%s is not a decompressor", name)
	}
	for _, k := range kats(f) {
		if k.name == name {
			f.Add(k.in)
		}
	}
	f.Add(bombs(f)[name])
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, in []byte) {
		lowerCaps(t, 1<<20, 1<<20)
		before := bytes.Clone(in)
		out, err := spec.Fn(in, nil)
		if !bytes.Equal(in, before) {
			t.Fatal("the input was changed")
		}
		if err == nil && len(out) > MaxOutput {
			t.Fatalf("%d bytes out, over the cap", len(out))
		}
		if err != nil && !errors.Is(err, ErrInput) && !errors.Is(err, ErrTooLarge) {
			t.Fatalf("an error that is neither ErrInput nor ErrTooLarge: %v", err)
		}
	})
}

func FuzzZlib(f *testing.F)      { fuzzDecompressor(f, "zlib") }
func FuzzZlibLax(f *testing.F)   { fuzzDecompressor(f, "zlib_lax") }
func FuzzGzip(f *testing.F)      { fuzzDecompressor(f, "gzip") }
func FuzzDeflate(f *testing.F)   { fuzzDecompressor(f, "deflate") }
func FuzzBzip2(f *testing.F)     { fuzzDecompressor(f, "bzip2") }
func FuzzLZMA(f *testing.F)      { fuzzDecompressor(f, "lzma") }
func FuzzXZ(f *testing.F)        { fuzzDecompressor(f, "xz") }
func FuzzZstd(f *testing.F)      { fuzzDecompressor(f, "zstd") }
func FuzzLZNT1(f *testing.F)     { fuzzDecompressor(f, "lznt1") }
func FuzzXpress(f *testing.F)    { fuzzDecompressor(f, "xpress") }
func FuzzAPLib(f *testing.F)     { fuzzDecompressor(f, "aplib") }
func FuzzLZ4(f *testing.F)       { fuzzDecompressor(f, "lz4") }
func FuzzLZW(f *testing.F)       { fuzzDecompressor(f, "lzw") }
func FuzzRunLength(f *testing.F) { fuzzDecompressor(f, "runlength") }

// FuzzUnzip: the ZIP reader behind unzip survives any bytes and any
// password, leaves its input alone and keeps to the cap. A member that
// needs another password is a parameter error.
func FuzzUnzip(f *testing.F) {
	spec, _ := Lookup("unzip")
	for _, k := range kats(f) {
		if k.name == "unzip" {
			f.Add(k.in, int64(0), []byte("infected"))
		}
	}
	f.Add(bombs(f)["unzip"], int64(0), []byte(nil))
	f.Fuzz(func(t *testing.T, in []byte, entry int64, password []byte) {
		lowerCaps(t, 1<<20, 1<<20)
		before := bytes.Clone(in)
		p := Params{"entry": {N: entry}}
		if len(password) > 0 {
			p["password"] = Value{B: password}
		}
		out, err := spec.Fn(in, p)
		if !bytes.Equal(in, before) {
			t.Fatal("the input was changed")
		}
		if err == nil && len(out) > MaxOutput {
			t.Fatalf("%d bytes out, over the cap", len(out))
		}
		if err != nil && !errors.Is(err, ErrInput) && !errors.Is(err, ErrTooLarge) && !errors.Is(err, ErrParam) {
			t.Fatalf("an error that is not ErrInput, ErrTooLarge or ErrParam: %v", err)
		}
	})
}

// TestEveryDecompressorFuzzed: a decompressor added to the table without
// a fuzz target here fails.
func TestEveryDecompressorFuzzed(t *testing.T) {
	fuzzed := map[string]bool{"zlib": true, "zlib_lax": true, "gzip": true, "deflate": true, "bzip2": true, "lzma": true, "xz": true,
		"zstd": true, "lznt1": true, "xpress": true, "aplib": true, "lz4": true, "unzip": true,
		"lzw": true, "runlength": true}
	for _, s := range All() {
		if s.Expands != fuzzed[s.Name] {
			t.Errorf("%s: Expands %v, fuzz target %v", s.Name, s.Expands, fuzzed[s.Name])
		}
	}
}

// FuzzPE: the PE repairs survive any bytes.
func FuzzPE(f *testing.F) {
	for _, k := range kats(f) {
		if k.name == "strip_overlay" || k.name == "fix_mz" {
			f.Add(k.in)
		}
	}
	f.Fuzz(func(t *testing.T, in []byte) {
		for _, name := range []string{"strip_overlay", "fix_mz"} {
			out, err := mustSpec(t, name).Fn(in, nil)
			if err == nil && len(out) > len(in) {
				t.Fatalf("%s grew the data", name)
			}
		}
	})
}

// FuzzDecoders: the text decoders survive any bytes and never write more
// than four times their input.
func FuzzDecoders(f *testing.F) {
	f.Add([]byte("aGVsbG8="))
	f.Add([]byte(`<~87cURD]i,"Ebo80~>`))
	f.Add([]byte(`A%u0042\x43\U0001F600`))
	f.Add([]byte("0x41, 42"))
	f.Fuzz(func(t *testing.T, in []byte) {
		for _, name := range []string{"base64", "base32", "base85", "hex", "url", "html", "unicode", "utf16"} {
			out, err := mustSpec(t, name).Fn(in, nil)
			if err == nil && len(out) > 4*len(in)+4 {
				t.Fatalf("%s: %d bytes from %d", name, len(out), len(in))
			}
		}
	})
}
