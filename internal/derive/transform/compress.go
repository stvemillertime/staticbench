package transform

import (
	"bytes"
	"compress/bzip2"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"context"
	"errors"
	"io"

	"github.com/klauspost/compress/zstd"
	"github.com/ulikunitz/xz"
	"github.com/ulikunitz/xz/lzma"
)

// MaxWindow caps the dictionary a decompressor may ask for (LZMA, xz and
// zstd headers name a size the decoder allocates before it reads any
// data). Tests lower it.
var MaxWindow = 128 << 20

func registerCompress() {
	register(
		streaming(Spec{Name: "zlib", Help: "zlib (RFC 1950) decompress", Expands: true}, func(ctx context.Context, in []byte, _ Params) ([]byte, error) {
			r, err := zlib.NewReader(bytes.NewReader(in))
			if err != nil {
				return nil, inputErr("zlib: %v", err)
			}
			return readCapped(ctx, r)
		}),
		streaming(Spec{Name: "zlib_lax", Help: "zlib decompress, keeping what decoded when the stream is cut off or its checksum is wrong (PDF streams)", Expands: true}, zlibLaxFn),
		streaming(Spec{Name: "gzip", Help: "gzip decompress (the first member)", Expands: true}, func(ctx context.Context, in []byte, _ Params) ([]byte, error) {
			r, err := gzip.NewReader(bytes.NewReader(in))
			if err != nil {
				return nil, inputErr("gzip: %v", err)
			}
			r.Multistream(false) // bytes after the member are not an error
			return readCapped(ctx, r)
		}),
		streaming(Spec{Name: "deflate", Help: "raw DEFLATE (RFC 1951) decompress", Expands: true}, func(ctx context.Context, in []byte, _ Params) ([]byte, error) {
			return readCapped(ctx, flate.NewReader(bytes.NewReader(in)))
		}),
		streaming(Spec{Name: "bzip2", Help: "bzip2 decompress", Expands: true}, func(ctx context.Context, in []byte, _ Params) ([]byte, error) {
			return readCapped(ctx, bzip2.NewReader(bytes.NewReader(in)))
		}),
		streaming(Spec{Name: "lzma", Help: "LZMA (.lzma, 13-byte header) decompress", Expands: true}, lzmaFn),
		streaming(Spec{Name: "xz", Help: "xz decompress (the first stream)", Expands: true}, xzFn),
		streaming(Spec{Name: "zstd", Help: "Zstandard decompress", Expands: true}, zstdFn),
	)
}

// zlibLaxFn is zlib as a PDF reader applies it: the
// header must be zlib's, and an error after it (a stream cut short, a
// wrong Adler-32, a corrupt block) ends the output without failing the
// step, as long as something was decoded. Real PDFs need it: a writer
// that gives the stream's length indirectly leaves the reader to find
// "endstream", and a checksum that ends in a CR or LF then loses that
// byte to the line end. The recipe names the tolerance, so a derived
// buffer's lineage says its bytes were not checked.
func zlibLaxFn(ctx context.Context, in []byte, _ Params) ([]byte, error) {
	r, err := zlib.NewReader(bytes.NewReader(in))
	if err != nil {
		return nil, inputErr("zlib: %v", err)
	}
	out, err := readAll(ctx, r)
	if len(out) > MaxOutput {
		return nil, ErrTooLarge
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if err != nil && len(out) == 0 {
		return nil, inputErr("zlib: %v", err)
	}
	return out, nil
}

func lzmaFn(ctx context.Context, in []byte, _ Params) ([]byte, error) {
	r, err := lzma.ReaderConfig{DictCap: max(MaxWindow, lzma.MinDictCap)}.NewReader(bytes.NewReader(in))
	if err != nil {
		return nil, inputErr("%v", err)
	}
	return readCapped(ctx, r)
}

// xzDictSize reads the LZMA2 dictionary size of an xz stream's first
// block, the size the decoder allocates. 0 when the header is not one
// this can read (the decoder then reports what is wrong).
func xzDictSize(in []byte) int64 {
	const streamHeader = 12
	if len(in) < streamHeader+6 {
		return 0
	}
	h := in[streamHeader:]
	size := (int(h[0]) + 1) * 4
	if h[0] == 0 || size > len(h) {
		return 0
	}
	h = h[:size]
	i := 2
	uvarint := func() bool { // a multibyte integer, skipped
		for k := 0; k < 9 && i < len(h); k++ {
			i++
			if h[i-1]&0x80 == 0 {
				return true
			}
		}
		return false
	}
	if h[1]&0x40 != 0 && !uvarint() {
		return 0
	}
	if h[1]&0x80 != 0 && !uvarint() {
		return 0
	}
	for f := 0; f <= int(h[1]&3) && i+2 <= len(h); f++ {
		id, n := h[i], int(h[i+1])
		i += 2
		if id == 0x21 && n == 1 && i < len(h) { // LZMA2: one property byte
			b := h[i]
			switch {
			case b > 40:
				return 0
			case b == 40:
				return 1<<32 - 1
			}
			return (2 | int64(b&1)) << (b/2 + 11)
		}
		i += n
	}
	return 0
}

func xzFn(ctx context.Context, in []byte, _ Params) ([]byte, error) {
	if d := xzDictSize(in); d > int64(MaxWindow) {
		return nil, inputErr("xz: the stream asks for a %d MiB dictionary, over the %d MiB cap", d>>20, MaxWindow>>20)
	}
	r, err := xz.ReaderConfig{SingleStream: true}.NewReader(bytes.NewReader(in))
	if err != nil {
		return nil, inputErr("%v", err)
	}
	return readCapped(ctx, r)
}

func zstdFn(ctx context.Context, in []byte, _ Params) ([]byte, error) {
	r, err := zstd.NewReader(bytes.NewReader(in),
		zstd.WithDecoderConcurrency(1), zstd.WithDecoderLowmem(true),
		zstd.WithDecoderMaxWindow(uint64(max(MaxWindow, zstd.MinWindowSize))), //nolint:gosec // positive
		zstd.WithDecoderMaxMemory(uint64(max(MaxOutput, 1))))                  //nolint:gosec // positive
	if err != nil {
		return nil, inputErr("zstd: %v", err)
	}
	defer r.Close()
	out, err := readCapped(ctx, io.Reader(r))
	if errors.Is(err, zstd.ErrDecoderSizeExceeded) { // the frame header names a size over the cap
		return nil, ErrTooLarge
	}
	return out, err
}
