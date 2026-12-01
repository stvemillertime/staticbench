package transform

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"strings"
	"testing"

	"staticbench/testdata/gen"
)

func unhexT(t testing.TB, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(strings.ReplaceAll(s, " ", ""))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func bv(b []byte) Value               { return Value{B: b} }
func sv(s string) Value               { return Value{B: []byte(s)} }
func nv(n int64) Value                { return Value{N: n} }
func wv(w string) Value               { return Value{W: w} }
func hv(t testing.TB, s string) Value { return Value{B: unhexT(t, s)} }

// The compressed vectors' plaintext. zlib, deflate, gzip, bzip2, lzma and
// xz were made by Python's zlib, gzip, bz2 and lzma modules, zstd and the
// lz4 frame by the zstd and lz4 command-line tools: none by the decoders
// under test. (The two tools were given one more "abc".)
var katText = []byte("staticbench transform known answer: " + strings.Repeat("abcabcabc", 8))

// kat is one known-answer case: in through the transform with params is
// want, or fails with err.
type kat struct {
	name   string // the transform
	note   string
	params Params
	in     []byte
	want   []byte
	err    error
}

func kats(t testing.TB) []kat {
	h := func(s string) []byte { return unhexT(t, s) }
	nistKey := hv(t, "2b7e151628aed2a6abf7158809cf4f3c")
	nistPT := h("6bc1bee22e409f96e93d7e117393172a")
	z85 := sv("0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ.-:+=^!/*?&<>()[]{}@%$#")

	// A minimal PE: headers to 0x100, one section of 0x100 raw bytes at
	// 0x100, then a 7-byte overlay.
	pe := make([]byte, 0x200)
	copy(pe, "MZ")
	binary.LittleEndian.PutUint32(pe[0x3c:], 0x40)
	copy(pe[0x40:], "PE\x00\x00")
	binary.LittleEndian.PutUint16(pe[0x44:], 0x8664)
	binary.LittleEndian.PutUint16(pe[0x46:], 1)        // one section
	copy(pe[0x58:], ".text")                           // the section table follows the 20-byte COFF header
	binary.LittleEndian.PutUint32(pe[0x58+16:], 0x100) // SizeOfRawData
	binary.LittleEndian.PutUint32(pe[0x58+20:], 0x100) // PointerToRawData
	withOverlay := append(bytes.Clone(pe), "OVERLAY"...)
	noMZ := bytes.Clone(pe)
	noMZ[0], noMZ[1] = 0, 0
	noSig := bytes.Clone(noMZ)
	copy(noSig[0x40:], "\x00\x00\x00\x00")
	noLfanew := bytes.Clone(noMZ)
	binary.LittleEndian.PutUint32(noLfanew[0x3c:], 0)

	// RFC 8439 2.4.2.
	sunscreen := []byte("Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.")
	rfcKey := hv(t, "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")

	return []kat{
		{name: "xor", params: Params{"key": hv(t, "20")}, in: []byte("abc"), want: []byte("ABC")},
		{name: "xor", note: "repeating key", params: Params{"key": sv("ab")}, in: h("00 00 00"), want: []byte("aba")},
		{name: "xor", note: "rolling=inc", params: Params{"key": hv(t, "01"), "rolling": wv("inc")}, in: h("00 00 00"), want: h("01 02 03")},
		{name: "xor", note: "rolling=dec", params: Params{"key": hv(t, "01"), "rolling": wv("dec")}, in: h("00 00 00"), want: h("01 00 ff")},
		{name: "xor", note: "rolling=cipher", params: Params{"key": hv(t, "00"), "rolling": wv("cipher")}, in: h("41 03 01"), want: h("41 42 02")},
		{name: "xor", note: "rolling=plain", params: Params{"key": hv(t, "00"), "rolling": wv("plain")}, in: h("41 03 01"), want: h("41 42 43")},
		{name: "xor", note: "rolling with a long key", params: Params{"key": sv("ab"), "rolling": wv("inc")}, in: h("00"), err: ErrParam},
		{name: "xor", note: "no key", params: Params{}, in: h("00"), err: ErrParam},
		{name: "add", params: Params{"value": nv(1)}, in: h("ff 00"), want: h("00 01")},
		{name: "add", note: "width 16 leaves the odd byte", params: Params{"value": nv(1), "width": nv(16)}, in: h("ff ff 01"), want: h("00 00 01")},
		{name: "add", note: "width 32", params: Params{"value": nv(0x01000000), "width": nv(32)}, in: h("00 00 00 ff"), want: h("00 00 00 00")},
		{name: "add", note: "width 7", params: Params{"value": nv(1), "width": nv(7)}, in: h("00"), err: ErrParam},
		{name: "sub", params: Params{"value": nv(1)}, in: h("00 02"), want: h("ff 01")},
		{name: "rol", params: Params{"bits": nv(1)}, in: h("81"), want: h("03")},
		{name: "rol", note: "width 32", params: Params{"bits": nv(8), "width": nv(32)}, in: h("44 33 22 11"), want: h("11 44 33 22")},
		{name: "ror", params: Params{"bits": nv(1), "width": nv(16)}, in: h("01 00"), want: h("00 80")},
		{name: "ror", note: "width 8", params: Params{"bits": nv(4)}, in: h("a5"), want: h("5a")},
		{name: "rc4", note: "the Key/Plaintext vector", params: Params{"key": sv("Key")}, in: h("bbf316e8d940af0ad3"), want: []byte("Plaintext")},
		{name: "aes", note: "SP 800-38A F.2.2 CBC-AES128", params: Params{"key": nistKey, "iv": hv(t, "000102030405060708090a0b0c0d0e0f")},
			in: h("7649abac8119b246cee98e9b12e9197d"), want: nistPT},
		{name: "aes", note: "SP 800-38A F.1.2 ECB-AES128", params: Params{"key": nistKey, "mode": wv("ecb")},
			in: h("3ad77bb40d7a3660a89ecaf32466ef97"), want: nistPT},
		{name: "aes", note: "SP 800-38A F.5.2 CTR-AES128", params: Params{"key": nistKey, "mode": wv("ctr"), "iv": hv(t, "f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff")},
			in: h("874d6191b620e3261bef6864990db6ce"), want: nistPT},
		{name: "aes", note: "GCM spec test case 2", params: Params{"key": bv(make([]byte, 16)), "mode": wv("gcm"), "iv": bv(make([]byte, 12))},
			in: h("0388dace60b6a392f328c2b971b2fe78 ab6e47d42cec13bdf53a67b21257bddf"), want: make([]byte, 16)},
		{name: "aes", note: "GCM with a bad tag", params: Params{"key": bv(make([]byte, 16)), "mode": wv("gcm"), "iv": bv(make([]byte, 12))},
			in: h("0388dace60b6a392f328c2b971b2fe78 ab6e47d42cec13bdf53a67b21257bdde"), err: ErrInput},
		{name: "aes", note: "a 15-byte key", params: Params{"key": bv(make([]byte, 15)), "mode": wv("ecb")}, in: make([]byte, 16), err: ErrParam},
		{name: "aes", note: "CBC without an IV", params: Params{"key": nistKey}, in: make([]byte, 16), err: ErrParam},
		{name: "aes", note: "a partial block", params: Params{"key": nistKey, "mode": wv("ecb")}, in: make([]byte, 17), err: ErrInput},
		{name: "chacha20", note: "RFC 8439 2.4.2, first block of the ciphertext",
			params: Params{"key": rfcKey, "nonce": hv(t, "000000000000004a00000000"), "counter": nv(1)},
			in:     sunscreen[:16], want: h("6e2e359a2568f98041ba0728dd0d6981")},
		{name: "chacha20", note: "a 16-byte key", params: Params{"key": bv(make([]byte, 16)), "nonce": bv(make([]byte, 12))}, in: h("00"), err: ErrParam},
		{name: "chacha20", note: "a 7-byte nonce", params: Params{"key": rfcKey, "nonce": bv(make([]byte, 7))}, in: h("00"), err: ErrParam},
		{name: "chacha20", note: "the counter runs out", params: Params{"key": rfcKey, "nonce": bv(make([]byte, 12)), "counter": nv(0xFFFFFFFF)}, in: make([]byte, 65), err: ErrParam},

		{name: "base64", in: []byte("aGVsbG8="), want: []byte("hello")},
		{name: "base64", note: "no padding, line breaks, URL-safe", in: []byte("-_\r\n-_"), want: h("fb ff bf")},
		{name: "base64", note: "custom alphabet", params: Params{"alphabet": sv("ZYXWVUTSRQPONMLKJIHGFEDCBAzyxwvutsrqponmlkjihgfedcba9876543210+/")},
			in: []byte("zTEhyT1="), want: []byte("hello")},
		{name: "base64", note: "a 63-character alphabet", params: Params{"alphabet": sv(strings.Repeat("A", 63))}, in: []byte("AAAA"), err: ErrParam},
		{name: "base64", note: "not base64", in: []byte("a!!!"), err: ErrInput},
		{name: "base32", in: []byte("nbswy3dp"), want: []byte("hello")},
		{name: "base32", note: "padded", in: []byte("MZXW6YQ="), want: []byte("foob")},
		{name: "base85", note: "Ascii85", in: []byte(`<~87cURD]i,"Ebo80~>`), want: []byte("Hello World!")},
		{name: "base85", note: "Z85's own vector", params: Params{"alphabet": z85}, in: []byte("HelloWorld"), want: h("86 4f d2 6f b5 59 f7 5b")},
		{name: "base85", note: "one character over", params: Params{"alphabet": z85}, in: []byte("HelloW"), err: ErrInput},
		{name: "hex", in: []byte("0x41, 42:43\n\\x44 4a"), want: []byte("ABCDJ")},
		{name: "hex", note: "odd digits", in: []byte("414"), err: ErrInput},
		{name: "hex", note: "a PDF end marker", in: []byte("41 42\n43>"), want: []byte("ABC")},
		{name: "hex", note: "an odd last digit before the end marker is that digit and a zero", in: []byte("41427>"), want: []byte("ABp")},
		{name: "hex", note: "nothing after the end marker is read", in: []byte("4142> zz"), want: []byte("AB")},
		{name: "hex", note: "not hex", in: []byte("4g"), err: ErrInput},
		{name: "url", in: []byte("%41%2fb%zz%4"), want: []byte("A/b%zz%4")},
		{name: "html", in: []byte("&lt;a&#x41;&amp;&#66;"), want: []byte("<aA&B")},
		{name: "unicode", in: []byte(`\u0041%u0042\x43\U0001F600\ud83d\ude00 \uZZ`), want: []byte("ABC\U0001F600\U0001F600 \\uZZ")},
		{name: "unicode", note: "as=utf16le", params: Params{"as": wv("utf16le")}, in: []byte(`%u9090%u4141\xcc`), want: h("90 90 41 41 cc")},
		{name: "utf16", in: h("ff fe 68 00 69 00 3d d8 00 de 21"), want: []byte("hi\U0001F600")},
		{name: "reverse", in: []byte("abc"), want: []byte("cba")},
		{name: "swap", in: h("01 02 03 04 05"), want: h("02 01 04 03 05")},
		{name: "swap", note: "width 4", params: Params{"width": nv(4)}, in: h("01 02 03 04 05"), want: h("04 03 02 01 05")},
		{name: "swap", note: "width 3", params: Params{"width": nv(3)}, in: h("01"), err: ErrParam},
		{name: "nibble", in: h("12 f0"), want: h("21 0f")},
		{name: "slice", params: Params{"offset": nv(1), "len": nv(2)}, in: []byte("abcd"), want: []byte("bc")},
		{name: "slice", note: "to the end", params: Params{"offset": nv(1)}, in: []byte("abcd"), want: []byte("bcd")},
		{name: "slice", note: "past the end", params: Params{"offset": nv(1), "len": nv(4)}, in: []byte("abcd"), err: ErrInput},
		{name: "skip", params: Params{"n": nv(3)}, in: []byte("abcd"), want: []byte("d")},
		{name: "skip", note: "past the end", params: Params{"n": nv(5)}, in: []byte("abcd"), err: ErrInput},
		{name: "take", params: Params{"n": nv(3)}, in: []byte("abcd"), want: []byte("abc")},
		{name: "take", note: "more than there is", params: Params{"n": nv(9)}, in: []byte("abcd"), want: []byte("abcd")},

		{name: "zlib", in: h("78da2b2e492cc94c4e4acd4bce5028294acc2b4ecb2fca55c8cecb2fcf5300f2ca538bac14129392a98200dd37296c"), want: katText},
		{name: "zlib", note: "bytes after the stream", in: h("78da2b2e492cc94c4e4acd4bce5028294acc2b4ecb2fca55c8cecb2fcf5300f2ca538bac14129392a98200dd37296c 00 11 22"), want: katText},
		{name: "zlib", note: "not zlib", in: []byte("hello"), err: ErrInput},
		{name: "zlib", note: "the last checksum byte is missing", in: h("78da2b2e492cc94c4e4acd4bce5028294acc2b4ecb2fca55c8cecb2fcf5300f2ca538bac14129392a98200dd3729"), err: ErrInput},
		{name: "zlib_lax", in: h("78da2b2e492cc94c4e4acd4bce5028294acc2b4ecb2fca55c8cecb2fcf5300f2ca538bac14129392a98200dd37296c"), want: katText},
		{name: "zlib_lax", note: "the last checksum byte is missing", in: h("78da2b2e492cc94c4e4acd4bce5028294acc2b4ecb2fca55c8cecb2fcf5300f2ca538bac14129392a98200dd3729"), want: katText},
		{name: "zlib_lax", note: "a wrong checksum", in: h("78da2b2e492cc94c4e4acd4bce5028294acc2b4ecb2fca55c8cecb2fcf5300f2ca538bac14129392a9820000000000"), want: katText},
		{name: "zlib_lax", note: "not zlib", in: []byte("hello"), err: ErrInput},
		{name: "zlib_lax", note: "a header and nothing decoded", in: h("78da"), err: ErrInput},
		{name: "deflate", in: h("2b2e492cc94c4e4acd4bce5028294acc2b4ecb2fca55c8cecb2fcf5300f2ca538bac14129392a98200"), want: katText},
		{name: "gzip", in: h("1f8b08000000000002ff2b2e492cc94c4e4acd4bce5028294acc2b4ecb2fca55c8cecb2fcf5300f2ca538bac14129392a982006b4d54f76c000000"), want: katText},
		{name: "gzip", note: "bytes after the member", in: h("1f8b08000000000002ff2b2e492cc94c4e4acd4bce5028294acc2b4ecb2fca55c8cecb2fcf5300f2ca538bac14129392a982006b4d54f76c000000 de ad"), want: katText},
		{name: "bzip2", in: h("425a683931415926535928e0a89c0000329980400000103b6b9c80200040ca68d194fd534f2850d34c006129ebc1243354000ea4923d96176fc897ed214b5179f30b899ff17724538509028e0a89c0"), want: katText},
		{name: "lzma", in: h("5d00008000ffffffffffffffff00399d08470dd9cef1a836f5ffe9383ceb242c70a4e82f9b86af6103416fb80c165280a72a68e7494324477ffff7059800"), want: katText},
		{name: "xz", in: h("fd377a585a000004e6d6b4460200210116000000742fe5a3e0006b002b5d00399d08470dd9cef1a836f5ffe9383ceb242c70a4e82f9b86af6103416fb80c165280a72a68e749311500000000a63f266f208adaa80001476c9a41badb1fb6f37d010000000004595a"), want: katText},
		{name: "zstd", in: h("28b52ffd246f7d0100740273746174696362656e6368207472616e73666f726d206b6e6f776e20616e737765723a2061626301002f51f70489902425"), want: append(bytes.Clone(katText), "abc"...)},
		{name: "zstd", note: "not zstd", in: []byte("hello, this is not a frame"), err: ErrInput},

		// [MS-XCA] has no byte-level LZNT1 example; these are assembled from
		// its format description (3.1): header 0xB003 = compressed, 4 data
		// bytes; flags 0x02; 'a'; tuple 0x0006 = 1 back, 9 long.
		{name: "lznt1", note: "one compressed chunk", in: h("03 b0 02 61 06 00"), want: bytes.Repeat([]byte("a"), 10)},
		{name: "lznt1", note: "a stored chunk, a compressed chunk, the end mark", in: h("02 30 78 79 7a 03 b0 02 61 06 00 00 00 ff"), want: []byte("xyzaaaaaaaaaa")},
		{name: "lznt1", note: "a match that reaches before its chunk", in: h("02 30 78 79 7a 02 b0 01 02 00"), err: ErrInput},
		{name: "lznt1", note: "a truncated chunk", in: h("03 b0 02 61"), err: ErrInput},
		// [MS-OVBA] 3.2.2 and 3.2.3: VBA's compressed container is LZNT1
		// behind a signature byte (01), so the spec's two examples, less
		// that byte, are published LZNT1 vectors.
		{name: "lznt1", note: "[MS-OVBA] normal compression", in: h("19 b0 00 61 62 63 64 65 66 67 68 00 69 6a 6b 6c 6d 6e 6f 70 00 71 72 73 74 75 76 2e"), want: []byte("abcdefghijklmnopqrstuv.")},
		{name: "lznt1", note: "[MS-OVBA] maximum compression", in: h("03 b0 02 61 45 00"), want: bytes.Repeat([]byte("a"), 73)},
		// [MS-XCA] 4.1 and 4.2, the Plain LZ77 examples.
		{name: "xpress", note: "[MS-XCA] the alphabet", in: h("3f 00 00 00 61 62 63 64 65 66 67 68 69 6a 6b 6c 6d 6e 6f 70 71 72 73 74 75 76 77 78 79 7a"), want: []byte("abcdefghijklmnopqrstuvwxyz")},
		{name: "xpress", note: "[MS-XCA] abc x 100", in: h("ff ff ff 1f 61 62 63 17 00 0f ff 26 01"), want: bytes.Repeat([]byte("abc"), 100)},
		{name: "xpress", note: "a match before the start", in: h("ff ff ff ff 08 00"), err: ErrInput},
		// Assembled from aPLib's depacker: literal 'a'; tag bits 110 110
		// 111 0001 110 with the bytes 03, 03 and 00 where they are read.
		{name: "aplib", note: "short matches and a single byte", in: h("61 db 03 03 8e 00"), want: bytes.Repeat([]byte("a"), 8)},
		// 'a'; 0 'b'; 10, gamma 3, byte 02 (offset 2), gamma 4 (+2 under
		// 128: six bytes); 110 and 00 to end.
		{name: "aplib", note: "a gamma-coded match", in: h("61 52 62 02 60 00"), want: []byte("abababab")},
		{name: "aplib", note: "no end mark", in: h("61 52 62 02"), err: ErrInput},
		{name: "lz4", note: "a raw block", in: h("35 61 62 63 03 00"), want: []byte("abcabcabcabc")},
		{name: "lz4", note: "a frame from the lz4 tool", in: h("04224d186440a732000000ff1873746174696362656e6368207472616e73666f726d206b6e6f776e20616e737765723a2061626303003050626361626300000000e7663a2c"), want: append(bytes.Clone(katText), "abc"...)},
		{name: "lz4", note: "a match before the start", in: h("15 61 05 00"), err: ErrInput},
		// The PDF filters. LZW: the PDF Reference's own
		// example (EarlyChange 1), and katText from Go's compress/lzw
		// encoder, which grows the code width late (EarlyChange 0).
		{name: "lzw", note: "the PDF Reference's example", in: h("80 0B 60 50 22 0C 0C 85 01"), want: []byte("-----A---B")},
		{name: "lzw", note: "Go's encoder, early 0", params: Params{"early": nv(0)}, in: h("801cce8613a1a4c662329b8c668101d0e461371cccc6f391b4406b371bcee6e10440e677329c8751d3118cc32593c9a512b954b6532f964c25d319a4ce6d01"), want: katText},
		{name: "lzw", note: "no end code", in: h("80 0B 60 50 22 0C 0C"), want: []byte("-----A---")},
		{name: "lzw", note: "a code before any entry", in: h("80 7F C0"), err: ErrInput},
		{name: "runlength", note: "a copy, a run, the end", in: h("02 61 62 63 FE 7A 80 61"), want: []byte("abczzz")},
		{name: "runlength", note: "no end marker", in: h("00 41 FF"), want: []byte("A")},
		{name: "base85", note: "a PDF stream: no opening marker, a z, bytes after the end", in: []byte("87cURD]i,\"Ebo80z~>\r\njunk"), want: append([]byte("Hello World!"), 0, 0, 0, 0)},
		{name: "predictor", note: "PNG sub, Paeth, average", params: Params{"predictor": nv(12), "columns": nv(3)},
			in: h("01 01 01 01  04 00 00 00  03 05 00 01"), want: h("01 02 03 01 02 03 05 03 04")},
		{name: "predictor", note: "PNG up, a short last row", params: Params{"predictor": nv(15), "columns": nv(3)},
			in: h("02 01 02 03  02 01 01"), want: h("01 02 03 02 03")},
		{name: "predictor", note: "PNG, two bytes a sample", params: Params{"predictor": nv(10), "columns": nv(2), "colors": nv(2)},
			in: h("01 01 02 03 04"), want: h("01 02 04 06")},
		{name: "predictor", note: "TIFF", params: Params{"predictor": nv(2), "columns": nv(3)}, in: h("01 01 01 05 00 01"), want: h("01 02 03 05 05 06")},
		{name: "predictor", note: "none", params: Params{"predictor": nv(1)}, in: h("05 06"), want: h("05 06")},
		{name: "predictor", note: "a PNG filter type that is not one", params: Params{"predictor": nv(12), "columns": nv(1)}, in: h("05 01"), err: ErrInput},
		{name: "predictor", note: "a predictor that is not one", params: Params{"predictor": nv(3)}, in: h("05 01"), err: ErrParam},

		// ZIP archives from other implementations (the members are two lines
		// of text): Python's zipfile, Info-ZIP "zip -P infected" (ZipCrypto,
		// one member stored) and libarchive's bsdtar (WinZip AES-256).
		{name: "unzip", note: "zipfile, DEFLATE, the first member", in: h("504b03041400000008000a526f5dce98e652250000003f0000000900000068656c6c6f2e7478742b2e492cc94c4e4acd4bce50484e2c2a4b5548cbac28292d4ab552c848cdc9c9c74f720100504b03041400000008000a526f5d17c9bc981800000016000000090000006469722f622e7478742b4e4dcecf4b51c84dcd4d4a2dd251282ec92f4a4de10200504b010214031400000008000a526f5dce98e652250000003f000000090000000000000000000000a4810000000068656c6c6f2e747874504b010214031400000008000a526f5d17c9bc981800000016000000090000000000000000000000a4814c0000006469722f622e747874504b050600000000020002006e0000008b0000000000"), want: zipHello},
		{name: "unzip", note: "zipfile, by name", in: h("504b03041400000008000a526f5dce98e652250000003f0000000900000068656c6c6f2e7478742b2e492cc94c4e4acd4bce50484e2c2a4b5548cbac28292d4ab552c848cdc9c9c74f720100504b03041400000008000a526f5d17c9bc981800000016000000090000006469722f622e7478742b4e4dcecf4b51c84dcd4d4a2dd251282ec92f4a4de10200504b010214031400000008000a526f5dce98e652250000003f000000090000000000000000000000a4810000000068656c6c6f2e747874504b010214031400000008000a526f5d17c9bc981800000016000000090000000000000000000000a4814c0000006469722f622e747874504b050600000000020002006e0000008b0000000000"), params: Params{"name": {B: []byte("dir/b.txt")}}, want: zipB},
		{name: "unzip", note: "zipfile, bzip2", in: h("504b03042e0000000c000a526f5dce98e6524e0000003f0000000900000068656c6c6f2e747874425a6839314159265359c2a6899500001c59800010400000103b659f402000219126344da9e2429931320c8ce69948bab4267d7a8d82f8ca02df6c1805101a99a5eb3cfe2ee48a70a121854d132a504b03042e0000000c000a526f5d17c9bc983b00000016000000090000006469722f622e747874425a6839314159265359d281a842000009d180001040041e039c0020003100d00110d946d4f4189fd54260229bb136560bb9229c28486940d42100504b01022e032e0000000c000a526f5dce98e6524e0000003f000000090000000000000000000000a4810000000068656c6c6f2e747874504b01022e032e0000000c000a526f5d17c9bc983b00000016000000090000000000000000000000a481750000006469722f622e747874504b050600000000020002006e000000d70000000000"), params: Params{"entry": {N: 1}}, want: zipB},
		{name: "unzip", note: "Info-ZIP ZipCrypto", in: h("504b03041400090008000a526f5dce98e652310000003f0000000900000068656c6c6f2e7478748f1340ebb0e008a46c38040968aeabb8f1234024f5a6ba2104d40d75a9a0865a70db0df92b0ca9342c7b57a032f3c5f36f504b0708ce98e652310000003f000000504b03040a00090000000a526f5d17c9bc98220000001600000005000000622e7478740b03fdde7317fb86ba9ff25b1903585a4f0f65f482149f109ed389fcc938a4154536504b070817c9bc982200000016000000504b01021e031400090008000a526f5dce98e652310000003f000000090000000000000001000000a4810000000068656c6c6f2e747874504b01021e030a00090000000a526f5d17c9bc982200000016000000050000000000000000000000a48168000000622e747874504b050600000000020002006a000000bd0000000000"), params: Params{"password": {B: []byte("infected")}}, want: zipHello},
		{name: "unzip", note: "Info-ZIP ZipCrypto, stored", in: h("504b03041400090008000a526f5dce98e652310000003f0000000900000068656c6c6f2e7478748f1340ebb0e008a46c38040968aeabb8f1234024f5a6ba2104d40d75a9a0865a70db0df92b0ca9342c7b57a032f3c5f36f504b0708ce98e652310000003f000000504b03040a00090000000a526f5d17c9bc98220000001600000005000000622e7478740b03fdde7317fb86ba9ff25b1903585a4f0f65f482149f109ed389fcc938a4154536504b070817c9bc982200000016000000504b01021e031400090008000a526f5dce98e652310000003f000000090000000000000001000000a4810000000068656c6c6f2e747874504b01021e030a00090000000a526f5d17c9bc982200000016000000050000000000000000000000a48168000000622e747874504b050600000000020002006a000000bd0000000000"), params: Params{"entry": {N: 1}, "password": {B: []byte("infected")}}, want: zipB},
		{name: "unzip", note: "bsdtar AES-256", in: h("504b03041400090063000a526f5d00000000000000003f00000009002b0068656c6c6f2e74787455540d0007c4ccf96ac4ccf96ac4ccf96a75780b000104f501000004140000000199070001004145030800f5582a9c86015213b6133fcd333f3b4102f2e6865b6e6e8ad8b38cda36a347b4ec086da6ea7d5694853aed6fb32f08688f9c9f447179d6d7c3eecc245e4f241f2b504b0708ce98e652410000003f000000504b03041400090063000a526f5d00000000000000001600000005002b00622e74787455540d0007c4ccf96ac4ccf96ac4ccf96a75780b000104f501000004140000000199070001004145030800efef566499796fd668a6aaab8f8ba82e7408ce06dcf73790de4296c7dd158f8eebbddcd9c329c8f254c9db9264571fdc1e7458ac504b070817c9bc983400000016000000504b010214031400090063000a526f5dce98e652410000003f00000009002b000000000000000000a4810000000068656c6c6f2e74787455540d0007c4ccf96ac4ccf96ac4ccf96a75780b000104f501000004140000000199070001004145030800504b010214031400090063000a526f5d17c9bc98340000001600000005002b000000000000000000a481a3000000622e74787455540d0007c4ccf96ac4ccf96ac4ccf96a75780b000104f501000004140000000199070001004145030800504b05060000000002000200c0000000350100000000"), params: Params{"entry": {N: 1}, "password": {B: []byte("infected")}}, want: zipB},
		{name: "unzip", note: "no password", in: h("504b03041400090063000a526f5d00000000000000003f00000009002b0068656c6c6f2e74787455540d0007c4ccf96ac4ccf96ac4ccf96a75780b000104f501000004140000000199070001004145030800f5582a9c86015213b6133fcd333f3b4102f2e6865b6e6e8ad8b38cda36a347b4ec086da6ea7d5694853aed6fb32f08688f9c9f447179d6d7c3eecc245e4f241f2b504b0708ce98e652410000003f000000504b03041400090063000a526f5d00000000000000001600000005002b00622e74787455540d0007c4ccf96ac4ccf96ac4ccf96a75780b000104f501000004140000000199070001004145030800efef566499796fd668a6aaab8f8ba82e7408ce06dcf73790de4296c7dd158f8eebbddcd9c329c8f254c9db9264571fdc1e7458ac504b070817c9bc983400000016000000504b010214031400090063000a526f5dce98e652410000003f00000009002b000000000000000000a4810000000068656c6c6f2e74787455540d0007c4ccf96ac4ccf96ac4ccf96a75780b000104f501000004140000000199070001004145030800504b010214031400090063000a526f5d17c9bc98340000001600000005002b000000000000000000a481a3000000622e74787455540d0007c4ccf96ac4ccf96ac4ccf96a75780b000104f501000004140000000199070001004145030800504b05060000000002000200c0000000350100000000"), err: ErrPassword},
		{name: "unzip", note: "the wrong password", in: h("504b03041400090008000a526f5dce98e652310000003f0000000900000068656c6c6f2e7478748f1340ebb0e008a46c38040968aeabb8f1234024f5a6ba2104d40d75a9a0865a70db0df92b0ca9342c7b57a032f3c5f36f504b0708ce98e652310000003f000000504b03040a00090000000a526f5d17c9bc98220000001600000005000000622e7478740b03fdde7317fb86ba9ff25b1903585a4f0f65f482149f109ed389fcc938a4154536504b070817c9bc982200000016000000504b01021e031400090008000a526f5dce98e652310000003f000000090000000000000001000000a4810000000068656c6c6f2e747874504b01021e030a00090000000a526f5d17c9bc982200000016000000050000000000000000000000a48168000000622e747874504b050600000000020002006a000000bd0000000000"), params: Params{"password": {B: []byte("malware")}}, err: ErrPassword},
		{name: "unzip", note: "a wrong password is a parameter error", in: h("504b03041400090008000a526f5dce98e652310000003f0000000900000068656c6c6f2e7478748f1340ebb0e008a46c38040968aeabb8f1234024f5a6ba2104d40d75a9a0865a70db0df92b0ca9342c7b57a032f3c5f36f504b0708ce98e652310000003f000000504b03040a00090000000a526f5d17c9bc98220000001600000005000000622e7478740b03fdde7317fb86ba9ff25b1903585a4f0f65f482149f109ed389fcc938a4154536504b070817c9bc982200000016000000504b01021e031400090008000a526f5dce98e652310000003f000000090000000000000001000000a4810000000068656c6c6f2e747874504b01021e030a00090000000a526f5d17c9bc982200000016000000050000000000000000000000a48168000000622e747874504b050600000000020002006a000000bd0000000000"), params: Params{"password": {B: []byte("malware")}}, err: ErrParam},
		{name: "unzip", note: "no such entry", in: h("504b03041400000008000a526f5dce98e652250000003f0000000900000068656c6c6f2e7478742b2e492cc94c4e4acd4bce50484e2c2a4b5548cbac28292d4ab552c848cdc9c9c74f720100504b03041400000008000a526f5d17c9bc981800000016000000090000006469722f622e7478742b4e4dcecf4b51c84dcd4d4a2dd251282ec92f4a4de10200504b010214031400000008000a526f5dce98e652250000003f000000090000000000000000000000a4810000000068656c6c6f2e747874504b010214031400000008000a526f5d17c9bc981800000016000000090000000000000000000000a4814c0000006469722f622e747874504b050600000000020002006e0000008b0000000000"), params: Params{"entry": {N: 2}}, err: ErrInput},
		{name: "unzip", note: "no such name", in: h("504b03041400000008000a526f5dce98e652250000003f0000000900000068656c6c6f2e7478742b2e492cc94c4e4acd4bce50484e2c2a4b5548cbac28292d4ab552c848cdc9c9c74f720100504b03041400000008000a526f5d17c9bc981800000016000000090000006469722f622e7478742b4e4dcecf4b51c84dcd4d4a2dd251282ec92f4a4de10200504b010214031400000008000a526f5dce98e652250000003f000000090000000000000000000000a4810000000068656c6c6f2e747874504b010214031400000008000a526f5d17c9bc981800000016000000090000000000000000000000a4814c0000006469722f622e747874504b050600000000020002006e0000008b0000000000"), params: Params{"name": {B: []byte("b.txt")}}, err: ErrInput},
		{name: "unzip", note: "entry and name", in: h("504b03041400000008000a526f5dce98e652250000003f0000000900000068656c6c6f2e7478742b2e492cc94c4e4acd4bce50484e2c2a4b5548cbac28292d4ab552c848cdc9c9c74f720100504b03041400000008000a526f5d17c9bc981800000016000000090000006469722f622e7478742b4e4dcecf4b51c84dcd4d4a2dd251282ec92f4a4de10200504b010214031400000008000a526f5dce98e652250000003f000000090000000000000000000000a4810000000068656c6c6f2e747874504b010214031400000008000a526f5d17c9bc981800000016000000090000000000000000000000a4814c0000006469722f622e747874504b050600000000020002006e0000008b0000000000"), params: Params{"entry": {N: 0}, "name": {B: []byte("hello.txt")}}, err: ErrParam},
		{name: "unzip", note: "not a zip", in: []byte("PK\x03\x04 but nothing else"), err: ErrInput},

		{name: "strip_overlay", in: withOverlay, want: pe},
		{name: "strip_overlay", note: "no overlay", in: pe, want: pe},
		{name: "strip_overlay", note: "not a PE", in: make([]byte, 0x200), err: ErrInput},
		{name: "fix_mz", note: "MZ wiped", in: noMZ, want: pe},
		{name: "fix_mz", note: "MZ and the PE signature wiped", in: noSig, want: pe},
		{name: "fix_mz", note: "MZ and e_lfanew wiped", in: noLfanew, want: pe},
		{name: "fix_mz", note: "nothing to repair", in: make([]byte, 0x200), err: ErrInput},

		{name: "olestream", note: "WordDocument of gen.OLEMacros", in: gen.OLEMacros(), params: Params{"entry": nv(1)}, want: gen.Random(5000, 20)},
		{name: "olestream", note: "not a compound file", in: make([]byte, 0x200), params: Params{"entry": nv(1)}, err: ErrInput},
		{name: "rtf_hex", in: []byte(`d0{\*\x 99}cf\par 11\'ffe0`), want: h("d0 cf 11 e0")},
		{name: "rtf_hex", note: "no digits", in: []byte(`{\*\x 99}\par`), err: ErrInput},
	}
}

// The members of the ZIP vectors.
var (
	zipHello = []byte("staticbench carve fixture: hello hello hello hello hello hello\n")
	zipB     = []byte("second member, stored\n")
)

// TestKnownAnswers is the done-when's "every transform has a known-answer
// test": each case decodes to its answer, no transform changes its input,
// and every registered transform has at least one passing case.
func TestKnownAnswers(t *testing.T) {
	covered := map[string]bool{}
	for _, k := range kats(t) {
		label := k.name
		if k.note != "" {
			label += " (" + k.note + ")"
		}
		spec, ok := Lookup(k.name)
		if !ok {
			t.Errorf("%s: no such transform", label)
			continue
		}
		before := bytes.Clone(k.in)
		got, err := spec.Fn(k.in, k.params)
		if !bytes.Equal(k.in, before) {
			t.Errorf("%s: the transform changed its input", label)
		}
		switch {
		case k.err != nil:
			if !errors.Is(err, k.err) {
				t.Errorf("%s: err = %v, want %v", label, err, k.err)
			}
		case err != nil:
			t.Errorf("%s: %v", label, err)
		case !bytes.Equal(got, k.want):
			t.Errorf("%s:\n got %x\nwant %x", label, got, k.want)
		default:
			covered[k.name] = true
		}
	}
	for _, s := range All() {
		if !covered[s.Name] {
			t.Errorf("%s has no passing known-answer case", s.Name)
		}
	}
}

// TestSpecs: the table is well formed, which the recipe grammar and the
// editor's help rely on.
func TestSpecs(t *testing.T) {
	if len(All()) < 30 {
		t.Errorf("%d transforms registered", len(All()))
	}
	for _, s := range All() {
		if s.Help == "" || strings.ToLower(s.Name) != s.Name || strings.ContainsAny(s.Name, " |(),=@\"") {
			t.Errorf("%s: name or help", s.Name)
		}
		seen := map[string]bool{}
		optional := false
		for _, p := range s.Params {
			if seen[p.Name] || p.Name == "" {
				t.Errorf("%s: parameter %q", s.Name, p.Name)
			}
			seen[p.Name] = true
			if p.Required && optional {
				t.Errorf("%s: required %s follows an optional parameter", s.Name, p.Name)
			}
			optional = optional || !p.Required
			if (p.Kind == Word) != (len(p.Values) > 0) {
				t.Errorf("%s: %s is a Word without names, or has names and is not one", s.Name, p.Name)
			}
		}
		if got, ok := Lookup(s.Name); !ok || got != s {
			t.Errorf("%s: Lookup", s.Name)
		}
	}
	if u := mustSpec(t, "aes").Usage(); u != "aes(key, iv?, mode?, pad?, aad?)" {
		t.Errorf("usage %q", u)
	}
	if u := mustSpec(t, "zlib").Usage(); u != "zlib" {
		t.Errorf("usage %q", u)
	}
}

func mustSpec(t testing.TB, name string) *Spec {
	t.Helper()
	s, ok := Lookup(name)
	if !ok {
		t.Fatalf("no transform %s", name)
	}
	return s
}

func TestAESPKCS7(t *testing.T) {
	key, iv := []byte("0123456789abcdef"), []byte("fedcba9876543210")
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	padded := append([]byte("config=1"), bytes.Repeat([]byte{8}, 8)...)
	ct := make([]byte, 16)
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(ct, padded)
	p := Params{"key": bv(key), "iv": bv(iv), "pad": wv("pkcs7")}
	got, err := aesFn(ct, p)
	if err != nil || string(got) != "config=1" {
		t.Errorf("pkcs7: %q %v", got, err)
	}
	delete(p, "pad")
	if got, err = aesFn(ct, p); err != nil || !bytes.Equal(got, padded) {
		t.Errorf("pad=none keeps the padding: %x %v", got, err)
	}
	p["pad"] = wv("pkcs7")
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(ct, []byte("no padding here!"))
	if _, err = aesFn(ct, p); !errors.Is(err, ErrInput) {
		t.Errorf("bad padding: %v", err)
	}
}

// TestChaChaNonces: the 8-byte (original) nonce is the IETF layout with a
// zero first word, and a 24-byte nonce is XChaCha20, which differs.
func TestChaChaNonces(t *testing.T) {
	key, in := bytes.Repeat([]byte{7}, 32), bytes.Repeat([]byte{0}, 100)
	n8 := []byte("12345678")
	a, err := chachaFn(in, Params{"key": bv(key), "nonce": bv(n8)})
	if err != nil {
		t.Fatal(err)
	}
	b, err := chachaFn(in, Params{"key": bv(key), "nonce": bv(append(make([]byte, 4), n8...))})
	if err != nil || !bytes.Equal(a, b) {
		t.Errorf("8-byte nonce: %v", err)
	}
	x, err := chachaFn(in, Params{"key": bv(key), "nonce": bv(bytes.Repeat([]byte{1}, 24))})
	if err != nil || bytes.Equal(a, x) || len(x) != len(in) {
		t.Errorf("24-byte nonce: %v", err)
	}
	back, _ := chachaFn(x, Params{"key": bv(key), "nonce": bv(bytes.Repeat([]byte{1}, 24))})
	if !bytes.Equal(back, in) {
		t.Error("XChaCha20 does not invert itself")
	}
}

// lzwRuns is an LZW stream (EarlyChange 1) of a zero and then n codes,
// each the entry the decoder is making: runs of 2, 3, … zeros.
func lzwRuns(n int) []byte {
	var out []byte
	var acc uint64
	bits := 0
	put := func(code, width int) {
		acc = acc<<width | uint64(code) //nolint:gosec // non-negative
		for bits += width; bits >= 8; bits -= 8 {
			out = append(out, byte(acc>>(bits-8)))
		}
	}
	width, next := 9, 258
	put(256, width)
	put(0, width)
	for range n {
		put(next, width)
		if next++; next+1 >= 1<<width && width < 12 {
			width++
		}
	}
	put(257, width)
	if bits > 0 {
		out = append(out, byte(acc<<(8-bits)))
	}
	return out
}

// lowerCaps runs a test with small caps and puts the real ones back.
func lowerCaps(t testing.TB, out, window int) {
	t.Helper()
	o, w := MaxOutput, MaxWindow
	MaxOutput, MaxWindow = out, window
	t.Cleanup(func() { MaxOutput, MaxWindow = o, w })
}

// bombs are small inputs that decode to much more than the cap.
func bombs(t testing.TB) map[string][]byte {
	h := func(s string) []byte { return unhexT(t, s) }
	// 64 KiB of zeros, made by the same tools as the known-answer vectors.
	zeros := make([]byte, 64<<10)
	out := map[string][]byte{
		// LZNT1: a literal and then matches of 4095 bytes fill each chunk.
		"lznt1": bytes.Repeat(h("03 b0 02 00 fc 0f"), 64),
		// Xpress: a literal, then one match of 1 MiB one byte back.
		"xpress": h("ff ff ff 7f 00 07 00 0f ff 00 00 00 00 10 00"),
		// aPLib: 'a', then 24,000 short matches (110 and the byte 03: three
		// bytes from one back). Eight of them take three tag bytes, each
		// placed where the depacker reads it; then 110 and 00 to end.
		"aplib": append(append([]byte("a"), bytes.Repeat(h("db 03 03 6d 03 03 03 b6 03 03 03"), 3000)...), 0xc0, 0x00),
		// LZ4: one literal, then a match with a long length extension.
		"lz4": append(append(h("1f 00 01 00"), bytes.Repeat([]byte{0xff}, 600)...), 0x00),
		// LZW: a zero, then each new code as it is made (KwKwK), so each
		// decodes to one zero more than the last.
		"lzw": lzwRuns(400),
		// RunLength: 128 zeros from every two bytes.
		"runlength": bytes.Repeat(h("81 00"), 600),
	}
	for name, enc := range bombEncoders() {
		b, err := enc(zeros)
		if err != nil {
			t.Fatal(name, err)
		}
		out[name] = b
	}
	return out
}

// TestOutputCap is the done-when's "every decompressor is output-capped":
// each one stops with ErrTooLarge instead of producing more than
// MaxOutput.
func TestOutputCap(t *testing.T) {
	bs := bombs(t)
	// With the real caps every bomb decodes (to 64 KiB or more), so the
	// vectors are sound.
	for _, s := range All() {
		if !s.Expands {
			continue
		}
		in, ok := bs[s.Name]
		if !ok {
			t.Errorf("%s expands and has no bomb in this test", s.Name)
			continue
		}
		out, err := s.Fn(in, nil)
		if err != nil || len(out) < 60<<10 {
			t.Errorf("%s: the bomb decodes to %d bytes: %v", s.Name, len(out), err)
		}
	}
	lowerCaps(t, 16<<10, MaxWindow)
	for _, s := range All() {
		if !s.Expands {
			continue
		}
		out, err := s.Fn(bs[s.Name], nil)
		if !errors.Is(err, ErrTooLarge) || out != nil {
			t.Errorf("%s under a 16 KiB cap: %d bytes, err %v", s.Name, len(out), err)
		}
	}
}

// TestWindowCap: a header that asks for a huge dictionary is refused
// before the decoder allocates it.
func TestWindowCap(t *testing.T) {
	lowerCaps(t, MaxOutput, 1<<20)
	// .lzma header: properties, a 1 GiB dictionary, unknown size.
	lz := unhexT(t, "5d 00 00 00 40 ff ff ff ff ff ff ff ff 00")
	if _, err := lzmaFn(context.Background(), lz, nil); !errors.Is(err, ErrInput) {
		t.Errorf("lzma with a 1 GiB dictionary: %v", err)
	}
	// The xz vector with its LZMA2 dictionary byte raised to 1 GiB (the
	// block header's CRC is then wrong, which the size check comes before).
	x := kats(t)
	for _, k := range x {
		if k.name == "xz" {
			b := bytes.Clone(k.in)
			if b[14] != 0x21 || b[16] != 0x16 {
				t.Fatalf("xz vector: filter %#x, dictionary byte %#x", b[14], b[16])
			}
			if d := xzDictSize(b); d != 8<<20 {
				t.Errorf("xzDictSize = %d", d)
			}
			b[16] = 0x26
			if d := xzDictSize(b); d != 2<<30 {
				t.Errorf("xzDictSize = %d", d)
			}
			if _, err := xzFn(context.Background(), b, nil); !errors.Is(err, ErrInput) || !strings.Contains(err.Error(), "dictionary") {
				t.Errorf("xz with a 2 GiB dictionary: %v", err)
			}
		}
	}
}
