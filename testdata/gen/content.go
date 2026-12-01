package gen

import (
	"encoding/binary"
	"math/rand/v2"
	"unicode/utf16"
)

// Code returns n bytes of inert filler for a code section: an int3 first (the
// entry point), then repeating int3 runs tagged with the seed. It is never
// meant to execute.
func Code(n int, seed uint64) []byte {
	if n <= 0 {
		return nil
	}
	pat := make([]byte, 16)
	for i := range 8 {
		pat[i] = 0xCC
	}
	binary.LittleEndian.PutUint64(pat[8:], seed)
	b := make([]byte, n)
	for i := range b {
		b[i] = pat[i%len(pat)]
	}
	b[0] = 0xCC
	return b
}

// Pad returns size zero bytes.
func Pad(size int) []byte { return make([]byte, max(size, 0)) }

// Random returns size deterministic pseudo-random bytes for seed.
// ChaCha8's output is fixed by the Go spec, so this is stable across releases.
func Random(size int, seed uint64) []byte {
	var key [32]byte
	binary.LittleEndian.PutUint64(key[:], seed)
	copy(key[8:], "staticbench/testdata/gen")
	b := make([]byte, max(size, 0))
	_, _ = rand.NewChaCha8(key).Read(b)
	return b
}

// Planted is one string placed by Strings.
type Planted struct {
	Value  string
	Wide   bool  // UTF-16LE
	Offset int64 // offset of the first byte
	Len    int64 // encoded length in bytes, without the terminator
}

// StringBlob is a block of NUL-separated strings at known offsets.
type StringBlob struct {
	Data    []byte
	Planted []Planted // offsets relative to Data
}

// At returns the planted strings rebased to absolute file offsets, e.g.
// blob.At(layout.Section(".rdata").Offset).
func (b StringBlob) At(base int64) []Planted {
	out := make([]Planted, len(b.Planted))
	for i, p := range b.Planted {
		p.Offset += base
		out[i] = p
	}
	return out
}

// Strings builds a blob of ASCII (NUL-terminated) and UTF-16LE (double-NUL
// terminated, 2-aligned) strings separated by zero padding. ASCII values must
// be printable ASCII.
func Strings(ascii, wide []string) StringBlob {
	var b StringBlob
	b.Data = make([]byte, 8)
	for _, s := range ascii {
		for i := 0; i < len(s); i++ {
			if s[i] < 0x20 || s[i] > 0x7e {
				panic("gen.Strings: ascii value must be printable: " + s)
			}
		}
		b.Planted = append(b.Planted, Planted{Value: s, Offset: int64(len(b.Data)), Len: int64(len(s))})
		b.Data = append(b.Data, s...)
		b.Data = append(b.Data, 0, 0, 0, 0)
	}
	for _, s := range wide {
		if len(b.Data)%2 != 0 {
			b.Data = append(b.Data, 0)
		}
		u := utf16.Encode([]rune(s))
		b.Planted = append(b.Planted, Planted{Value: s, Wide: true, Offset: int64(len(b.Data)), Len: int64(2 * len(u))})
		for _, c := range u {
			b.Data = binary.LittleEndian.AppendUint16(b.Data, c)
		}
		b.Data = append(b.Data, 0, 0, 0, 0)
	}
	b.Data = append(b.Data, make([]byte, 8)...)
	return b
}
