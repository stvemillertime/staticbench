package stackstr

import (
	"bytes"
	"testing"
)

// RecoverKey: the key of a string decoded in place, from the file's
// bytes and the plaintext.
func TestRecoverKey(t *testing.T) {
	plain := []byte("ntoskrnl.exe")
	wide := make([]byte, 0, 2*len(plain))
	for _, c := range plain {
		wide = append(wide, c, 0)
	}
	enc := func(b []byte, f func(i int, c byte) byte) []byte {
		out := make([]byte, len(b))
		for i, c := range b {
			out[i] = f(i, c)
		}
		return out
	}
	rc4ish := []byte{0x33, 0x11, 0x17, 0xe9, 0x32, 0x18, 0x3e, 0xa0, 0x3b, 0x19, 0x1f, 0xe1}
	for _, tc := range []struct {
		name      string
		enc, want []byte
		kind      string
		key       []byte
	}{
		{"one-byte xor", enc(plain, func(_ int, c byte) byte { return c ^ 0x55 }), plain, KeyXOR, []byte{0x55}},
		{"one-byte add", enc(plain, func(_ int, c byte) byte { return c + 3 }), plain, KeyAdd, []byte{3}},
		{"a 16-bit key over wide text", enc(wide, func(i int, c byte) byte { return c ^ []byte{0x66, 0}[i%2] }), wide, KeyXOR, []byte{0x66, 0}},
		{"a repeating key", enc(plain, func(i int, c byte) byte { return c ^ "key"[i%3] }), plain, KeyXOR, []byte("key")},
		{"a key that never repeats", enc(plain, func(i int, c byte) byte { return c ^ rc4ish[i] }), plain, "", nil},
		{"the plaintext", plain, plain, "", nil},
		{"a blank buffer", make([]byte, 6), []byte("aaaaaa"), "", nil},
		{"a blank buffer, wide", make([]byte, 12), []byte("a\x00a\x00a\x00a\x00a\x00a\x00"), "", nil},
		{"too short", []byte{'a' ^ 1, 'b' ^ 1, 'c' ^ 1}, []byte("abc"), "", nil},
		{"a key as long as the string", enc(plain[:6], func(i int, c byte) byte { return c ^ rc4ish[i%4] }), plain[:6], "", nil},
		{"lengths differ", plain[:8], plain, "", nil},
	} {
		kind, key, ok := RecoverKey(tc.enc, tc.want)
		if ok != (tc.kind != "") || kind != tc.kind || !bytes.Equal(key, tc.key) {
			t.Errorf("%s: %q % x %v, want %q % x", tc.name, kind, key, ok, tc.kind, tc.key)
		}
	}
}
