package stackstr

import "bytes"

// A decoder's output seen at an address of the file's own data was decoded
// in place: the file holds the encoded bytes there, and the plaintext says
// what the key is.

// Limits of RecoverKey.
const (
	// maxKeyLen is the longest repeating key looked for.
	maxKeyLen = 64
	// keyProof is how many bytes past the first period must agree with
	// it: fewer would agree by chance.
	keyProof = 4
)

// RecoverKey finds the key that turns enc, the bytes a file holds, into
// want, the plaintext of the same length: a one-byte XOR key, then a
// one-byte key added, then the shortest XOR key that repeats (a 16-bit
// key over UTF-16 text is one of two bytes). It returns the key's kind
// (KeyXOR or KeyAdd) and bytes. False when enc is blank (one value
// throughout: a buffer the decoder fills, not its input), when it is the
// plaintext already, when the two are shorter than MinLen, and when no
// such key fits.
// Checked on cca1850725f2…: "ntoskrnl.exe" (UTF-16) at .rdata 0x26a8 is
// under xor 66 00; its three registry strings in .data are under a key
// that changes every four bytes, and get none.
func RecoverKey(enc, want []byte) (kind string, key []byte, ok bool) {
	n := len(want)
	if n < MinLen || len(enc) != n || bytes.Equal(enc, want) || bytes.Count(enc, enc[:1]) == n {
		return "", nil, false
	}
	one := func(f func(e, w byte) byte) (byte, bool) {
		k := f(enc[0], want[0])
		for i := 1; i < n; i++ {
			if f(enc[i], want[i]) != k {
				return 0, false
			}
		}
		return k, true
	}
	if k, ok := one(func(e, w byte) byte { return e ^ w }); ok {
		return KeyXOR, []byte{k}, true
	}
	if k, ok := one(func(e, w byte) byte { return e - w }); ok {
		return KeyAdd, []byte{k}, true
	}
	ks := make([]byte, n)
	for i := range ks {
		ks[i] = enc[i] ^ want[i]
	}
	for p := 2; p <= maxKeyLen && p+keyProof <= n; p++ {
		if bytes.Equal(ks[p:], ks[:n-p]) {
			return KeyXOR, ks[:p], true
		}
	}
	return "", nil, false
}
