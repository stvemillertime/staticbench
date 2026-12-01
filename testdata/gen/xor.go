package gen

import "bytes"

// XORStage is XORed's fixture.
type XORStage struct {
	Outer, Inner []byte
	// The encoded inner PE in Outer.
	Off, Len int64
	Key      []byte
}

// XORed is an outer PE that stores a whole inner PE XORed with a
// repeating key, the key starting at the inner PE's first byte
// (the XOR brute force's fixture). The inner PE has the DOS stub
// message and StageMarker; neither appears in the outer file as plain
// bytes. Both PEs are generated; nothing in the fixture or its tests
// runs either.
func XORed(key []byte) XORStage {
	inner := PE(PE64, DLL, DOSStub, Seed(9), Section(".rdata", Strings([]string{StageMarker, "second inner string"}, nil).Data))
	enc := XOR(inner, key)
	outer := PE(PE64, Seed(11), Section(".ndata", enc))
	st := XORStage{Outer: outer, Inner: inner, Off: int64(bytes.Index(outer, enc)), Len: int64(len(enc)), Key: bytes.Clone(key)}
	if st.Off < 0 || bytes.Contains(outer, []byte(StageMarker)) || bytes.Contains(outer, []byte("This program")) {
		panic("gen: XORed fixture is not laid out as expected")
	}
	return st
}

// XOR is data XORed with the repeating key.
func XOR(data, key []byte) []byte {
	out := make([]byte, len(data))
	for i, b := range data {
		out[i] = b ^ key[i%len(key)]
	}
	return out
}

// XORC2Text are the addresses XORC2's fixture holds under XOR keys, in
// the order they are in the file: a URL (one-byte key, a plain NUL after
// it), a domain name (its NUL encoded with it), an IPv4 address with a
// port, and a URL under a key of four bytes. None is in the file as
// plain text.
var XORC2Text = []string{
	"https://sbgen.example.com/gate.php?id=7",
	"cdn.sbgen-panel.ru",
	"203.0.113.77",
	"http://c2.sbgen-panel.top:8080/in",
}

// XORC2 is a PE whose .ndata section holds XORC2Text among random bytes
// (the XOR scan's fixture). The names are made up and resolve to
// nothing: example.com and 203.0.113.0/24 are reserved for documents.
func XORC2() []byte {
	blob := Random(8<<10, 23)
	put := func(off int, s string, key []byte, tail ...byte) {
		copy(blob[off:], XOR([]byte(s), key))
		copy(blob[off+len(s):], tail)
	}
	put(0x400, XORC2Text[0], []byte{0xa1}, 0)
	put(0x800, XORC2Text[1], []byte{0x99}, 0x99)
	put(0xc00, XORC2Text[2]+":443", []byte{0x5a}, 0x5a)
	put(0x1000, XORC2Text[3], []byte{0xde, 0xad, 0xbe, 0xef}, 0)
	data := PE(PE64, Seed(23), Section(".ndata", blob))
	for _, s := range XORC2Text {
		if bytes.Contains(data, []byte(s)) {
			panic("gen: XORC2 holds " + s + " as plain text")
		}
	}
	return data
}
