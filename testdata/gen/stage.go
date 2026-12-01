package gen

import (
	"bytes"
	"compress/zlib"
	"crypto/rc4" //nolint:gosec // the fixture imitates a loader that uses RC4; it protects nothing
	"encoding/base64"
	"fmt"
)

// StageMarker is a string in Staged's inner PE and nowhere in the outer
// one as plain bytes.
const StageMarker = "inner-marker-4F1C77A2"

// Stage is Staged's fixture.
type Stage struct {
	Outer, Inner []byte
	// The stage in Outer: a 16-byte header, then the encoded inner PE.
	Off, Len int64
	KeyOff   int64 // the 16-byte RC4 key, in another section
	// Steps are the recipe steps that turn the stage back into Inner.
	Steps string
}

// Staged is an outer PE that stores a whole inner PE the way a simple
// loader would: behind a 16-byte header, zlib-compressed, RC4-encrypted
// with a 16-byte key kept in another section, and Base64-encoded
// (the transforms' fixture). Both PEs are generated; nothing in
// the fixture or its tests runs either.
func Staged() Stage {
	inner := PE(PE64, DLL, Seed(9), Section(".rdata", Strings([]string{StageMarker, "second inner string"}, nil).Data))
	key := []byte("\x13\x37\xc0\xde staged key!")
	blob := EncodedStage(inner, key)
	stage := append([]byte("STAGE-HEADER-16\x00"), blob...)
	outer := PE(PE64, Seed(11), Section(".key", key), Section(".ndata", stage))
	st := Stage{Outer: outer, Inner: inner, Off: int64(bytes.Index(outer, stage)), Len: int64(len(stage)), KeyOff: int64(bytes.Index(outer, key))}
	if st.Off < 0 || st.KeyOff < 0 || bytes.Contains(outer, []byte(StageMarker)) {
		panic("gen: Staged fixture is not laid out as expected")
	}
	st.Steps = fmt.Sprintf("skip(16) | base64 | rc4(key=@%#x+16) | zlib", st.KeyOff)
	return st
}

// EncodedStage wraps payload the way a simple loader stores its next
// stage: zlib-compressed, RC4-encrypted with key, then Base64 text. The
// recipe "base64 | rc4(key=…) | zlib" undoes it. The
// payload is a generated fixture; nothing here or in the tests runs it.
func EncodedStage(payload, key []byte) []byte {
	var z bytes.Buffer
	w, err := zlib.NewWriterLevel(&z, zlib.BestCompression)
	if err != nil {
		panic(err)
	}
	if _, err := w.Write(payload); err != nil {
		panic(err)
	}
	if err := w.Close(); err != nil {
		panic(err)
	}
	c, err := rc4.NewCipher(key) //nolint:gosec // see the import
	if err != nil {
		panic(err)
	}
	enc := make([]byte, z.Len())
	c.XORKeyStream(enc, z.Bytes())
	return []byte(base64.StdEncoding.EncodeToString(enc))
}
