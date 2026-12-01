package derive

import "testing"

// FuzzDecodeSaved: a saved recipe file, which can
// come from someone else's recipes/ folder.
func FuzzDecodeSaved(f *testing.F) {
	f.Add([]byte("recipe = \"slice(0,16) | zlib\"\ndescription = \"x\"\nautoscan = false\n"))
	f.Add([]byte("recipe = 1\n"))
	f.Fuzz(func(t *testing.T, b []byte) {
		s, err := Decode("r", b)
		if err == nil {
			if _, err := Encode(s); err != nil {
				t.Fatalf("decoded but does not encode: %v", err)
			}
		}
	})
}
