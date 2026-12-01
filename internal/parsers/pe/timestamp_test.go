package pe

import (
	"encoding/binary"
	"testing"
)

// TestTimestamp: the TimeDateStamp at e_lfanew+8; anything that is not a
// PE header, or runs past the end, is not ok and never panics.
func TestTimestamp(t *testing.T) {
	pe := make([]byte, 0x80)
	copy(pe, "MZ")
	binary.LittleEndian.PutUint32(pe[0x3c:], 0x40)
	copy(pe[0x40:], "PE\x00\x00")
	binary.LittleEndian.PutUint32(pe[0x48:], 1318012345)
	if ts, ok := Timestamp(pe); !ok || ts != 1318012345 {
		t.Fatalf("Timestamp = %d, %v", ts, ok)
	}
	bad := func(name string, b []byte) {
		if _, ok := Timestamp(b); ok {
			t.Errorf("%s: ok", name)
		}
	}
	bad("empty", nil)
	bad("short", pe[:0x3f])
	bad("cut header", pe[:0x4b])
	noMZ := append([]byte{}, pe...)
	noMZ[0] = 'X'
	bad("no MZ", noMZ)
	noPE := append([]byte{}, pe...)
	noPE[0x41] = 'X'
	bad("no PE", noPE)
	far := append([]byte{}, pe...)
	binary.LittleEndian.PutUint32(far[0x3c:], 0xfffffff8)
	bad("e_lfanew past the end", far)
}

func FuzzTimestamp(f *testing.F) {
	f.Add([]byte("MZ"))
	f.Fuzz(func(_ *testing.T, b []byte) { _, _ = Timestamp(b) })
}
