package gen

import (
	"bytes"
	"encoding/binary"
)

// mustWrite serializes fixed-size header structs. A failure is a bug in the
// generator (a non-fixed-size type), so it panics.
func mustWrite(w *bytes.Buffer, order binary.ByteOrder, v any) {
	if err := binary.Write(w, order, v); err != nil {
		panic("gen: " + err.Error())
	}
}

func trimName(b []byte) string {
	if i := bytes.IndexByte(b, 0); i >= 0 {
		b = b[:i]
	}
	return string(b)
}

func appendOverlay(b []byte, s *spec, lay *Layout) []byte {
	if s.overlay > 0 {
		lay.OverlayOffset = int64(len(b))
		lay.OverlaySize = int64(s.overlay)
		b = append(b, Random(s.overlay, s.seed^0x6f7665726c6179)...)
	}
	lay.Size = int64(len(b))
	return b
}
