package funcmap

import (
	"context"
	"encoding/binary"
	"testing"

	"staticbench/internal/parsers"
	"staticbench/testdata/gen"
)

// FuzzBuild parses arbitrary bytes with the native parsers and builds the
// function map of whatever parsed: it must not panic, and the model must
// hold its invariants (sorted, unique, every start resolves to the offset
// it states).
func FuzzBuild(f *testing.F) {
	for _, v := range gen.Wellformed() {
		f.Add(v.Data)
	}
	for _, v := range gen.Malformed() {
		f.Add(v.Data)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		file, _ := parsers.Parse(data)
		if file == nil {
			return
		}
		m, err := Build(context.Background(), data, file)
		if err != nil {
			return
		}
		checkInvariants(t, "fuzz", file, m)
	})
}

// FuzzEHFrame runs the .eh_frame walker on arbitrary section bytes, both
// byte orders and address sizes.
func FuzzEHFrame(f *testing.F) {
	f.Add(gen.EHFrame([]gen.Func{{Off: 0, Size: 0x40}, {Off: 0x80, Size: 0x30}}, 0x401000, 0x400000), uint64(0x401000), byte(0))
	f.Add([]byte{0xff, 0xff, 0xff, 0xff, 8, 0, 0, 0, 0, 0, 0, 0}, uint64(0), byte(3))
	f.Fuzz(func(t *testing.T, sec []byte, va uint64, mode byte) {
		var order binary.ByteOrder = binary.LittleEndian
		if mode&1 != 0 {
			order = binary.BigEndian
		}
		ptr := 8
		if mode&2 != 0 {
			ptr = 4
		}
		emitted, anomalies := 0, 0
		e := &ehFrame{sec: sec, va: va, order: order, ptr: ptr, dataRel: va,
			emit:    func(uint64, uint64) { emitted++ },
			anomaly: func(string, int, string) { anomalies++ }}
		n := e.parse()
		if n > len(sec)/4+1 || emitted > n {
			t.Fatalf("%d records, %d emitted from %d bytes", n, emitted, len(sec))
		}
	})
}
