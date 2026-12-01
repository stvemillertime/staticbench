package chaff

import (
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func rareFile(t testing.TB, keys []uint64, below int) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), RareFile)
	_, _, err := writeFuseFile(p, rareMagic, rareVersion, uint64(len(keys)), func(add func(uint64)) error {
		for _, k := range keys {
			add(k)
		}
		return nil
	}, 0, uint32(below), 5) //nolint:gosec // a small test T
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func validRare(t testing.TB) []byte {
	t.Helper()
	keys := []uint64{RawKey("alpha string"), RawKey("gamma gamma"), NormKey("C:\\Users\\x\\y")}
	slices.Sort(keys)
	data, err := os.ReadFile(rareFile(t, keys, 3))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestRareReader(t *testing.T) {
	p := filepath.Join(t.TempDir(), RareFile)
	if err := os.WriteFile(p, validRare(t), 0o600); err != nil {
		t.Fatal(err)
	}
	r, err := OpenRare(p)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = r.Close() }()
	if r.Below() != 3 || r.Keys() != 3 || !r.Contains(RawKey("alpha string")) || r.Contains(RawKey("never")) {
		t.Errorf("rare: below %d keys %d", r.Below(), r.Keys())
	}

	data := validRare(t)
	for n := 0; n < len(data); n += 3 {
		if _, err := parseRare(data[:n]); err == nil {
			t.Errorf("truncated to %d bytes: accepted", n)
		}
	}
	le := binary.LittleEndian
	mutate := func(name string, f func(b []byte)) {
		b := slices.Clone(data)
		f(b)
		if _, err := parseRare(fixNgramCRC(b)); !errors.Is(err, ErrCorrupt) {
			t.Errorf("%s: err = %v", name, err)
		}
	}
	mutate("magic", func(b []byte) { copy(b, ngramMagic) })
	mutate("T 1", func(b []byte) { le.PutUint32(b[20:], 1) })
	mutate("n set", func(b []byte) { le.PutUint32(b[16:], 6) })
	mutate("fuse length", func(b []byte) { le.PutUint64(b[48:], le.Uint64(b[48:])+1) })
	mutate("no keys with a fuse", func(b []byte) { le.PutUint64(b[24:], 0) })
	sub := fuseFileHeader + int(fuseTableSize(0))
	// A shard's own header is checked by its first lookup.
	b := slices.Clone(data)
	le.PutUint32(b[sub+8:], 3)
	if lr, err := parseRare(fixNgramCRC(b)); err != nil {
		t.Errorf("fuse seg len: open read a shard header: %v", err)
	} else if lr.Contains(RawKey("alpha string")) || !errors.Is(lr.Err(), ErrCorrupt) {
		t.Errorf("fuse seg len: lookup Err() = %v", lr.Err())
	}
	// An n-gram file is not a rare.fuse.
	if _, err := parseRare(validNgram(t)); !errors.Is(err, ErrCorrupt) {
		t.Errorf("n-gram file as rare: %v", err)
	}
}

func FuzzRareReader(f *testing.F) {
	f.Add(validRare(f))
	f.Add([]byte(rareMagic))
	f.Fuzz(func(t *testing.T, data []byte) {
		for _, b := range [][]byte{data, fixNgramCRC(slices.Clone(data))} {
			r, err := parseRare(b)
			if err != nil {
				continue
			}
			for i := 0; i+8 <= len(b) && i < 4096; i += 8 {
				r.Contains(binary.LittleEndian.Uint64(b[i:]))
			}
		}
	})
}
