package gen

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
)

// LargeGoodwareOptions shape LargeGoodware's files.
type LargeGoodwareOptions struct {
	Files int   // number of files
	Size  int64 // bytes per file (approximate; strings are not split)
	// Big, when > 0, makes the first file this size instead, to model one
	// outsized goodware file.
	Big int64
	// Unique is the share of strings unique to their file (default 0.6).
	// The rest come from a pool shared by every file, half of them
	// repeated within the file.
	Unique float64
	// Wide is the share of strings written as UTF-16LE (default 0.2).
	Wide float64
	Seed uint64
}

const largeAlphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.:/\\- "

// LargeGoodware writes string-dense synthetic files into dir, for memory
// and throughput tests of the chaff build: printable strings of 5–40
// characters separated by NULs, a configurable share unique to each file,
// some UTF-16LE. The files are inert data, generated at test time and never
// committed. It returns their paths.
func LargeGoodware(dir string, o LargeGoodwareOptions) ([]string, error) {
	if o.Unique == 0 {
		o.Unique = 0.6
	}
	if o.Wide == 0 {
		o.Wide = 0.2
	}
	pool := make([]string, 1<<16)
	pr := rand.New(rand.NewPCG(o.Seed, 0x706f6f6c)) //nolint:gosec // deterministic test data
	for i := range pool {
		pool[i] = largeString(pr)
	}
	paths := make([]string, o.Files)
	for i := range o.Files {
		size := o.Size
		if i == 0 && o.Big > 0 {
			size = o.Big
		}
		p := filepath.Join(dir, fmt.Sprintf("good-%04d.bin", i))
		if err := writeLargeFile(p, size, pool, o, uint64(i)); err != nil { //nolint:gosec // i ≥ 0
			return nil, err
		}
		paths[i] = p
	}
	return paths, nil
}

func largeString(r *rand.Rand) string {
	b := make([]byte, 5+r.IntN(36))
	for i := range b {
		b[i] = largeAlphabet[r.IntN(len(largeAlphabet))]
	}
	return string(b)
}

func writeLargeFile(path string, size int64, pool []string, o LargeGoodwareOptions, i uint64) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	w := bufio.NewWriterSize(f, 1<<20)
	r := rand.New(rand.NewPCG(o.Seed^0x66696c65, i)) //nolint:gosec // deterministic test data
	var u16 [2]byte
	for n := int64(0); n < size; {
		var s string
		if r.Float64() < o.Unique {
			s = largeString(r)
		} else {
			// Half the shared strings come from a small hot set, so they
			// repeat within the file.
			if r.IntN(2) == 0 {
				s = pool[r.IntN(256)]
			} else {
				s = pool[r.IntN(len(pool))]
			}
		}
		if r.Float64() < o.Wide {
			if n%2 != 0 {
				_ = w.WriteByte(0)
				n++
			}
			for j := 0; j < len(s); j++ {
				binary.LittleEndian.PutUint16(u16[:], uint16(s[j]))
				_, _ = w.Write(u16[:])
			}
			_, _ = w.Write([]byte{0, 0, 0, 0})
			n += int64(2*len(s) + 4)
			continue
		}
		_, _ = w.WriteString(s)
		_, _ = w.Write([]byte{0, 0})
		n += int64(len(s) + 2)
	}
	if err := w.Flush(); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}
