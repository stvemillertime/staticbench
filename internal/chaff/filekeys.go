package chaff

import (
	"bufio"
	"container/heap"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
)

// fileSet deduplicates one goodware file's keys in a bounded buffer, so
// counts stay document frequencies however large the file is (gate
// finding 2: a worker used to hold a whole file's window list). Keys
// collect in buf; when it is full it is sorted and compacted, and if that
// leaves it more than half full, it is spilled as a sorted run of distinct
// keys to the worker's directory. emit then merges the runs and the buffer
// and streams each distinct key once, in bounded chunks. A small file, the
// common case, never spills.
type fileSet struct {
	max  int // buffered keys
	dir  string
	name string // run file prefix
	buf  []uint64
	runs []string
	seq  int
}

func newFileSet(dir, name string, maxKeys int) *fileSet {
	return &fileSet{max: max(maxKeys, 16), dir: dir, name: name}
}

func (s *fileSet) add(k uint64) error {
	if len(s.buf) == s.max {
		slices.Sort(s.buf)
		s.buf = slices.Compact(s.buf)
		if len(s.buf) > s.max/2 {
			if err := s.spill(); err != nil {
				return err
			}
		}
	}
	if len(s.buf) == cap(s.buf) {
		s.buf = slices.Grow(s.buf, min(max(cap(s.buf), 256), s.max-len(s.buf)))
	}
	s.buf = append(s.buf, k)
	return nil
}

func (s *fileSet) spill() error {
	path := filepath.Join(s.dir, fmt.Sprintf("%s%06d.run", s.name, s.seq))
	s.seq++
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	s.runs = append(s.runs, path)
	w := bufio.NewWriterSize(f, 64<<10)
	var b [8]byte
	for _, k := range s.buf {
		binary.LittleEndian.PutUint64(b[:], k)
		_, _ = w.Write(b[:]) // bufio keeps the first error; Flush reports it
	}
	if err := w.Flush(); err != nil {
		_ = f.Close()
		return err
	}
	s.buf = s.buf[:0]
	return f.Close()
}

// spilled reports whether the file outgrew the buffer.
func (s *fileSet) spilled() bool { return len(s.runs) > 0 }

// reset drops the keys and run files, keeping the buffer for the next
// file when it never spilled.
func (s *fileSet) reset() {
	s.buf = s.buf[:0]
	for _, p := range s.runs {
		_ = os.Remove(p)
	}
	s.runs = nil
}

// take returns the distinct keys of a file that never spilled, sorted.
// The slice is handed over: the set starts a fresh buffer.
func (s *fileSet) take() []uint64 {
	slices.Sort(s.buf)
	out := slices.Compact(s.buf)
	s.buf = nil
	return out
}

// emit streams the distinct keys of a file that spilled, in increasing
// order and in fresh chunks of at most max/2 keys, then removes its runs.
func (s *fileSet) emit(send func(chunk []uint64) error) (err error) {
	defer s.reset()
	slices.Sort(s.buf)
	s.buf = slices.Compact(s.buf)
	h := make(keyHeap, 0, len(s.runs)+1)
	if len(s.buf) > 0 {
		h = append(h, &keySrc{cur: s.buf[0], mem: s.buf[1:]})
	}
	var files []*os.File
	defer func() {
		for _, f := range files {
			_ = f.Close()
		}
	}()
	for _, p := range s.runs {
		f, err := os.Open(p)
		if err != nil {
			return err
		}
		files = append(files, f)
		src := &keySrc{r: bufio.NewReaderSize(f, 16<<10)}
		ok, err := src.next()
		if err != nil {
			return err
		}
		if ok {
			h = append(h, src)
		}
	}
	heap.Init(&h)
	size := max(s.max/2, 1)
	chunk := make([]uint64, 0, size)
	for h.Len() > 0 {
		src := h[0]
		k := src.cur
		if n := len(chunk); n == 0 || chunk[n-1] != k {
			if n == size {
				if err := send(chunk); err != nil {
					return err
				}
				chunk = make([]uint64, 0, size)
			}
			chunk = append(chunk, k)
		}
		ok, err := src.next()
		if err != nil {
			return err
		}
		if ok {
			heap.Fix(&h, 0)
		} else {
			heap.Pop(&h)
		}
	}
	if len(chunk) > 0 {
		return send(chunk)
	}
	return nil
}

// keySrc is one sorted input of a fileSet merge.
type keySrc struct {
	cur uint64
	mem []uint64
	r   *bufio.Reader
	b   [8]byte
}

func (s *keySrc) next() (bool, error) {
	if s.r == nil {
		if len(s.mem) == 0 {
			return false, nil
		}
		s.cur, s.mem = s.mem[0], s.mem[1:]
		return true, nil
	}
	if _, err := io.ReadFull(s.r, s.b[:]); err != nil {
		if errors.Is(err, io.EOF) {
			return false, nil
		}
		return false, err
	}
	s.cur = binary.LittleEndian.Uint64(s.b[:])
	return true, nil
}

type keyHeap []*keySrc

func (h keyHeap) Len() int           { return len(h) }
func (h keyHeap) Less(i, j int) bool { return h[i].cur < h[j].cur }
func (h keyHeap) Swap(i, j int)      { h[i], h[j] = h[j], h[i] }
func (h *keyHeap) Push(x any)        { *h = append(*h, x.(*keySrc)) }
func (h *keyHeap) Pop() any {
	old := *h
	x := old[len(old)-1]
	*h = old[:len(old)-1]
	return x
}
