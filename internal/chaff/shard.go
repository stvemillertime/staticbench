package chaff

import (
	"bufio"
	"cmp"
	"container/heap"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
)

// The counter is an external sort. Each record is
// one (key, OS mask) from one goodware file; files deduplicate their own
// keys first, so a key's summed count is a document frequency. Records
// collect in one flat buffer whose size the memory budget fixes. When it is
// full it is sorted, folded (counts added, masks ORed) and spilled as one
// sorted run file. finish merges every run with what is still buffered and
// emits the records in key order.
//
// Gate finding 2: the first version kept 256 append-grown shard slices and
// checked the budget only after a whole file's records, and each spill
// opened 256 run files with a 1 MiB writer each, and the merge a 256 KiB
// reader per run, so memory ran far past the budget.

type rec struct {
	key, mask uint64
	n         uint32
}

const (
	recMem  = 24 // bytes per buffered record (with padding)
	recSize = 20 // bytes per record on disk: key u64 | mask u64 | n u32
)

type counter struct {
	dir     string
	budget  int64
	maxRecs int
	buf     []rec
	runs    []string
}

func newCounter(dir string, budget int64) *counter {
	// The buffer grows by doubling up to maxRecs; while the last growth
	// copies, the old and new buffers together hold 1.5× maxRecs.
	return &counter{dir: dir, budget: budget, maxRecs: max(int(budget*2/3/recMem), 16)}
}

// add records one file's keys (deduplicated by the caller) with its OS
// mask, spilling as soon as the buffer is full.
func (c *counter) add(keys []uint64, mask uint64) error {
	for _, k := range keys {
		if len(c.buf) == c.maxRecs {
			if err := c.spill(); err != nil {
				return err
			}
		}
		if len(c.buf) == cap(c.buf) {
			c.buf = slices.Grow(c.buf, min(max(cap(c.buf), 1024), c.maxRecs-len(c.buf)))
		}
		c.buf = append(c.buf, rec{key: k, mask: mask, n: 1})
	}
	return nil
}

// nruns is the number of spilled runs.
func (c *counter) nruns() int { return len(c.runs) }

// fold sorts rs by key and merges equal keys in place.
func fold(rs []rec) []rec {
	slices.SortFunc(rs, func(a, b rec) int { return cmp.Compare(a.key, b.key) })
	out := rs[:0]
	for _, r := range rs {
		if n := len(out); n > 0 && out[n-1].key == r.key {
			out[n-1].n += r.n
			out[n-1].mask |= r.mask
			continue
		}
		out = append(out, r)
	}
	return out
}

func (c *counter) spill() error {
	path := filepath.Join(c.dir, fmt.Sprintf("r%05d.run", len(c.runs)))
	if err := writeRecs(path, fold(c.buf)); err != nil {
		return err
	}
	c.runs = append(c.runs, path)
	c.buf = c.buf[:0]
	return nil
}

func putRec(b *[recSize]byte, r rec) {
	binary.LittleEndian.PutUint64(b[0:], r.key)
	binary.LittleEndian.PutUint64(b[8:], r.mask)
	binary.LittleEndian.PutUint32(b[16:], r.n)
}

func getRec(b *[recSize]byte) rec {
	return rec{key: binary.LittleEndian.Uint64(b[0:]), mask: binary.LittleEndian.Uint64(b[8:]), n: binary.LittleEndian.Uint32(b[16:])}
}

func writeRecs(path string, rs []rec) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	w := bufio.NewWriterSize(f, 1<<20)
	var b [recSize]byte
	for _, r := range rs {
		putRec(&b, r)
		_, _ = w.Write(b[:]) // bufio keeps the first error; Flush reports it
	}
	if err := w.Flush(); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

// recReader streams a record file.
type recReader struct {
	r *bufio.Reader
	b [recSize]byte
}

// next returns the next record, or ok false at the end.
func (rr *recReader) next() (rec, bool, error) {
	if _, err := io.ReadFull(rr.r, rr.b[:]); err != nil {
		if errors.Is(err, io.EOF) {
			return rec{}, false, nil
		}
		return rec{}, false, err
	}
	return getRec(&rr.b), true, nil
}

// readRecs calls fn for each record in a record file.
func readRecs(path string, fn func(rec) error) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	rr := &recReader{r: bufio.NewReaderSize(f, 1<<20)}
	for {
		r, ok, err := rr.next()
		if err != nil || !ok {
			return err
		}
		if err := fn(r); err != nil {
			return err
		}
	}
}

// source is one sorted input of the merge: a run file or the records still
// in memory.
type source struct {
	cur  rec
	mem  []rec
	rr   *recReader
	done bool
}

func (s *source) next() error {
	if s.rr == nil {
		if len(s.mem) == 0 {
			s.done = true
			return nil
		}
		s.cur, s.mem = s.mem[0], s.mem[1:]
		return nil
	}
	r, ok, err := s.rr.next()
	s.cur, s.done = r, !ok
	return err
}

type mergeHeap []*source

func (h mergeHeap) Len() int           { return len(h) }
func (h mergeHeap) Less(i, j int) bool { return h[i].cur.key < h[j].cur.key }
func (h mergeHeap) Swap(i, j int)      { h[i], h[j] = h[j], h[i] }
func (h *mergeHeap) Push(x any)        { *h = append(*h, x.(*source)) }
func (h *mergeHeap) Pop() any {
	old := *h
	x := old[len(old)-1]
	*h = old[:len(old)-1]
	return x
}

// readerBuf sizes each run's read buffer so all of them together take at
// most a quarter of the budget, between 16 and 256 KiB.
func readerBuf(budget int64, runs int) int {
	if runs == 0 {
		return 0
	}
	return int(min(max(budget/4/int64(runs), 16<<10), 256<<10))
}

// finish merges every run and the buffered records into emit, in key
// order, and removes the run files.
func (c *counter) finish(emit func(r rec) error) (err error) {
	var files []*os.File
	defer func() {
		for _, f := range files {
			_ = f.Close()
		}
		for _, p := range c.runs {
			if rerr := os.Remove(p); rerr != nil && err == nil {
				err = rerr
			}
		}
		c.runs = nil
	}()
	srcs := make([]*source, 0, len(c.runs)+1)
	if mem := fold(c.buf); len(mem) > 0 {
		srcs = append(srcs, &source{mem: mem})
	}
	bufSize := readerBuf(c.budget, len(c.runs))
	for _, p := range c.runs {
		f, err := os.Open(p)
		if err != nil {
			return err
		}
		files = append(files, f)
		srcs = append(srcs, &source{rr: &recReader{r: bufio.NewReaderSize(f, bufSize)}})
	}
	h := make(mergeHeap, 0, len(srcs))
	for _, src := range srcs {
		if err := src.next(); err != nil {
			return err
		}
		if !src.done {
			h = append(h, src)
		}
	}
	heap.Init(&h)
	var acc rec
	have := false
	for h.Len() > 0 {
		src := h[0]
		r := src.cur
		switch {
		case have && r.key == acc.key:
			acc.n += r.n
			acc.mask |= r.mask
		default:
			if have {
				if err := emit(acc); err != nil {
					return err
				}
			}
			acc, have = r, true
		}
		if err := src.next(); err != nil {
			return err
		}
		if src.done {
			heap.Pop(&h)
		} else {
			heap.Fix(&h, 0)
		}
	}
	c.buf = nil
	if have {
		return emit(acc)
	}
	return nil
}
