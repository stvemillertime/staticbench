package chaff

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
)

// The n-gram tier is fitted to the budget in three steps. The merge writes
// every window with df ≥ the requested min-df to a keep file (key, df) and
// counts a df histogram. fitMinDF then picks the smallest min-df whose
// filter, estimated from the histogram, fits what the exact tier left of
// the budget. Finally the kept windows at that min-df are loaded and the
// filter built; if the real file still overshoots, min-df goes up by one
// and it is rebuilt.

const keepRecSize = 12 // key u64 | df u32

// maxHistDF bounds the histogram; windows with a higher df share the last
// bucket.
const maxHistDF = 1 << 20

// dfHist counts kept windows by document frequency.
type dfHist []uint64

func (h *dfHist) add(df uint32) {
	d := min(int(df), maxHistDF)
	if d >= len(*h) {
		*h = append(*h, make([]uint64, d+1-len(*h))...)
	}
	(*h)[d]++
}

// atLeast is the number of windows with df ≥ d.
func (h dfHist) atLeast(d int) uint64 {
	var n uint64
	for i := max(d, 0); i < len(h); i++ {
		n += h[i]
	}
	return n
}

// mergeNgrams merges the n-gram counter into a keep file at path, keeping
// windows with df ≥ minDF, and returns the histogram of their df.
func mergeNgrams(c *counter, path string, minDF int) (dfHist, error) {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, err
	}
	w := bufio.NewWriterSize(f, 1<<20)
	var hist dfHist
	var b [keepRecSize]byte
	err = c.finish(func(r rec) error {
		if int(r.n) < minDF {
			return nil
		}
		hist.add(r.n)
		binary.LittleEndian.PutUint64(b[0:], r.key)
		binary.LittleEndian.PutUint32(b[8:], r.n)
		_, err := w.Write(b[:])
		return err
	})
	if err == nil {
		err = w.Flush()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return hist, err
}

// ErrBudget reports a budget the build cannot meet.
var ErrBudget = errors.New("chaff: over budget")

// fitMinDF returns the smallest min-df ≥ minDF whose n-gram file fits in
// avail bytes (avail < 0: no limit), and how many windows it keeps. When
// even the rarest-shared windows alone do not fit, it raises min-df past
// every window and keeps none.
func fitMinDF(h dfHist, minDF int, avail int64) (int, uint64, error) {
	if avail < 0 {
		return minDF, h.atLeast(minDF), nil
	}
	if avail < ngramHeaderSize {
		return 0, 0, fmt.Errorf("%w: %d bytes left for the n-gram tier", ErrBudget, avail)
	}
	k := h.atLeast(minDF)
	d := max(minDF, 0)
	for ; k > 0; d++ {
		if int64(ngramHeaderSize+fuseBytes(k)) <= avail { //nolint:gosec // a file size
			return d, k, nil
		}
		if d < len(h) {
			k -= h[d] // windows with df exactly d drop out
		}
	}
	return d, 0, nil
}

// streamKept calls add for each keep-file window with df ≥ minDF, in key
// order.
func streamKept(path string, minDF int, add func(uint64)) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	r := bufio.NewReaderSize(f, 1<<20)
	var b [keepRecSize]byte
	for {
		if _, err := io.ReadFull(r, b[:]); err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
		if int(binary.LittleEndian.Uint32(b[8:])) >= minDF {
			add(binary.LittleEndian.Uint64(b[0:]))
		}
	}
}

// ngramFit is the outcome of fitting the n-gram tier.
type ngramFit struct {
	MinDF int
	Keys  uint64
	Size  int64
}

// buildNgram fits and writes the n-gram tier at out from the keep file.
func buildNgram(keep string, hist dfHist, out string, n, minDF int, avail int64, files uint64) (ngramFit, error) {
	d, k, err := fitMinDF(hist, minDF, avail)
	if err != nil {
		return ngramFit{}, err
	}
	for {
		size, nkeys, err := writeFuseFile(out, ngramMagic, ngramVersion, k, func(add func(uint64)) error {
			return streamKept(keep, d, add)
		}, uint32(n), uint32(d), files) //nolint:gosec // n ≤ MaxN, d ≤ files + 1
		if err != nil {
			return ngramFit{}, err
		}
		if avail < 0 || size <= avail || nkeys == 0 {
			return ngramFit{MinDF: d, Keys: nkeys, Size: size}, nil
		}
		// The estimate was short (xorfilter retried with other segments).
		d++
		k = hist.atLeast(d)
	}
}

// sstBytes is the size of a strings.sst holding k keys with the given OS
// names.
func sstBytes(k uint64, osNames []string) int64 {
	tab := 4
	for _, n := range osNames {
		tab += 2 + min(len(n), maxName)
	}
	return int64(headerSize + k*entrySize + (k+blockEntries-1)/blockEntries*8 + fuseBytes(k) + uint64(tab)) //nolint:gosec // a file size
}

// rareBytes is the size of a rare.fuse holding k keys.
func rareBytes(k uint64) int64 { return int64(fuseFileHeader + fuseBytes(k)) } //nolint:gosec // a file size

// ExactSplit projects the exact tier split at one min-df: Common keys (in
// MinDF or more goodware files) keep their counts in strings.sst; Rare
// keys would go to the filter-only rare.fuse.
type ExactSplit struct {
	MinDF     int    `toml:"min_df" json:"min_df"`
	Common    uint64 `toml:"common" json:"common"`
	Rare      uint64 `toml:"rare" json:"rare"`
	SSTBytes  int64  `toml:"sst_bytes" json:"sst_bytes"`
	RareBytes int64  `toml:"rare_bytes" json:"rare_bytes"`
}

// Total is the projected size of both files.
func (s ExactSplit) Total() int64 { return s.SSTBytes + s.RareBytes }

// splitMinDFs are the min-df values exactSplits projects.
var splitMinDFs = []int{1, 2, 3, 4, 5, 10, 100, 1000}

// exactSplits projects the split at each of splitMinDFs from the exact
// keys' df histogram. MinDF 1 is the unsplit tier.
func exactSplits(h dfHist, osNames []string) []ExactSplit {
	total := h.atLeast(0)
	out := make([]ExactSplit, 0, len(splitMinDFs))
	for _, d := range splitMinDFs {
		common := h.atLeast(d)
		s := ExactSplit{MinDF: d, Common: common, Rare: total - common, SSTBytes: sstBytes(common, osNames)}
		if s.Rare > 0 {
			s.RareBytes = rareBytes(s.Rare)
		}
		out = append(out, s)
	}
	return out
}

// suffix returns s with s[d] = windows (or keys) with df ≥ d, for d in
// [0, len(h)]; past the end it is 0.
func (h dfHist) suffix() []uint64 {
	s := make([]uint64, len(h)+1)
	for d := len(h) - 1; d >= 0; d-- {
		s[d] = s[d+1] + h[d]
	}
	return s
}

// fitExactMinDF returns the smallest T ≥ minDF for which strings.sst (keys
// with df ≥ T) and rare.fuse (the rest) fit in avail bytes (avail < 0: no
// limit). Moving a key to rare.fuse saves about 20 bytes, so the size only
// falls as T rises. When even every key in rare.fuse does not fit, it
// returns ErrBudget.
func fitExactMinDF(h dfHist, minDF int, avail int64, osNames []string) (int, error) {
	minDF = max(minDF, 1)
	if avail < 0 {
		return minDF, nil
	}
	suf := h.suffix()
	total := suf[0]
	at := func(d int) uint64 {
		if d >= len(suf) {
			return 0
		}
		return suf[d]
	}
	for d := minDF; ; d++ {
		common := at(d)
		size := sstBytes(common, osNames)
		if d >= 2 {
			size += rareBytes(total - common)
		}
		if size <= avail {
			return d, nil
		}
		if common == 0 {
			return 0, fmt.Errorf("%w: rare.fuse alone is %s of the %s left for the exact tier", ErrBudget, FormatSize(rareBytes(total)), FormatSize(avail))
		}
		// Skip df values no key has: they keep the same split.
		for d+1 < len(suf) && suf[d+1] == common {
			d++
		}
	}
}
