package chaff

import (
	"errors"
	"fmt"

	"staticbench/internal/buffer"
)

// The n-gram tier holds a 64-bit hash of every
// n-character window of goodware string text that at least min-df goodware
// files share, as one BinaryFuse8. Like the exact tier it hashes decoded
// text, so ASCII and UTF-16 strings share windows.

// DefaultN is the default window length.
const DefaultN = 6

// MinN and MaxN bound the window length a build accepts.
const (
	MinN = 3
	MaxN = 16
)

const domainNgram = 'g'

// NgramKey is the n-gram tier's key of one window.
func NgramKey(window string) uint64 { return hashKey(domainNgram, window) }

// ngramKeys appends the key of every n-character window of s.
func ngramKeys(s string, n int, out []uint64) []uint64 {
	for i := 0; i+n <= len(s); i++ {
		out = append(out, NgramKey(s[i:i+n]))
	}
	return out
}

// NgramFile is the tier's file name for window length n ("ngram6.fuse").
func NgramFile(n int) string { return fmt.Sprintf("ngram%d.fuse", n) }

// ngramN.fuse is a fuse file (fusefile.go) whose n is the window length
// and min-df the final min-df.
const (
	ngramMagic      = "SBCHNG01"
	ngramVersion    = 2 // 2: sharded fuse section
	ngramHeaderSize = fuseFileHeader
)

// writeNgram writes keys (distinct, increasing) as an n-gram tier file at
// path and returns its size.
func writeNgram(path string, keys []uint64, n, minDF int, files uint64) (int64, error) {
	size, _, err := writeFuseFile(path, ngramMagic, ngramVersion, uint64(len(keys)), func(add func(uint64)) error {
		for _, k := range keys {
			add(k)
		}
		return nil
	}, uint32(n), uint32(minDF), files) //nolint:gosec // n ≤ MaxN, minDF ≤ files
	return size, err
}

// Ngram is a mapped n-gram tier. Lookups are safe from any goroutine.
type Ngram struct{ *fuseFile }

// OpenNgram maps and validates an n-gram tier file.
func OpenNgram(path string) (*Ngram, error) {
	f, err := openFuseFile(path, ngramMagic, ngramVersion, "n-gram file")
	if err != nil {
		return nil, err
	}
	if f.h.n < MinN || f.h.n > MaxN {
		_ = f.Close()
		return nil, corrupt("window length %d", f.h.n)
	}
	return &Ngram{f}, nil
}

func parseNgram(data []byte) (*Ngram, error) {
	f, err := parseFuseFile(data, ngramMagic, ngramVersion, "n-gram file")
	if err != nil {
		return nil, err
	}
	if f.h.n < MinN || f.h.n > MaxN {
		return nil, corrupt("window length %d", f.h.n)
	}
	return &Ngram{f}, nil
}

// N is the window length.
func (g *Ngram) N() int { return int(g.h.n) }

// MinDF is the document frequency a window needed to be kept.
func (g *Ngram) MinDF() int { return int(g.h.minDF) }

// ErrShort is returned by Coverage for a string shorter than the window.
var ErrShort = errors.New("chaff: string shorter than the n-gram window")

// Coverage slides the window over s and returns how many of its bytes some
// goodware window covers. A string shorter than the window has no windows
// and returns ErrShort.
func (g *Ngram) Coverage(s string) (covered int, err error) {
	n := g.N()
	if len(s) < n {
		return 0, ErrShort
	}
	if g.fuse == nil || g.fault.Load() != nil {
		return 0, g.Err()
	}
	var cerr error
	gerr := buffer.Guard(func() {
		reach := 0 // bytes before reach are already counted
		for i := 0; i+n <= len(s); i++ {
			ok, err := g.fuse.Contains(NgramKey(s[i : i+n]))
			if err != nil {
				cerr = err
				return
			}
			if !ok {
				continue
			}
			covered += i + n - max(i, reach)
			reach = i + n
		}
	})
	if gerr == nil {
		gerr = cerr
	}
	if gerr != nil {
		g.fault.CompareAndSwap(nil, &gerr)
		return 0, gerr
	}
	return covered, nil
}
