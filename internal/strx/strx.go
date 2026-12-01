// Package strx extracts printable ASCII and UTF-16LE strings from a buffer,
// and, with Options.Unicode, UTF-16LE and UTF-8 text in other scripts
// (unicode.go).
//
// The name avoids shadowing the standard library's strings package.
//
// Extraction is one linear pass that reports its results in batches, one per
// input region (64 KiB by default), so the strings view can paint the first
// rows long before the pass finishes.
// Regions only set the reporting cadence: runs in progress carry across a
// region boundary as scanner state, so a string that straddles a boundary is
// reported exactly once, at its true start offset, in the batch whose region
// holds its terminator.
//
// Every read of the input runs under buffer.Guard, so a mapped file that is
// truncated mid-pass yields a *buffer.FaultError instead of a crash.
package strx

import (
	"cmp"
	"context"
	"errors"
	"slices"
	"strings"

	"staticbench/internal/buffer"
)

// Kind is a string encoding.
type Kind uint8

const (
	ASCII Kind = iota + 1 // printable ASCII bytes
	Wide                  // UTF-16LE: printable ASCII code units, or (Unicode) text beyond ASCII
	UTF8                  // UTF-8 with at least one multibyte character (Unicode)
)

func (k Kind) String() string {
	switch k {
	case ASCII:
		return "ascii"
	case Wide:
		return "wide"
	case UTF8:
		return "utf8"
	}
	return "unknown"
}

// String is one extracted string.
type String struct {
	Offset int64  // offset of the first byte in the input
	Len    int64  // encoded length in bytes (characters, 2× for Wide, bytes for UTF8)
	Kind   Kind   //
	Value  string // decoded text; a copy that never aliases the input
}

// End is the offset just past the string's last byte.
func (s String) End() int64 { return s.Offset + s.Len }

// Defaults for Options fields left zero.
const (
	DefaultMinLen     = 5
	DefaultMaxLen     = 4096
	DefaultRegionSize = 64 << 10
)

// Options tune extraction. The zero value is the default: both kinds,
// minimum length 5, runs split every 4096 characters, 64 KiB regions.
type Options struct {
	// MinLen is the minimum length in characters.
	MinLen int
	// MaxLen splits longer runs into consecutive strings of at most MaxLen
	// characters. It bounds memory and keeps batches flowing on inputs that
	// are one huge printable run. It must be at least MinLen.
	MaxLen int
	// RegionSize is the number of input bytes scanned per batch.
	RegionSize int
	// SkipASCII and SkipWide turn off one kind.
	SkipASCII, SkipWide bool
	// Unicode also reports UTF-16LE runs holding characters beyond ASCII
	// and UTF-8 runs holding a multibyte character, when they pass the
	// noise rule in unicode.go. It adds strings and never removes one: the
	// ASCII and printable-ASCII wide strings are those found without it.
	// MinLen and MaxLen count characters. It is opt-in because a caller
	// that maps Wide to "ASCII text, 2 bytes a character" must not see it.
	Unicode bool
	// NoWide are byte ranges [start, end) of the input where no Wide
	// string starts, sorted by start and not overlapping: the sections
	// that hold machine code, whose instruction words read as UTF-16LE
	// (a MIPS or PowerPC opcode half is a CJK ideograph). ASCII and UTF-8
	// strings there are reported as everywhere.
	NoWide [][2]int64
	// WideNUL keeps a Wide string, plain or Unicode, only when a zero
	// code unit (two zero bytes) or the end of the input follows it: a C
	// wide string, as an ELF or a Mach-O holds them. Without one the run
	// is a table of small 16-bit numbers or instruction halves that
	// happens to read as text. Not for a PE, whose resources hold counted
	// wide strings with no terminator. A run MaxLen cut is not asked.
	WideNUL bool
	// NoUTF8 are byte ranges, as NoWide's, where no UTF8 string starts:
	// machine code, whose opcode bytes read as a Latin letter before or
	// between ASCII text ("ÐRPC_E_FAULT", "YYËD$"). The ASCII strings
	// inside such a run are reported as ASCII.
	NoUTF8 [][2]int64
}

// ErrOptions reports invalid Options.
var ErrOptions = errors.New("strx: invalid options")

func (o Options) resolve() (Options, error) {
	if o.MinLen == 0 {
		o.MinLen = DefaultMinLen
	}
	if o.MaxLen == 0 {
		o.MaxLen = max(DefaultMaxLen, o.MinLen)
	}
	if o.RegionSize == 0 {
		o.RegionSize = DefaultRegionSize
	}
	if o.MinLen < 1 || o.MaxLen < o.MinLen || o.RegionSize < 1 {
		return o, ErrOptions
	}
	return o, nil
}

// Batch is the result of scanning one input region.
type Batch struct {
	Seq        int   // 0, 1, 2, ...
	Start, End int64 // the input region [Start, End) this batch scanned
	Final      bool  // the last batch; End is the input length
	// Strings found in this batch, sorted by Offset, Kind, then Len. A
	// string belongs to the batch whose region holds the byte (or EOF)
	// that ended it, so its Offset can lie before Start (and, for a
	// Unicode string cut from a longer run or ended by a broken UTF-8
	// sequence, its End too). Every string is reported once.
	Strings []String
}

// Extract scans data and calls fn once per region, in order. It stops at the
// first error from fn, from ctx (checked before each region), or from a
// memory fault reading data. Empty input yields one empty, final batch.
func Extract(ctx context.Context, data []byte, opts Options, fn func(Batch) error) error {
	o, err := opts.resolve()
	if err != nil {
		return err
	}
	s := scanner{data: data, min: o.MinLen, max: o.MaxLen, ascii: !o.SkipASCII, wide: !o.SkipWide, uni: o.Unicode, noWide: o.NoWide, wideNUL: o.WideNUL, noUTF8: o.NoUTF8}
	if s.uni {
		s.cls = classes()
	}
	for seq, start := 0, 0; ; seq++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		end := start + min(o.RegionSize, len(data)-start)
		final := end == len(data)
		if err := buffer.Guard(func() {
			s.scan(start, end)
			if final {
				s.flushAll()
			}
		}); err != nil {
			return err
		}
		out := s.out
		s.out = nil
		slices.SortFunc(out, compareStrings)
		if err := fn(Batch{Seq: seq, Start: int64(start), End: int64(end), Final: final, Strings: out}); err != nil {
			return err
		}
		if final {
			return nil
		}
		start = end
	}
}

// All extracts every string from data, sorted by Offset, Kind, then Len.
func All(ctx context.Context, data []byte, opts Options) ([]String, error) {
	var all []String
	err := Extract(ctx, data, opts, func(b Batch) error {
		all = append(all, b.Strings...)
		return nil
	})
	if err != nil {
		return nil, err
	}
	slices.SortFunc(all, compareStrings)
	return all, nil
}

// compareStrings orders by Offset, Kind, then Len: with Unicode a wide
// string and the longer one around it can share an offset.
func compareStrings(a, b String) int {
	return cmp.Or(cmp.Compare(a.Offset, b.Offset), cmp.Compare(a.Kind, b.Kind), cmp.Compare(a.Len, b.Len))
}

// printable is tab plus 0x20–0x7e.
var printable = func() (t [256]bool) {
	t['\t'] = true
	for c := 0x20; c <= 0x7e; c++ {
		t[c] = true
	}
	return t
}()

// run is a printable run in progress: start offset and length in characters.
type run struct {
	start, n int
}

// scanner holds the runs in progress between regions. ASCII uses one lane;
// UTF-16LE uses two, one per byte parity, since a wide string may start at
// an even or an odd offset. Lane p only looks at pairs starting at offsets
// with parity p, so each lane sees consecutive code units.
//
// With Unicode, three more lanes run: two UTF-16LE lanes (u) whose code
// units may be any allowed character, and one UTF-8 lane (u8) with its
// decoder state (need continuation bytes left of the sequence that began
// at seq, cp so far). rs and offs are scratch for judging a run. With the
// ASCII lane on, the UTF-8 lane is dormant until a multibyte character
// completes: its run until then is the ASCII lane's (pre), so printable
// ASCII costs it nothing.
type scanner struct {
	data        []byte
	min, max    int
	ascii, wide bool
	uni         bool
	noWide      [][2]int64
	wideNUL     bool
	noUTF8      [][2]int64
	a           run
	w           [2]run
	out         []String

	cls    *[1 << 16]uint8
	u      [2]urun
	u8     urun
	need   int
	cp     rune
	seq    int
	rs     []rune
	offs   []int
	aSplit bool // the ASCII run in progress goes on from one MaxLen cut

	// pendW and pend8 are plain strings that ended inside a Unicode run
	// still open (a wide lane's, the UTF-8 lane's), held until the run is
	// judged: one inside a Unicode string it gives is dropped (subsumed),
	// the rest are released. segs is the strings the run gave; cutW and
	// cut8 those of the last run MaxLen cut, while its lane goes on.
	pendW   [2][]String
	pend8   []String
	segs    [][2]int64
	cutW    [2][][2]int64
	cut8    [][2]int64
	dormant bool // the UTF-8 lane had no run when the sequence began
	pre     urun // and the ASCII run it would extend
}

// scan advances every lane over [from, to) in one fused pass (measured
// faster than one loop per lane: 8.5 ms vs 14 ms on the 2 MB PE).
func (s *scanner) scan(from, to int) {
	if s.uni {
		s.scanUni(from, to)
		return
	}
	d := s.data
	for i := from; i < to; i++ {
		c := d[i]
		if s.ascii {
			if printable[c] {
				if s.a.n == 0 {
					s.a.start = i
				}
				s.a.n++
				if s.a.n == s.max {
					s.flushASCII()
				}
			} else if s.a.n > 0 {
				s.flushASCII()
			}
		}
		if !s.wide {
			continue
		}
		p := i & 1
		if printable[c] && i+1 < len(d) && d[i+1] == 0 {
			if s.w[p].n == 0 {
				s.w[p].start = i
			}
			s.w[p].n++
			if s.w[p].n == s.max {
				s.flushWide(p)
			}
		} else if s.w[p].n > 0 {
			s.flushWide(p)
		}
	}
}

func (s *scanner) flushAll() {
	if s.a.n > 0 {
		s.flushASCII()
	}
	for p := range s.w {
		if s.w[p].n > 0 {
			s.flushWide(p)
		}
	}
	if !s.uni {
		return
	}
	for p := range s.u {
		if s.u[p].n > 0 {
			s.flushWide16(p, false)
		}
	}
	if s.u8.n > 0 {
		s.flushUTF8(false)
	}
	s.segs = s.segs[:0]
	s.settle(&s.pend8, s.cut8)
	s.settle(&s.pendW[0], s.cutW[0])
	s.settle(&s.pendW[1], s.cutW[1])
}

func (s *scanner) flushASCII() {
	r := s.a
	s.a = run{}
	if r.n < s.min {
		return
	}
	st := String{
		Offset: int64(r.start),
		Len:    int64(r.n),
		Kind:   ASCII,
		Value:  string(s.data[r.start : r.start+r.n]),
	}
	if s.uni && (s.u8.n > 0 || s.need > 0 || s.u8.split) {
		s.pend8 = append(s.pend8, st) // a UTF-8 run may hold it (settle)
		return
	}
	s.out = append(s.out, st)
}

// BarsWide reports whether Extract of data with these options would not
// report value as a Wide string at off: SkipWide, a NoWide range, no
// terminator where WideNUL asks for one, or a table (risingTable). It is
// for a caller that takes wide strings from somewhere else too (FLOSS's
// own static strings) and wants one rule for both.
func (o Options) BarsWide(data []byte, off int64, value string) bool {
	if o.SkipWide {
		return true
	}
	if off >= 0 && barred(o.NoWide, off) {
		return true
	}
	ended := true // unknown without the bytes: the string's favour
	if off >= 0 {
		units := int64(0)
		for _, r := range value {
			if units++; r > 0xFFFF {
				units++
			}
		}
		if end := off + 2*units; end <= int64(len(data)) {
			ended = terminated(data, int(end))
		}
	}
	if o.WideNUL && !ended {
		return true
	}
	for i := range len(value) {
		if !printable[value[i]] {
			return false // text beyond ASCII: the table rule is not its
		}
	}
	return risingTable([]byte(value), ended)
}

// barred reports whether off is in one of ranges, which are sorted and do
// not overlap (Options.NoWide, NoUTF8).
func barred(ranges [][2]int64, off int64) bool {
	if len(ranges) == 0 {
		return false
	}
	i, _ := slices.BinarySearchFunc(ranges, off, func(r [2]int64, o int64) int {
		if r[1] <= o {
			return -1
		}
		return 1 // the first range that ends past o
	})
	return i < len(ranges) && ranges[i][0] <= off
}

// terminated reports whether a zero code unit or the end of d follows a
// Wide string that ends at end (Options.WideNUL). One odd byte before
// the end is the end.
func terminated(d []byte, end int) bool {
	return end+1 >= len(d) || d[end] == 0 && d[end+1] == 0
}

// risingTable reports whether the characters of a printable-ASCII wide
// run are a table of 16-bit numbers and not text; ended says a zero code
// unit or the end of the input follows the run. Three shapes:
//
//   - each character greater than the last, three or more of them
//     punctuation: "%)+/5;=CGIOSYaegkmq" is 37, 41, 43, 47, ... Text
//     rises that long only by chance and with a punctuation mark or two
//     ("&Help", " Copy"), and an alphabet ("0123456789ABCDEF") has none.
//   - not ended, and one character, twice or more, and nothing else
//     ("jjjjj" is PUSH 0 five times, "@@@@@@@@" and ",,,,,," filled
//     tables). The characters rules and padding are drawn with stay:
//     "-=*#_.~", a space, a tab, 0 and x.
//   - not ended, and never falling or never rising, with three or more
//     different punctuation characters: '  !!""##$$%%&&' is a character
//     map with each entry twice, "~ysmhb\\VPJD>82,&" a falling ramp.
//     "%%%02X" and "0.####" have one and two.
//
// The last two ask for no terminator because a program's own literals
// have these shapes too, as C strings: "?????", "AAAAAAAAAAAAAAA" and
// "BBBBBBBBBBBBBB" (placeholders a builder patches), "ffffffff", "://...",
// a row of "^^^^^" under a message. In the files measured the tables
// with these shapes ran into the next entry nine times in ten.
func risingTable(v []byte, ended bool) bool {
	if len(v) == 0 {
		return false
	}
	var seen [2]uint64 // the punctuation characters met, by code
	punct := 0
	rising, up, down, one := true, true, true, true
	for k, c := range v {
		if k > 0 {
			rising = rising && c > v[k-1]
			up = up && c >= v[k-1]
			down = down && c <= v[k-1]
			one = one && c == v[0]
		}
		if c != ' ' && c != '\t' && (c < '0' || c > '9') && (c|0x20 < 'a' || c|0x20 > 'z') && c < 128 {
			if bit := uint64(1) << (c & 63); seen[c>>6]&bit == 0 {
				seen[c>>6] |= bit
				punct++
			}
		}
	}
	// Strictly rising, every punctuation character is a different one.
	switch {
	case rising && punct >= 3:
		return true
	case ended:
		return false
	case one:
		return len(v) > 1 && !strings.ContainsRune("-=*#_.~ \t0x", rune(v[0]))
	}
	return (up || down) && punct >= 3
}

func (s *scanner) flushWide(p int) {
	r := s.w[p]
	s.w[p] = run{}
	if r.n < s.min {
		return
	}
	if barred(s.noWide, int64(r.start)) {
		return
	}
	cut := r.n == s.max // MaxLen cut the run: a cut is not asked for a terminator
	ended := !cut && terminated(s.data, r.start+2*r.n)
	if s.wideNUL && !cut && !ended {
		return
	}
	v := make([]byte, r.n)
	for k := range v {
		v[k] = s.data[r.start+2*k]
	}
	if risingTable(v, ended) {
		return
	}
	st := String{
		Offset: int64(r.start),
		Len:    int64(2 * r.n),
		Kind:   Wide,
		Value:  string(v),
	}
	if s.uni && (s.u[p].n > 0 || s.u[p].split) {
		s.pendW[p] = append(s.pendW[p], st) // the Unicode run may hold it (settle)
		return
	}
	s.out = append(s.out, st)
}
