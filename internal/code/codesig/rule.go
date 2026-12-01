package codesig

import (
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"staticbench/internal/cart"
	"staticbench/internal/code"
	"staticbench/internal/disasm"
	"staticbench/internal/evidence"
	"staticbench/internal/format"
)

// Limits for a code signature.
const (
	// MaxBytes is the most code one rule signs. A longer function (or
	// selection) is signed as the window of blocks around the hit, and
	// the signature says it was trimmed: 2 KiB of masked code is far more
	// than a reuse match needs, and keeps the rule and its scan cheap.
	MaxBytes = 2048
	// MaxGap is the longest gap between two signed blocks bridged by a
	// bounded jump inside one string; a longer gap starts a new string.
	MaxGap = 256
	// MinFixed is the fewest fully fixed bytes a string needs, and
	// MinAtom the longest fixed run it must have, for YARA-X to pick an
	// atom that does not match everywhere. Strings below either are
	// dropped (and counted).
	MinFixed = 6
	MinAtom  = 3
	// wrap is how many hex tokens a rule line holds.
	wrap = 24
)

// Errors.
var (
	ErrNoBlocks  = errors.New("codesig: no blocks to sign")
	ErrTooLittle = errors.New("codesig: too little fixed code to sign: every piece is mostly wildcards")
)

// Input is what a signature is built from.
type Input struct {
	Graph   *code.Graph
	Listing *disasm.Listing // the function's instructions, in address order (descent.Result.Listing)
	// Blocks are the starts of the blocks to sign; nil signs every block
	// of the function.
	Blocks []uint64
	Norm   Normalizer
	Sample evidence.BufferID
	Format string // the sample's format: the rule's guard (is_pe, is_elf, is_macho)
	// Hit is where to centre the window when the code is over MaxBytes
	// (the hit that opened the function); 0 starts at the first block.
	Hit uint64
}

// Str is one hex string of a signature.
type Str struct {
	Var   string // "$c1"
	Hex   string // the tokens, without braces
	Start uint64 // VA of its first byte
	Bytes int    // bytes covered, jumps counted at their low bound
	Fixed int
}

// Sig is a signed function: its draft rule and what went into it.
type Sig struct {
	Name    string // the rule name: CODE_<label>_<sha256[:8]>
	Func    string // the function's label
	Start   uint64 // the function's start
	Level   Level
	Guard   string // "is_pe", …; "" when the format has no helper
	Strings []Str
	Rule    string // the rule text, no imports
	Blocks  int    // blocks signed
	Of      int    // blocks the function has
	Insts   int
	Bytes   int // code bytes signed (before trimming wildcard ends)
	Fixed   int // fully fixed bytes over all strings
	Trimmed bool
	Dropped int // strings dropped for too few fixed bytes
	Stats   Stats
	// Lo, Hi is the VA envelope of the signed blocks; Off the file
	// offset of Lo (the cart item's span).
	Lo, Hi uint64
	Off    int64
	// Parts are the signed blocks as file ranges, in order, blocks that
	// touch as one: what a cart item of this code writes (the gaps
	// between them are not the function's code, or not marked).
	Parts []Part
}

// Part is one file range of signed code.
type Part struct{ Off, Len int64 }

// Summary is a one-line description: "sub_1400010a0: 12 of 14 blocks,
// 3 strings, 410 B (288 fixed), operands masked".
func (s *Sig) Summary() string {
	b := fmt.Sprintf("%s: ", s.Func)
	if s.Blocks == s.Of {
		b += plural(s.Blocks, "block")
	} else {
		b += fmt.Sprintf("%d of %d blocks", s.Blocks, s.Of)
	}
	b += fmt.Sprintf(", %s, %d B (%d fixed), %s masked", plural(len(s.Strings), "string"), s.Bytes, s.Fixed, s.Level)
	if s.Trimmed {
		b += fmt.Sprintf(", trimmed to %d B", MaxBytes)
	}
	if s.Dropped > 0 {
		b += fmt.Sprintf(", %d dropped (too few fixed bytes)", s.Dropped)
	}
	return b
}

func plural(n int, what string) string {
	if n == 1 {
		return "1 " + what
	}
	return fmt.Sprintf("%d %ss", n, what)
}

// GuardFor is the prelude helper that guards a rule for a sample of
// format f ("" when none applies: a fat Mach-O never matches is_macho).
func GuardFor(f string) string {
	switch f {
	case format.PE:
		return "is_pe"
	case format.ELF:
		return "is_elf"
	case format.MachO:
		return "is_macho"
	}
	return ""
}

// tok is one hex token: a byte with its nibble mask, or a jump.
type tok struct {
	b, m     byte
	jump     bool
	jlo, jhi int
}

// piece is the masked code of one block.
type piece struct {
	start, end uint64
	off        int64
	p          Pattern
	insts      int
}

// Build signs the function or blocks in.
func Build(in Input) (*Sig, error) {
	g, l := in.Graph, in.Listing
	if g == nil || l == nil || len(g.Blocks) == 0 {
		return nil, ErrNoBlocks
	}
	want := map[uint64]bool{}
	for _, s := range in.Blocks {
		want[s] = true
	}
	var blocks []code.Block
	for _, b := range g.Blocks {
		if len(want) == 0 || want[b.Start] {
			blocks = append(blocks, b)
		}
	}
	if len(blocks) == 0 {
		return nil, ErrNoBlocks
	}
	sig := &Sig{Func: g.Func.Label(), Start: g.Func.Start, Level: in.Norm.Level, Guard: GuardFor(in.Format), Of: len(g.Blocks)}
	// Window by size first, so a huge function is never masked whole.
	sized := make([]piece, len(blocks))
	for i, b := range blocks {
		// Bytes and Mask both: window cuts a block longer than MaxBytes.
		n := b.End - b.Start
		sized[i] = piece{start: b.Start, end: b.End, p: Pattern{Bytes: make([]byte, n), Mask: make([]byte, n)}}
	}
	if kept, trimmed := window(sized, in.Hit); trimmed {
		lo := sort.Search(len(blocks), func(i int) bool { return blocks[i].Start >= kept[0].start })
		blocks = blocks[lo : lo+len(kept)]
		sig.Trimmed = true
	}
	pieces := make([]piece, 0, len(blocks))
	var covered uint64 // highest byte masked so far: overlapping blocks are signed once
	for _, b := range blocks {
		pc, st := maskBlock(&in.Norm, l, b)
		sig.Stats.Add(st)
		if pc.p.Len() == 0 {
			continue
		}
		if pc.start < covered { // a block starting inside the one before it
			cut := int(min(covered-pc.start, uint64(pc.p.Len()))) //nolint:gosec // short
			pc.p = pc.p.Slice(cut, pc.p.Len())
			pc.start += uint64(cut) //nolint:gosec // short
			pc.off += int64(cut)
			if pc.p.Len() == 0 {
				continue
			}
		}
		covered = pc.end
		pieces = append(pieces, pc)
	}
	if len(pieces) == 0 {
		return nil, ErrNoBlocks
	}
	var cut bool
	if pieces, cut = window(pieces, in.Hit); cut {
		sig.Trimmed = true
	}
	sig.Blocks = len(pieces)
	sig.Lo, sig.Hi, sig.Off = pieces[0].start, pieces[len(pieces)-1].end, pieces[0].off
	for i, pc := range pieces {
		sig.Insts += pc.insts
		sig.Bytes += pc.p.Len()
		n := int64(pc.p.Len())
		if k := len(sig.Parts) - 1; i > 0 && pc.start == pieces[i-1].end && sig.Parts[k].Off+sig.Parts[k].Len == pc.off {
			sig.Parts[k].Len += n
		} else {
			sig.Parts = append(sig.Parts, Part{Off: pc.off, Len: n})
		}
	}
	// Runs of pieces become strings: contiguous pieces join, a gap up to
	// MaxGap is a bounded jump, a longer one starts a new string.
	var strs [][]tok
	var cur []tok
	var curStart uint64
	var starts []uint64
	flush := func() {
		if t, lead := trimToks(cur); len(t) > 0 {
			strs = append(strs, t)
			starts = append(starts, curStart+uint64(lead)) //nolint:gosec // lead < len
		} else if len(cur) > 0 {
			sig.Dropped++
		}
		cur = nil
	}
	for i, pc := range pieces {
		if i > 0 {
			gap := pc.start - pieces[i-1].end
			switch {
			case gap == 0:
			case gap <= MaxGap:
				lo, hi := jumpBounds(int(gap)) //nolint:gosec // <= MaxGap
				cur = append(cur, tok{jump: true, jlo: lo, jhi: hi})
			default:
				flush()
			}
		}
		if len(cur) == 0 {
			curStart = pc.start
		}
		for k := range pc.p.Bytes {
			cur = append(cur, tok{b: pc.p.Bytes[k], m: pc.p.Mask[k]})
		}
	}
	flush()
	for i, t := range strs {
		bytes, fx, atom := measure(t)
		if fx < MinFixed || atom < MinAtom {
			sig.Dropped++
			continue
		}
		sig.Strings = append(sig.Strings, Str{Var: "$c" + strconv.Itoa(len(sig.Strings)+1), Hex: render(t), Start: starts[i], Bytes: bytes, Fixed: fx})
		sig.Fixed += fx
	}
	if len(sig.Strings) == 0 {
		return sig, ErrTooLittle
	}
	sig.Name = RuleName(sig.Func, in.Sample)
	sig.Rule = ruleText(sig, in.Sample)
	return sig, nil
}

// maskBlock masks block b's instructions from the listing.
func maskBlock(n *Normalizer, l *disasm.Listing, b code.Block) (piece, Stats) {
	pc := piece{start: b.Start, end: b.Start, off: b.Offset}
	i, ok := l.IndexVA(b.Start)
	if !ok {
		return pc, Stats{}
	}
	var raw []byte
	end := b.Start
	for ; i < len(l.Lines) && l.Lines[i].Addr < b.End; i++ {
		ln := l.Lines[i]
		if ln.Addr != end { // a hole (never in a block): stop at it
			break
		}
		lb := l.LineBytes(i)
		if len(lb) != ln.Len {
			break
		}
		raw = append(raw, lb...)
		end += uint64(ln.Len) //nolint:gosec // >= 1
		pc.insts++
	}
	if len(raw) == 0 {
		return pc, Stats{}
	}
	p, st := n.Linear(raw, b.Start)
	pc.p, pc.end = p, end
	return pc, st
}

// window keeps the pieces within MaxBytes around the one holding (or
// nearest above) hit, growing outward one block at a time.
func window(ps []piece, hit uint64) ([]piece, bool) {
	total := 0
	for _, p := range ps {
		total += p.p.Len()
	}
	if total <= MaxBytes {
		return ps, false
	}
	c := sort.Search(len(ps), func(i int) bool { return ps[i].end > hit })
	if c >= len(ps) {
		c = 0
	}
	lo, hi := c, c+1
	size := ps[c].p.Len()
	for {
		grew := false
		if hi < len(ps) && size+ps[hi].p.Len() <= MaxBytes {
			size += ps[hi].p.Len()
			hi++
			grew = true
		}
		if lo > 0 && size+ps[lo-1].p.Len() <= MaxBytes {
			lo--
			size += ps[lo].p.Len()
			grew = true
		}
		if !grew {
			break
		}
	}
	out := ps[lo:hi]
	if size > MaxBytes { // one block over the limit: its first MaxBytes
		p := out[0]
		p.p = p.p.Slice(0, MaxBytes)
		p.end = p.start + MaxBytes
		out = []piece{p}
	}
	return out, true
}

// jumpBounds is the bounded jump over a gap of n bytes: n ± a quarter
// (at least 4 more), so padding that differs a little between builds
// still matches.
func jumpBounds(n int) (int, int) {
	return n - n/4, n + max(n/4, 4)
}

// trimToks drops tokens that are not fully fixed bytes from both ends.
func trimToks(t []tok) ([]tok, int) {
	lo, hi := 0, len(t)
	for lo < hi && (t[lo].jump || t[lo].m != 0xFF) {
		lo++
	}
	for hi > lo && (t[hi-1].jump || t[hi-1].m != 0xFF) {
		hi--
	}
	lead := 0
	for _, x := range t[:lo] {
		if x.jump {
			lead += x.jlo
		} else {
			lead++
		}
	}
	return t[lo:hi], lead
}

// measure is a string's byte count (jumps at their low bound), its fixed
// bytes and its longest fixed run.
func measure(t []tok) (bytes, fixed, atom int) {
	run := 0
	for _, x := range t {
		if x.jump {
			bytes += x.jlo
			run = 0
			continue
		}
		bytes++
		if x.m == 0xFF {
			fixed++
			run++
			atom = max(atom, run)
		} else {
			run = 0
		}
	}
	return bytes, fixed, atom
}

// render writes tokens as hex, wrapped every wrap tokens.
func render(t []tok) string {
	var b strings.Builder
	n := 0
	var seg Pattern
	emit := func() {
		if seg.Len() == 0 {
			return
		}
		for _, f := range strings.Fields(seg.Hex()) {
			sep(&b, &n)
			b.WriteString(f)
		}
		seg = Pattern{}
	}
	for _, x := range t {
		if x.jump {
			emit()
			sep(&b, &n)
			fmt.Fprintf(&b, "[%d-%d]", x.jlo, x.jhi)
			continue
		}
		seg.Bytes = append(seg.Bytes, x.b)
		seg.Mask = append(seg.Mask, x.m)
	}
	emit()
	return b.String()
}

func sep(b *strings.Builder, n *int) {
	switch {
	case *n == 0:
	case *n%wrap == 0:
		b.WriteString("\n        ")
	default:
		b.WriteByte(' ')
	}
	*n++
}

// RuleName is CODE_<label>_<sha256[:8]>, with the label cut to letters,
// digits and underscores.
func RuleName(label string, sha evidence.BufferID) string {
	var b strings.Builder
	under := false
	for _, r := range label {
		ok := r == '_' || (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9')
		if !ok {
			if !under && b.Len() > 0 {
				b.WriteByte('_')
			}
			under = true
			continue
		}
		b.WriteRune(r)
		under = r == '_'
		if b.Len() >= 48 {
			break
		}
	}
	name := strings.Trim(b.String(), "_")
	if name == "" {
		name = "fn"
	}
	return fmt.Sprintf("CODE_%s_%s", name, sha.String()[:8])
}

// ruleText is the draft rule: no imports, the guard from the prelude, and
// every string required.
func ruleText(s *Sig, sha evidence.BufferID) string {
	var b strings.Builder
	fmt.Fprintf(&b, "rule %s {\n  meta:\n", s.Name)
	desc := fmt.Sprintf("masked code of %s (%s, %d instructions, %s masked)", s.Func, plural(s.Blocks, "block"), s.Insts, s.Level)
	if s.Trimmed {
		desc += fmt.Sprintf(", a %d-byte window", MaxBytes)
	}
	fmt.Fprintf(&b, "    description = %s\n", cart.Quote([]byte(desc)))
	fmt.Fprintf(&b, "    reference_sha256 = %q\n", sha.String())
	fmt.Fprintf(&b, "    function = %q\n", fmt.Sprintf("%#x", s.Start))
	b.WriteString("    generator = \"staticbench codesig\"\n    status = \"draft\"\n  strings:\n")
	for _, st := range s.Strings {
		fmt.Fprintf(&b, "    %s = { %s }\n", st.Var, st.Hex)
	}
	b.WriteString("  condition:\n    ")
	if s.Guard != "" {
		b.WriteString(s.Guard + " and ")
	}
	b.WriteString("all of them\n}\n")
	return b.String()
}
