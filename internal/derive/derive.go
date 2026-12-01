// Package derive makes derived buffers:
// bytes produced from a span of another buffer by a recipe,
// analyzed like a file. A derived buffer's ID is the sha256 of its
// bytes, its Parent is the source span and its Lineage the recipe.
//
// A recipe (recipe.go) always starts from the parent buffer: its leading
// step is the slice "slice(off,len)" that reads [off, off+len) of the
// parent, and the built-in transforms (package transform) follow it,
// "slice(0x10,0x400) | base64 | rc4(key=@0x8f00+16) | zlib". Saved
// recipes (saved.go) hold the steps after the slice.
//
// Nothing here writes sample bytes anywhere: a slice aliases the parent's
// read-only mapping, a transformed buffer lives in memory, and the
// sidecar (Store) records only IDs, spans and recipes, from which the
// bytes are made again. Transforms compute; nothing is run or emulated.
package derive

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"

	"staticbench/internal/buffer"
	"staticbench/internal/evidence"
	"staticbench/internal/format"
)

// AutoScanMin is the size over which a new derived buffer is scanned by
// the engines without being asked.
const AutoScanMin = 64

var (
	// ErrRange: the span is empty or not inside the parent.
	ErrRange = errors.New("derive: span is not inside the buffer")
	// ErrRecipe: the recipe is not one this build can run.
	ErrRecipe = errors.New("derive: recipe not understood")
)

// SliceRecipe is the recipe text of a slice.
func SliceRecipe(off, n int64) string { return fmt.Sprintf("slice(%#x,%#x)", off, n) }

// ParseSlice reads "slice(off,len)"; numbers are decimal or 0x hex.
func ParseSlice(recipe string) (off, n int64, err error) {
	s := strings.TrimSpace(recipe)
	inner, ok := strings.CutPrefix(s, "slice(")
	if ok {
		inner, ok = strings.CutSuffix(inner, ")")
	}
	a, b, two := strings.Cut(inner, ",")
	if !ok || !two {
		return 0, 0, fmt.Errorf("%w: %q", ErrRecipe, recipe)
	}
	if off, err = strconv.ParseInt(strings.TrimSpace(a), 0, 64); err == nil {
		n, err = strconv.ParseInt(strings.TrimSpace(b), 0, 64)
	}
	if err != nil {
		return 0, 0, fmt.Errorf("%w: %q", ErrRecipe, recipe)
	}
	return off, n, nil
}

// Slice makes the derived buffer over [off, off+n) of parent. Its Data
// aliases parent's: it is a handle on parent's mapping (Buffer.Alias),
// which stays mapped until it is closed too. It reads the whole span (sha256), so it
// must not run on the UI goroutine.
func Slice(parent *evidence.Buffer, off, n int64) (*evidence.Buffer, error) {
	if parent == nil || parent.Data == nil {
		return nil, fmt.Errorf("%w: no parent buffer", ErrRange)
	}
	sp := evidence.Span{BufferID: parent.ID, Offset: off, Length: n}
	if !sp.Valid(int64(len(parent.Data))) {
		return nil, fmt.Errorf("%w: %#x+%#x of %#x bytes", ErrRange, off, n, len(parent.Data))
	}
	data := parent.Data[off : off+n : off+n]
	var (
		id evidence.BufferID
		fi evidence.FormatInfo
	)
	if err := buffer.Guard(func() {
		id = sha256.Sum256(data)
		fi = format.Sniff(data)
	}); err != nil {
		return nil, err
	}
	b := parent.Alias(id, data)
	b.Parent = &sp
	b.Lineage = &evidence.Transform{Recipe: SliceRecipe(off, n)}
	b.Format = fi
	return b, nil
}

// ErrEmpty: the recipe ran and produced no bytes.
var ErrEmpty = errors.New("derive: the recipe produced no bytes")

// Run makes the derived buffer recipe describes from parent: the leading
// slice picks the source span and the steps after it transform those
// bytes. It reads the span and hashes the output, so it must not run on
// the UI goroutine. It stops when ctx ends, with ctx's error.
func Run(ctx context.Context, parent *evidence.Buffer, recipe string) (*evidence.Buffer, error) {
	r, err := Parse(recipe)
	if err != nil {
		return nil, err
	}
	return Make(ctx, parent, r)
}

// Make is Run for a parsed recipe. A recipe that is only its slice
// aliases the parent's mapping (Slice), and so does one whose steps only
// cut it; any other makes its output in memory. Nothing is written anywhere.
func Make(ctx context.Context, parent *evidence.Buffer, r *Recipe) (*evidence.Buffer, error) {
	if parent == nil || parent.Data == nil {
		return nil, fmt.Errorf("%w: no parent buffer", ErrRange)
	}
	off, n, err := r.Lead(int64(len(parent.Data)))
	if err != nil {
		return nil, err
	}
	if r.SliceOnly() {
		b, err := Slice(parent, off, n)
		if err != nil {
			return nil, err
		}
		b.Lineage.Recipe = r.String()
		return b, nil
	}
	var (
		out []byte
		id  evidence.BufferID
		fi  evidence.FormatInfo
	)
	if gerr := buffer.Guard(func() {
		if out, err = r.Apply(ctx, parent.Data); err == nil && len(out) > 0 {
			id = sha256.Sum256(out)
			fi = format.Sniff(out)
		}
	}); gerr != nil {
		return nil, gerr
	}
	switch {
	case err != nil:
		return nil, err
	case len(out) == 0:
		return nil, ErrEmpty
	}
	b := evidence.NewBuffer(id, out, nil)
	if parent.Holds(out) {
		b = parent.Alias(id, out) // a step that cut the bytes without copying them (skip, take)
	}
	b.Parent = &evidence.Span{BufferID: parent.ID, Offset: off, Length: n}
	b.Lineage = &evidence.Transform{Recipe: r.String()}
	b.Format = fi
	return b, nil
}

// SourceSpan maps [off, off+n) of derived buffer b back to its parent:
// the exact bytes when b is a slice, and otherwise the whole source span
// (a transform's output has no byte-for-byte source).
func SourceSpan(b *evidence.Buffer, off, n int64) (evidence.Span, bool) {
	if b == nil || b.Parent == nil {
		return evidence.Span{}, false
	}
	src := *b.Parent
	if b.Lineage == nil {
		return src, true
	}
	if r, err := Parse(b.Lineage.Recipe); err != nil || !r.SliceOnly() {
		return src, true
	}
	if off < 0 || off >= src.Length {
		return src, true
	}
	n = min(max(n, 1), src.Length-off)
	return evidence.Span{BufferID: src.BufferID, Offset: src.Offset + off, Length: n}, true
}

// Score is the editor's two numbers for a step's output: the Shannon
// entropy in bits per byte and the share of printable ASCII (with tab,
// CR and LF). Both are 0 for no bytes.
func Score(b []byte) (entropy, printable float64) {
	if len(b) == 0 {
		return 0, 0
	}
	var hist [256]int
	for _, c := range b {
		hist[c]++
	}
	total, text := float64(len(b)), 0
	for c, k := range hist {
		if k == 0 {
			continue
		}
		p := float64(k) / total
		entropy -= p * math.Log2(p)
		if c >= 0x20 && c < 0x7f || c == '\t' || c == '\n' || c == '\r' {
			text += k
		}
	}
	return entropy, float64(text) / total
}

// Complete reports whether a derived buffer's format is a whole file
// that the corpus could hold (complete files are looked up in
// the corpus index by hash).
func Complete(f evidence.FormatInfo) bool {
	return f.Format != "" && f.Format != format.Unknown
}
