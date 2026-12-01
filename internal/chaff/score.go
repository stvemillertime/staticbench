package chaff

import (
	"errors"
	"fmt"
	"path/filepath"
	"unicode/utf8"

	"staticbench/internal/chaff/verdict"
)

// The verdict types live in the leaf chaff/verdict (ADR 0003).

// Verdict is how the filter judged a string.
type Verdict = verdict.Verdict

const (
	Kept     = verdict.Kept
	ExactHit = verdict.ExactHit
)

// Score is one string's chaff verdict, ready for a view to render.
type Score = verdict.Score

// Filter is an opened build: both tiers, mapped. Score is safe from any
// goroutine.
type Filter struct {
	ID       string
	Manifest Manifest
	exact    *Exact
	rare     *Rare // nil when the build has none
	ngram    *Ngram
}

// OpenCurrent opens the live build under root, or returns ErrNoBuild.
func OpenCurrent(root string) (*Filter, error) {
	id, err := Current(root)
	if err != nil {
		return nil, err
	}
	return OpenBuild(filepath.Join(root, id))
}

// OpenBuild opens the build in dir. Opening maps both files and validates
// their headers, so it is O(1) in their size.
func OpenBuild(dir string) (*Filter, error) {
	m, err := ReadManifest(dir)
	if err != nil {
		return nil, err
	}
	f := &Filter{ID: filepath.Base(dir), Manifest: m}
	if f.exact, err = OpenExact(filepath.Join(dir, ExactFile)); err != nil {
		return nil, err
	}
	if m.Rare.File != "" {
		if f.rare, err = OpenRare(filepath.Join(dir, m.Rare.File)); err != nil {
			_ = f.exact.Close()
			return nil, err
		}
		if f.rare.Below() != m.Rare.Below {
			_ = f.Close()
			return nil, fmt.Errorf("%w: %s has T %d, the manifest says %d", ErrCorrupt, m.Rare.File, f.rare.Below(), m.Rare.Below)
		}
	}
	if f.ngram, err = OpenNgram(filepath.Join(dir, m.Ngram.File)); err != nil {
		_ = f.exact.Close()
		_ = f.rare.close()
		return nil, err
	}
	if f.ngram.N() != m.Ngram.N {
		_ = f.Close()
		return nil, fmt.Errorf("%w: %s has window %d, the manifest says %d", ErrCorrupt, m.Ngram.File, f.ngram.N(), m.Ngram.N)
	}
	return f, nil
}

// Close unmaps every tier.
func (f *Filter) Close() error {
	return errors.Join(f.exact.Close(), f.rare.close(), f.ngram.Close())
}

// Err is the first memory fault any tier hit.
func (f *Filter) Err() error { return errors.Join(f.exact.Err(), f.rare.err(), f.ngram.Err()) }

// Rare is the rare exact strings, or nil when the build has none.
func (f *Filter) Rare() *Rare { return f.rare }

// OSNames names the OS directories in an exact hit's mask.
func (f *Filter) OSNames(mask uint64) []string { return f.exact.OSNames(mask) }

// Exact is the exact tier.
func (f *Filter) Exact() *Exact { return f.exact }

// Ngram is the n-gram tier.
func (f *Filter) Ngram() *Ngram { return f.ngram }

// Score judges s: an exact hit, raw or
// normalized, is chaff when it is in enough goodware files
// (verdict.CommonShare) and Few when not; otherwise s is kept, with the share of its bytes
// that goodware n-grams cover as a hint.
//
// A build made before strx found non-ASCII text (Manifest.Unicode false)
// holds none, so it cannot call such a string kept: its score is Unknown.
// So is a string shorter than the build's minimum length (a .NET user
// string of three characters): the build holds none that
// short.
func (f *Filter) Score(s string) Score {
	if !f.Manifest.Unicode && !isASCII(s) || f.Manifest.MinLen > 0 && utf8.RuneCountInString(s) < f.Manifest.MinLen {
		return Score{Unknown: true}
	}
	floor := uint64(max(f.Manifest.Files, 0)) / verdict.CommonShare //nolint:gosec // not negative
	exact := func(key uint64, norm bool) (Score, bool) {
		if n, m, ok := f.exact.LookupKey(key); ok {
			return Score{Verdict: ExactHit, Files: n, OSMask: m, Normalized: norm, Few: uint64(n) < floor}, true
		}
		if f.rare != nil && f.rare.Contains(key) {
			below := uint32(f.rare.Below()) //nolint:gosec // T ≥ 2, from a u32
			return Score{Verdict: ExactHit, Rare: true, Below: below, Normalized: norm, Few: uint64(below) <= floor}, true
		}
		return Score{}, false
	}
	if sc, ok := exact(RawKey(s), false); ok {
		return sc
	}
	if ns := Normalize(s); ns != s && normKeeps(ns) {
		if sc, ok := exact(hashKey(domainNorm, ns), true); ok {
			return sc
		}
	}
	return scoreCoverage(f.ngram, s)
}

// normMinLetters is how many letters a normalized string must keep to
// be looked up.
const normMinLetters = 4

// normKeeps reports whether ns, a normalized string, still says what the
// string was. Normalizing "5.39.218.152" leaves "#.#.#.#", which is every
// version number in goodware (112,071 files of build 0002), and a C2
// address was chaff by it. A string that is
// placeholders and punctuation is judged by its raw text only. G and H
// are not counted: they are the GUID and hex placeholders.
func normKeeps(ns string) bool {
	n := 0
	for i := 0; i < len(ns); i++ {
		c := ns[i]
		if c >= 0x80 || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' && c != 'G' && c != 'H' {
			if n++; n >= normMinLetters {
				return true
			}
		}
	}
	return false
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

func scoreCoverage(g *Ngram, s string) Score {
	covered, err := g.Coverage(s)
	if err != nil || g.Keys() == 0 {
		return Score{}
	}
	return Score{Coverage: float64(covered) / float64(len(s)), HasCoverage: true}
}
