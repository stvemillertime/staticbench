// Package chaff is the goodware chaff filter:
// it answers whether a string is already in goodware, fast and
// from memory-mapped files, without storing which files.
//
// This file holds the exact tier's keys. A string's raw key is a 64-bit
// hash of its decoded text, so ASCII and UTF-16 copies of the same text
// share a key. Its normalized key hashes Normalize(text) in a separate
// domain, so versioned and templated strings still match.
package chaff

import (
	"regexp"
	"strings"
)

// KeyVersion identifies the hash and normalization. It is stored in every
// file; a change to either makes old builds unreadable, not wrong.
const KeyVersion = 1

const (
	fnvOffset = 14695981039346656037
	fnvPrime  = 1099511628211
)

// Domain bytes keep raw and normalized keys apart.
const (
	domainRaw  = 'r'
	domainNorm = 'n'
)

// hashKey is FNV-1a over the domain byte and s, finished with murmur3's
// fmix64 so the top byte (the shard) is evenly spread.
func hashKey(domain byte, s string) uint64 {
	h := uint64(fnvOffset)
	h ^= uint64(domain)
	h *= fnvPrime
	for i := 0; i < len(s); i++ {
		h ^= uint64(s[i])
		h *= fnvPrime
	}
	h ^= h >> 33
	h *= 0xff51afd7ed558ccd
	h ^= h >> 33
	h *= 0xc4ceb9fe1a85ec53
	h ^= h >> 33
	return h
}

// RawKey is the exact-tier key of a string's decoded text.
func RawKey(s string) uint64 { return hashKey(domainRaw, s) }

// NormKey is the exact-tier key of Normalize(s).
func NormKey(s string) uint64 { return hashKey(domainNorm, Normalize(s)) }

// Keys returns the keys the build stores for s: its raw key, plus its
// normalized key when normalizing changes it.
func Keys(s string, out []uint64) []uint64 {
	out = append(out, RawKey(s))
	if n := Normalize(s); n != s {
		out = append(out, hashKey(domainNorm, n))
	}
	return out
}

var (
	guidRe = regexp.MustCompile(`[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}`)
	// User and host path segments. The prefix is kept; the segment becomes *.
	userPathRe = regexp.MustCompile(`(?i)([a-z]:\\(?:users|documents and settings)\\|/(?:home|users)/)[^\\/]+`)
	uncHostRe  = regexp.MustCompile(`^\\\\[^\\]+`)
)

// Normalize maps the parts of a string that vary between builds and
// machines to placeholders: GUIDs to G, user and
// host path segments to *, runs of 8+ hex digits to H, and every other run
// of decimal digits to a single #. "10.0.19041" and "10.0.22621" both
// become "#.#.#".
//
// Strings with no digit, no path separator and no 8-letter hex run, which
// is most of them, are returned unchanged without allocating.
func Normalize(s string) string {
	digit, slash, hexRun, maxHex := false, false, 0, 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= '0' && c <= '9':
			digit = true
		case c == '\\' || c == '/':
			slash = true
		}
		if isHex(c) {
			hexRun++
			maxHex = max(maxHex, hexRun)
		} else {
			hexRun = 0
		}
	}
	if !digit && !slash && maxHex < 8 {
		return s
	}
	if len(s) >= 36 && strings.IndexByte(s, '-') >= 0 {
		s = guidRe.ReplaceAllLiteralString(s, "G")
	}
	if slash {
		s = userPathRe.ReplaceAllString(s, "${1}*")
		s = uncHostRe.ReplaceAllLiteralString(s, `\\*`)
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); {
		if !isHex(s[i]) {
			b.WriteByte(s[i])
			i++
			continue
		}
		j := i
		for j < len(s) && isHex(s[j]) {
			j++
		}
		if j-i >= 8 {
			b.WriteByte('H')
			i = j
			continue
		}
		for i < j { // a short hex run: letters stay, digit runs become #
			if c := s[i]; c >= '0' && c <= '9' {
				b.WriteByte('#')
				for i < j && s[i] >= '0' && s[i] <= '9' {
					i++
				}
				continue
			}
			b.WriteByte(s[i])
			i++
		}
	}
	return b.String()
}

func isHex(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F'
}
