// Package mutate is the string mutation catalogue: the
// encodings and rearrangements malware hides a string behind, written as
// YARA-X patterns. It is ported from Cerebro (Cerebro-NG's cerebro.html,
// after "Hunting with weak signals", Stairwell) with its stack-string
// families from @notareverser and @bitsofbinary. Single-byte XOR and case
// variants are left out: YARA-X's xor and nocase modifiers cover them, and
// the wizard toggles both.
//
// A mutation never reads a sample: it turns the analyst's string into
// patterns, and Rule writes them into one rule.
package mutate

import (
	"encoding/binary"
	"slices"
	"strings"
	"unicode/utf16"
)

// Kind is what a pattern is written as.
type Kind uint8

const (
	// Text is a text literal of Bytes, with Mods.
	Text Kind = iota
	// Hex is a hex string, Hex, written as is (wildcards, jumps,
	// alternatives).
	Hex
)

// Out is one pattern a mutation makes.
type Out struct {
	Kind  Kind
	Bytes []byte // Text: the bytes to match
	Mods  string // Text: YARA-X modifiers ("wide", "base64"…), or none
	Hex   string // Hex: the tokens between the braces
	// Variant tells two patterns of one mutation apart ("o1": the base64
	// alignment). It is appended to the identifier.
	Variant string
}

// Mutation is one entry of the catalogue.
type Mutation struct {
	ID    string // letters, digits and _: part of the identifier
	Group string
	Label string
	// Story is what the mutation is, for Explain and the rule's comment.
	Story string
	// Off: not picked until the analyst picks it (it multiplies the
	// pattern count: Caesar shifts, byte arithmetic).
	Off bool
	fn  func(s string, b []byte) []Out
}

// Apply is the mutation's patterns for s, or none when s is too short for
// it. A Text pattern with no modifiers that equals s is left out: it is
// the plaintext, not a mutation of it.
func (m *Mutation) Apply(s string) []Out {
	b := []byte(s)
	if len(b) == 0 || len(b) > MaxInput {
		return nil
	}
	var outs []Out
	for _, o := range m.fn(s, b) {
		if o.Kind == Text && (len(o.Bytes) == 0 || (o.Mods == "" && string(o.Bytes) == s)) {
			continue
		}
		outs = append(outs, o)
	}
	return outs
}

// MaxInput is the longest string mutated, in bytes. A stack-string
// mutation writes one instruction per byte; past this a pattern is no
// longer a string an analyst picked.
const MaxInput = 256

var catalogue []*Mutation

func add(group, id, label, story string, fn func(s string, b []byte) []Out) *Mutation {
	m := &Mutation{ID: id, Group: group, Label: label, Story: story, fn: fn}
	catalogue = append(catalogue, m)
	return m
}

// All is the catalogue in its order.
func All() []*Mutation { return catalogue }

// Groups are the group names in catalogue order.
func Groups() []string {
	var gs []string
	for _, m := range catalogue {
		if !slices.Contains(gs, m.Group) {
			gs = append(gs, m.Group)
		}
	}
	return gs
}

// Lookup is the mutation with that ID.
func Lookup(id string) *Mutation {
	for _, m := range catalogue {
		if m.ID == id {
			return m
		}
	}
	return nil
}

// Default is the IDs picked until the analyst picks: all but the Off ones.
func Default() []string {
	var ids []string
	for _, m := range catalogue {
		if !m.Off {
			ids = append(ids, m.ID)
		}
	}
	return ids
}

// Resolve turns mutation IDs and group names (case-insensitive) into IDs,
// in catalogue order; "all" and "default" are what they say. Unknown
// names are returned in bad.
func Resolve(names []string) (ids, bad []string) {
	pick := map[string]bool{}
	for _, n := range names {
		n = strings.TrimSpace(n)
		if n == "" {
			continue
		}
		found := false
		for _, m := range catalogue {
			if strings.EqualFold(n, m.ID) || strings.EqualFold(n, m.Group) || strings.EqualFold(n, "all") ||
				(strings.EqualFold(n, "default") && !m.Off) {
				pick[m.ID], found = true, true
			}
		}
		if !found {
			bad = append(bad, n)
		}
	}
	for _, m := range catalogue {
		if pick[m.ID] {
			ids = append(ids, m.ID)
		}
	}
	return ids, bad
}

// --- helpers ---

func text(b []byte) []Out           { return []Out{{Kind: Text, Bytes: b}} }
func textS(s string) []Out          { return text([]byte(s)) }
func mods(b []byte, m string) []Out { return []Out{{Kind: Text, Bytes: b, Mods: m}} }
func hexOut(h string) []Out         { return []Out{{Kind: Hex, Hex: h}} }
func mapBytes(b []byte, f func(byte) byte) []byte {
	o := make([]byte, len(b))
	for i, c := range b {
		o[i] = f(c)
	}
	return o
}

func reversed(b []byte) []byte {
	o := slices.Clone(b)
	slices.Reverse(o)
	return o
}

// swapChunks reverses each whole n-byte chunk; a short tail stays.
func swapChunks(b []byte, n int) []byte {
	o := slices.Clone(b)
	for i := 0; i+n <= len(o); i += n {
		slices.Reverse(o[i : i+n])
	}
	return o
}

// units is s as UTF-16 code units.
func units(s string) []uint16 { return utf16.Encode([]rune(s)) }

// wide is s as UTF-16, little-endian or big-endian.
func wide(s string, be bool) []byte {
	u := units(s)
	o := make([]byte, 0, 2*len(u))
	for _, c := range u {
		if be {
			o = binary.BigEndian.AppendUint16(o, c)
		} else {
			o = binary.LittleEndian.AppendUint16(o, c)
		}
	}
	return o
}

func shiftLetters(b []byte, k byte) []byte {
	return mapBytes(b, func(c byte) byte {
		switch {
		case c >= 'a' && c <= 'z':
			return 'a' + (c-'a'+k)%26
		case c >= 'A' && c <= 'Z':
			return 'A' + (c-'A'+k)%26
		}
		return c
	})
}

const hexDigits = "0123456789abcdef"

func hex2(c byte) string { return string([]byte{hexDigits[c>>4], hexDigits[c&15]}) }

func joinBytes(b []byte, f func(byte) string, sep string) string {
	parts := make([]string, len(b))
	for i, c := range b {
		parts[i] = f(c)
	}
	return strings.Join(parts, sep)
}

// hx is b as hex tokens, "6b 65 72".
func hx(b []byte) string { return joinBytes(b, hex2, " ") }

func chunks(b []byte, n int) [][]byte {
	var o [][]byte
	for i := 0; i < len(b); i += n {
		o = append(o, b[i:min(i+n, len(b))])
	}
	return o
}
