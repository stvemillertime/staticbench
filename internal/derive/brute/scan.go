package brute

import (
	"bytes"
	"cmp"
	"context"
	"encoding/binary"
	"slices"
	"staticbench/internal/deadline"

	"staticbench/internal/derive"
)

// The whole-file scan ("a whole-file scan mode
// looks for XOR-encoded MZ / This program headers and flags any hit as
// carving candidates").
//
// Two searches, neither of which decodes the file:
//
//   - A DOS header under a one-byte key: every offset where the first two
//     bytes decode to "MZ" with the same nonzero key, e_lfanew decodes to
//     a plausible offset and "PE\0\0" decodes there.
//   - The DOS stub's message under a key of 1 to 16 bytes: b[i]^b[i+n]
//     does not depend on a repeating n-byte key, so the message's own
//     differences are searched for in the file's, once per key length.
//     The key falls out of the match, and the DOS header is then looked
//     for behind the message with that key.
//
// A hit with a header that decodes is a whole image: its length comes
// from the decoded section table. A message with no header behind it is
// reported from the message on, for the analyst to look at.

const (
	// MaxHits caps what Scan returns.
	MaxHits = 256
	// stubBack is how far behind the stub message a DOS header is looked
	// for (the message is at 0x4e in the usual stub).
	stubBack = 0x400
	// maxLfanew bounds a plausible e_lfanew.
	maxLfanew = 0x1000
	// scanChunk is how much of the file's differences is built at a time.
	scanChunk = 1 << 20
)

// Hit kinds.
const (
	// KindPE: the DOS and PE headers decode; the hit spans the image.
	KindPE = "pe"
	// KindStub: only the DOS stub's message decodes; the hit runs from
	// the message to the end of the buffer.
	KindStub = "stub"
)

// stubMessages are the DOS stub messages searched for.
var stubMessages = [][]byte{
	[]byte("This program cannot be run in DOS mode"),
	[]byte("This program must be run under Win32"),
}

// Hit is one carving candidate: [Offset, Offset+Length) decodes with Key
// (which starts at Offset) to a PE image, or to the tail of one.
type Hit struct {
	Offset int64
	Length int64
	Key    []byte
	Kind   string
	// Stub is the offset of the DOS stub message, or -1 when the hit was
	// found by its headers alone.
	Stub int64
}

// Recipe is the recipe that decodes the hit from the buffer it was found
// in: "slice(off,len) | xor(key=0x…)".
func (h *Hit) Recipe() string { return derive.Join(h.Offset, h.Length, Step(h.Key)) }

// Scan looks through data for XOR-encoded PE images. Hits are in offset
// order, at most MaxHits. Plain (unencoded) images are not reported: the
// carver finds those. It reads all of data, so it stops when ctx ends:
// the hits found by then and ctx's error.
func Scan(ctx context.Context, data []byte) ([]Hit, error) {
	tk := deadline.New(ctx)
	var hits []Hit
	seen := map[int64]int{} // image offset -> its index in hits
	add := func(h Hit) {
		if i, ok := seen[h.Offset]; ok {
			if hits[i].Stub < 0 {
				hits[i].Stub = h.Stub // found by its headers first
			}
			return
		}
		if len(hits) < MaxHits {
			seen[h.Offset] = len(hits)
			hits = append(hits, h)
		}
	}

	// One-byte keys, by the headers.
	for i := 0; i+0x40 <= len(data) && len(hits) < MaxHits; i++ {
		if i&0xffff == 0 && tk.Now() { // every 64 KiB
			return hits, tk.Err()
		}
		k := data[i] ^ 'M'
		if k == 0 || data[i+1]^k != 'Z' {
			continue
		}
		key := []byte{k}
		if n, ok := imageAt(data, i, key); ok {
			add(Hit{Offset: int64(i), Length: n, Key: key, Kind: KindPE, Stub: -1})
		}
	}

	// Keys of 1 to 16 bytes, by the stub message.
	stubs := map[int]bool{} // message offsets already explained
	delta := make([]byte, scanChunk)
	for n := 1; n <= MaxKeyLen; n++ {
		for _, msg := range stubMessages {
			needle := make([]byte, len(msg)-n)
			for i := range needle {
				needle[i] = msg[i] ^ msg[i+n]
			}
			eachMatch(tk, data, n, needle, delta, func(p int) bool {
				if stubs[p] || p+len(msg) > len(data) {
					return true
				}
				key := make([]byte, n)
				zero := true
				for j := range key {
					key[j] = data[p+j] ^ msg[j]
					zero = zero && key[j] == 0
				}
				if zero {
					return true // plain text
				}
				stubs[p] = true
				add(stubHit(data, p, key))
				return len(hits) < MaxHits
			})
		}
	}
	slices.SortFunc(hits, func(a, b Hit) int { return cmp.Compare(a.Offset, b.Offset) })
	return hits, tk.Err()
}

// eachMatch calls fn with every offset p where data[p+i]^data[p+i+n] is
// needle[i] for all i, in order, until fn returns false. The differences
// are built a chunk at a time in buf.
// It stops when tk says so, between chunks.
func eachMatch(tk *deadline.Ticker, data []byte, n int, needle, buf []byte, fn func(p int) bool) {
	total := len(data) - n // how many differences there are
	if len(needle) == 0 || total < len(needle) {
		return
	}
	for base := 0; base < total; {
		if tk.Now() {
			return
		}
		end := min(base+len(buf), total)
		d := buf[:end-base]
		for i := range d {
			d[i] = data[base+i] ^ data[base+i+n]
		}
		for at := 0; ; at++ {
			i := bytes.Index(d[at:], needle)
			if i < 0 {
				break
			}
			at += i
			if !fn(base + at) {
				return
			}
		}
		if end == total {
			return
		}
		base = end - len(needle) + 1 // a match can straddle the chunks
	}
}

// stubHit is the hit for a stub message at p that decodes with key
// (key[0] at p): the image behind it when a DOS header decodes there,
// and otherwise the message to the end of the buffer.
func stubHit(data []byte, p int, key []byte) Hit {
	n := len(key)
	for q := p - 2; q >= max(p-stubBack, 0); q-- {
		// The key as it stands at q.
		shift := ((q-p)%n + n) % n
		if data[q]^key[shift] != 'M' || data[q+1]^key[(shift+1)%n] != 'Z' {
			continue
		}
		at := rotate(key, shift)
		if size, ok := imageAt(data, q, at); ok {
			return Hit{Offset: int64(q), Length: size, Key: Reduce(at), Kind: KindPE, Stub: int64(p)}
		}
	}
	return Hit{Offset: int64(p), Length: int64(len(data) - p), Key: Reduce(key), Kind: KindStub, Stub: int64(p)}
}

// rotate is key starting at its byte shift.
func rotate(key []byte, shift int) []byte {
	out := make([]byte, len(key))
	for i := range out {
		out[i] = key[(shift+i)%len(key)]
	}
	return out
}

// imageAt reports whether data[q:] decodes with key (key[0] at q) to the
// start of a PE image: "MZ", an e_lfanew inside bounds and "PE\0\0"
// there. The length is the end of the last section's raw data by the
// decoded section table, cut to the buffer.
func imageAt(data []byte, q int, key []byte) (int64, bool) {
	rest := data[q:]
	if len(rest) < 0x40 {
		return 0, false
	}
	at := func(off int) byte { return rest[off] ^ key[off%len(key)] }
	u16 := func(off int) int { return int(at(off)) | int(at(off+1))<<8 }
	u32 := func(off int) int64 {
		return int64(binary.LittleEndian.Uint32([]byte{at(off), at(off + 1), at(off + 2), at(off + 3)}))
	}
	if at(0) != 'M' || at(1) != 'Z' {
		return 0, false
	}
	lf := u32(0x3c)
	if lf < 0x40 || lf > maxLfanew || lf+24 > int64(len(rest)) {
		return 0, false
	}
	pe := int(lf)
	if at(pe) != 'P' || at(pe+1) != 'E' || at(pe+2) != 0 || at(pe+3) != 0 {
		return 0, false
	}
	nsec := min(u16(pe+6), 96)
	table := pe + 24 + u16(pe+20)
	end := int64(table) + int64(nsec)*40 // at least the headers
	for i := range nsec {
		s := table + i*40
		if s+40 > len(rest) {
			break
		}
		if size, ptr := u32(s+16), u32(s+20); size > 0 && ptr > 0 {
			end = max(end, ptr+size)
		}
	}
	return min(end, int64(len(rest))), true
}
