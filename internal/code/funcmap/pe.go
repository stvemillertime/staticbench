package funcmap

import (
	"encoding/binary"
	"fmt"
	"slices"

	"staticbench/internal/code"
	"staticbench/internal/parsers/obj"
	"staticbench/internal/parsers/pe"
)

var le = binary.LittleEndian

// UNWIND_INFO flags (the top five bits of its first byte).
const (
	unwFlagEHandler  = 1
	unwFlagUHandler  = 2
	unwFlagChainInfo = 4
)

// runtimeFunction is one IMAGE_RUNTIME_FUNCTION_ENTRY (x64): RVAs.
type runtimeFunction struct {
	begin, end, unwind uint32
}

// rvaBytes returns n file bytes at rva and their offset.
func (b *builder) rvaBytes(rva uint64, n uint64) ([]byte, int64, bool) {
	off, ok := b.sp.RVAToOffset(rva)
	if !ok {
		return nil, -1, false
	}
	d, ok := obj.Bytes(b.data, obj.U64(off), n)
	return d, off, ok
}

// pdata reads the x64 exception directory. Each RUNTIME_FUNCTION
// is a function range unless its unwind info chains to another entry:
// then it is a chunk of the primary function at the end of the chain.
func (b *builder) pdata() {
	rva, size, ok := pe.Directory(b.data, pe.DirException)
	if !ok {
		return
	}
	off, ok := b.sp.RVAToOffset(uint64(rva))
	if !ok {
		b.anomaly("pdata-unmapped", -1, "RVA %#x", rva)
		return
	}
	if size%12 != 0 {
		b.anomaly("pdata-size-not-multiple", off, "%d bytes", size)
	}
	n := int64(size / 12)
	if fit := (int64(len(b.data)) - off) / 12; n > fit {
		b.anomaly("pdata-past-eof", off, "%d entries, %d in the file", n, fit)
		n = fit
	}
	if n > maxPdata {
		b.capped("pdata")
		n = maxPdata
	}
	b.funcs = slices.Grow(b.funcs, int(n))
	base := b.f.ImageBase
	var prev uint32
	unsorted := false
	for i := range n {
		if b.tk.Stop() { // the deadline
			break
		}
		at := off + 12*i
		e := b.data[at : at+12]
		rf := runtimeFunction{le.Uint32(e), le.Uint32(e[4:]), le.Uint32(e[8:])}
		if rf.begin == 0 && rf.end == 0 && rf.unwind == 0 {
			continue // zero padding at the end of the table
		}
		if rf.begin < prev && !unsorted {
			unsorted = true
			b.anomaly("pdata-unsorted", at, "entry %d at RVA %#x after %#x", i, rf.begin, prev)
		}
		prev = rf.begin
		if rf.end <= rf.begin {
			b.anomaly("pdata-empty-range", at, "RVA %#x-%#x", rf.begin, rf.end)
			continue
		}
		primary, handler := b.unwind(rf, at)
		if handler != 0 {
			b.addSeed(base+uint64(handler), "", code.SrcHandler, at)
		}
		start, end := base+uint64(rf.begin), base+uint64(rf.end)
		if primary == rf {
			b.addFunc(start, end, "", code.SrcPdata, at)
			continue
		}
		if primary.end <= primary.begin {
			b.anomaly("unwind-chain-invalid", at, "RVA %#x chains to %#x-%#x", rf.begin, primary.begin, primary.end)
			continue
		}
		// A chained fragment: the primary function owns it. The primary's
		// own .pdata entry gives its range; a chunk recorded here is
		// merged with it in finish.
		if _, ok := b.sp.VAToOffset(start); !ok {
			b.anomaly("function-not-in-file", at, "chunk %#x", start)
			continue
		}
		if b.chunks == nil {
			b.chunks = map[uint64][]code.Chunk{}
		}
		p := base + uint64(primary.begin)
		b.chunks[p] = append(b.chunks[p], code.Chunk{Start: start, End: end})
	}
}

// unwind follows rf's unwind info through chained entries to the primary
// RUNTIME_FUNCTION and returns it with the primary's exception or
// termination handler RVA (0 for none). A broken chain stops where it
// broke, with an anomaly; the entry it reached counts as the primary.
func (b *builder) unwind(rf runtimeFunction, at int64) (runtimeFunction, uint32) {
	cur := rf
	var seen [maxChain]uint32
	for depth := range maxChain + 1 {
		if depth == maxChain {
			b.anomaly("unwind-chain-too-long", at, "RVA %#x: more than %d", rf.begin, maxChain)
			return cur, 0
		}
		u := cur.unwind
		for _, s := range seen[:depth] {
			if s == u {
				b.anomaly("unwind-chain-loop", at, "RVA %#x", rf.begin)
				return cur, 0
			}
		}
		seen[depth] = u
		if u&1 != 0 {
			// The unwind data RVA names another RUNTIME_FUNCTION (a chain
			// by reference, written by some linkers instead of a copy).
			e, _, ok := b.rvaBytes(uint64(u&^1), 12)
			if !ok {
				b.anomaly("unwind-info-unmapped", at, "RVA %#x: chained entry %#x", rf.begin, u&^1)
				return cur, 0
			}
			cur = runtimeFunction{le.Uint32(e), le.Uint32(e[4:]), le.Uint32(e[8:])}
			continue
		}
		hdr, _, ok := b.rvaBytes(uint64(u), 4)
		if !ok {
			b.anomaly("unwind-info-unmapped", at, "RVA %#x: unwind info %#x", rf.begin, u)
			return cur, 0
		}
		ver, flags := hdr[0]&7, hdr[0]>>3
		if ver != 1 && ver != 2 {
			b.anomaly("unwind-info-bad-version", at, "RVA %#x: version %d", rf.begin, ver)
			return cur, 0
		}
		tail := uint64(u) + 4 + 2*((uint64(hdr[2])+1)&^1) // codes, padded to an even count
		if flags&unwFlagChainInfo != 0 {
			e, _, ok := b.rvaBytes(tail, 12)
			if !ok {
				b.anomaly("unwind-chain-unmapped", at, "RVA %#x", rf.begin)
				return cur, 0
			}
			cur = runtimeFunction{le.Uint32(e), le.Uint32(e[4:]), le.Uint32(e[8:])}
			continue
		}
		if flags&(unwFlagEHandler|unwFlagUHandler) != 0 {
			h, _, ok := b.rvaBytes(tail, 4)
			if !ok {
				b.anomaly("unwind-handler-unmapped", at, "RVA %#x", rf.begin)
				return cur, 0
			}
			return cur, le.Uint32(h)
		}
		return cur, 0
	}
	return cur, 0
}

// tls reads the TLS directory's callback array: each callback
// runs before the entry point, so each is a seed.
func (b *builder) tls() {
	rva, _, ok := pe.Directory(b.data, pe.DirTLS)
	if !ok {
		return
	}
	ptr := uint64(4)
	if b.f.Bits == 64 {
		ptr = 8
	}
	dir, off, ok := b.rvaBytes(uint64(rva), 4*ptr)
	if !ok {
		b.anomaly("tls-directory-unmapped", off, "RVA %#x", rva)
		return
	}
	word := func(p []byte) uint64 {
		if ptr == 8 {
			return le.Uint64(p)
		}
		return uint64(le.Uint32(p))
	}
	cbs := word(dir[3*ptr:]) // AddressOfCallBacks, a VA
	if cbs == 0 {
		return
	}
	at, ok := b.sp.VAToOffset(cbs)
	if !ok {
		// The array may be filled at run time (in .bss, or written by
		// another callback): there is nothing to read statically.
		b.anomaly("tls-callbacks-not-in-file", off, "VA %#x", cbs)
		return
	}
	for i := range uint64(maxTLS + 1) {
		if i == maxTLS {
			b.capped("tls callbacks")
			return
		}
		p, ok := obj.Bytes(b.data, obj.U64(at)+i*ptr, ptr)
		if !ok {
			b.anomaly("tls-callbacks-unterminated", at, "%d read", i)
			return
		}
		va := word(p)
		if va == 0 {
			return
		}
		b.addSeed(va, fmt.Sprintf("tls_callback_%d", i), code.SrcTLS, at+obj.I64(i*ptr))
	}
}
