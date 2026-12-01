// Package cryptoconst finds crypto and hashing constants: the
// tables crypto code carries (AES S-boxes, CRC32 tables, SHA-2 and MD5
// round constants, Blowfish's P-array, DES S-boxes, the Base64 alphabet,
// ChaCha/Salsa sigma), the magic values hash and cipher code loads as
// immediates (SHA-1/MD5/SHA-256 initial values, the TEA/RC5 golden ratio,
// FNV, MurmurHash, xxHash and CRC polynomials) and API-hash values (ror13
// of well-known API names, as shellcode resolvers use). Each hit is
// linked to the functions that use it: a table through the xrefs that
// reference it, an immediate through the function holding it. The shell
// turns hits into region:const:<sha256> Evidence.
//
// Everything here reads bytes only: no emulation, no decoding beyond a
// check that an immediate ends an x86 instruction. The caller runs Find
// under buffer.Guard.
package cryptoconst

import (
	"bytes"
	"cmp"
	"encoding/binary"
	"hash/crc32"
	"math/bits"
	"slices"

	"golang.org/x/arch/x86/x86asm"

	"staticbench/internal/code"
	"staticbench/internal/code/funcmap"
	"staticbench/internal/code/xref"
	"staticbench/internal/parsers/obj"
)

// Kind says how a constant appears.
type Kind uint8

const (
	KindTable     Kind = iota // a table of values in the file
	KindImmediate             // a value an instruction loads
)

func (k Kind) String() string {
	if k == KindImmediate {
		return "immediate"
	}
	return "table"
}

// Sig is one constant the detector knows.
type Sig struct {
	Name string // "AES S-box", "SHA-256 K", "ror13(LoadLibraryA)"
	Algo string // "aes", "sha256", "api-hash"
	Kind Kind
	// Bytes is what is matched: a table's signature prefix, or an
	// immediate's encoding.
	Bytes []byte
	// Len is how many bytes a table hit covers (at least len(Bytes)).
	Len int
}

// Hit is one occurrence.
type Hit struct {
	Sig  int // index into Sigs()
	Off  int64
	Len  int64
	VA   uint64
	Code bool // in executable bytes
	// Funcs are the starts of the functions that use it, sorted.
	Funcs []uint64
	// Refs counts the code references to a table.
	Refs int
}

// Result is a file's hits.
type Result struct {
	Hits   []Hit // sorted by Off
	Capped []string
}

// Limits.
const (
	MaxHits = 4096
	// maxPerSig caps one signature's hits (a CRC table copied 10,000
	// times is one finding).
	maxPerSig = 256
	// MaxFuncs caps the functions linked to one hit.
	MaxFuncs = 64
)

// Sigs is the catalogue, built once.
func Sigs() []Sig { return sigs }

var sigs = buildSigs()

func le32s(vs ...uint32) []byte {
	b := make([]byte, 4*len(vs))
	for i, v := range vs {
		binary.LittleEndian.PutUint32(b[4*i:], v)
	}
	return b
}

func be32s(vs ...uint32) []byte {
	b := make([]byte, 4*len(vs))
	for i, v := range vs {
		binary.BigEndian.PutUint32(b[4*i:], v)
	}
	return b
}

func le64s(vs ...uint64) []byte {
	b := make([]byte, 8*len(vs))
	for i, v := range vs {
		binary.LittleEndian.PutUint64(b[8*i:], v)
	}
	return b
}

// AESSbox is the AES forward S-box, computed from its definition (the
// multiplicative inverse in GF(2^8) followed by the affine transform).
func AESSbox() [256]byte {
	var s [256]byte
	p, q := byte(1), byte(1)
	for {
		// p * 3
		p = p ^ (p << 1) ^ (((p >> 7) & 1) * 0x1b)
		// q / 3
		q ^= q << 1
		q ^= q << 2
		q ^= q << 4
		if q&0x80 != 0 {
			q ^= 0x09
		}
		x := q ^ bits.RotateLeft8(q, 1) ^ bits.RotateLeft8(q, 2) ^ bits.RotateLeft8(q, 3) ^ bits.RotateLeft8(q, 4)
		s[p] = x ^ 0x63
		if p == 1 {
			break
		}
	}
	s[0] = 0x63
	return s
}

// Ror13 is the ror13-additive hash shellcode resolvers compare API names
// against: h = ror(h, 13) + c over the name's bytes.
func Ror13(name string) uint32 {
	var h uint32
	for i := 0; i < len(name); i++ {
		h = bits.RotateLeft32(h, -13) + uint32(name[i])
	}
	return h
}

// HashedAPIs are the names whose ror13 values are looked for.
var HashedAPIs = []string{
	"LoadLibraryA", "LoadLibraryW", "LoadLibraryExA", "GetProcAddress", "GetModuleHandleA", "VirtualAlloc",
	"VirtualAllocEx", "VirtualProtect", "CreateProcessA", "CreateThread", "CreateRemoteThread", "WriteProcessMemory",
	"WinExec", "ExitProcess", "ExitThread", "WaitForSingleObject", "InternetOpenA", "InternetConnectA",
	"HttpOpenRequestA", "HttpSendRequestA", "InternetReadFile", "URLDownloadToFileA", "WSAStartup", "WSASocketA",
	"connect", "recv", "send", "NtAllocateVirtualMemory", "NtProtectVirtualMemory", "RtlMoveMemory",
}

func buildSigs() []Sig {
	var out []Sig
	table := func(name, algo string, sig []byte, n int) {
		out = append(out, Sig{Name: name, Algo: algo, Kind: KindTable, Bytes: sig, Len: max(n, len(sig))})
	}
	imm := func(name, algo string, b []byte) {
		out = append(out, Sig{Name: name, Algo: algo, Kind: KindImmediate, Bytes: b, Len: len(b)})
	}
	sbox := AESSbox()
	var inv [256]byte
	for i, v := range sbox {
		inv[v] = byte(i)
	}
	table("AES S-box", "aes", sbox[:], 256)
	table("AES inverse S-box", "aes", inv[:], 256)
	// AES Te0 (the T-table implementations): S[x]·{02,01,01,03}.
	te := make([]uint32, 8)
	for i := range te {
		s := uint32(sbox[i])
		s2 := s << 1
		if s2&0x100 != 0 {
			s2 ^= 0x11b
		}
		te[i] = s2<<24 | s<<16 | s<<8 | (s2 ^ s)
	}
	table("AES Te0", "aes", le32s(te...), 1024)
	table("AES Te0 (big-endian)", "aes", be32s(te...), 1024)
	crc := crc32.MakeTable(crc32.IEEE)
	table("CRC32 table", "crc32", le32s(crc[:16]...), 1024)
	table("CRC32 table (big-endian)", "crc32", be32s(crc[:16]...), 1024)
	crcc := crc32.MakeTable(crc32.Castagnoli)
	table("CRC32C table", "crc32c", le32s(crcc[:16]...), 1024)
	k256 := []uint32{0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5}
	table("SHA-256 K", "sha256", le32s(k256...), 256)
	table("SHA-256 K (big-endian)", "sha256", be32s(k256...), 256)
	table("SHA-512 K", "sha512", le64s(0x428a2f98d728ae22, 0x7137449123ef65cd, 0xb5c0fbcfec4d3b2f, 0xe9b5dba58189dbbc), 640)
	md5t := []uint32{0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613, 0xfd469501}
	table("MD5 T", "md5", le32s(md5t...), 256)
	table("Blowfish P-array", "blowfish", le32s(0x243f6a88, 0x85a308d3, 0x13198a2e, 0x03707344, 0xa4093822, 0x299f31d0), 72)
	table("SHA-256 initial hash", "sha256", le32s(0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19), 32)
	table("MD5/SHA-1 initial hash", "md5", le32s(0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476), 16)
	table("DES S1", "des", []byte{14, 4, 13, 1, 2, 15, 11, 8, 3, 10, 6, 12, 5, 9, 0, 7, 0, 15, 7, 4, 14, 2, 13, 1, 10, 6, 12, 11, 9, 5, 3, 8}, 64)
	table("Base64 alphabet", "base64", []byte("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"), 64)
	table("ChaCha/Salsa sigma", "chacha", []byte("expand 32-byte k"), 16)
	table("ChaCha/Salsa tau", "chacha", []byte("expand 16-byte k"), 16)

	for _, c := range []struct {
		name, algo string
		v          uint32
	}{
		{"MD5/SHA-1 init A", "md5", 0x67452301}, {"MD5/SHA-1 init B", "md5", 0xefcdab89},
		{"MD5/SHA-1 init C", "md5", 0x98badcfe}, {"MD5/SHA-1 init D", "md5", 0x10325476},
		{"SHA-1 init E", "sha1", 0xc3d2e1f0}, {"SHA-256 init H0", "sha256", 0x6a09e667},
		{"SHA-256 init H1", "sha256", 0xbb67ae85}, {"TEA/RC5 golden ratio", "tea", 0x9e3779b9},
		{"TEA delta (negated)", "tea", 0x61c88647}, {"RC5/RC6 P32", "rc5", 0xb7e15163},
		{"FNV-1 32 offset basis", "fnv", 0x811c9dc5}, {"FNV 32 prime", "fnv", 0x01000193},
		{"MurmurHash2 m", "murmur", 0x5bd1e995}, {"MurmurHash3 c1", "murmur", 0xcc9e2d51},
		{"MurmurHash3 c2", "murmur", 0x1b873593}, {"MurmurHash3 fmix", "murmur", 0x85ebca6b},
		{"CRC32 polynomial (reflected)", "crc32", 0xedb88320}, {"CRC32C polynomial (reflected)", "crc32c", 0x82f63b78},
		{"xxHash32 prime 1", "xxhash", 0x9e3779b1}, {"xxHash32 prime 2", "xxhash", 0x85ebca77},
		{"xxHash32 prime 3", "xxhash", 0xc2b2ae3d}, {"MurmurHash3 fmix 2", "murmur", 0xc2b2ae35},
	} {
		imm(c.name, c.algo, le32s(c.v))
	}
	imm("FNV-1 64 offset basis", "fnv", le64s(0xcbf29ce484222325))
	imm("FNV 64 prime", "fnv", le64s(0x100000001b3))
	for _, n := range HashedAPIs {
		imm("ror13("+n+")", "api-hash", le32s(Ror13(n)))
	}
	return out
}

// Find looks for every signature in f's file bytes (each fat slice's)
// and links the hits to functions through m and x. f may be nil (a file
// with no parse): tables are still found, unlinked.
func Find(data []byte, f *obj.File, m *code.Model, x *xref.Index) *Result {
	r := &Result{}
	if f != nil && f.Slices != nil {
		for _, sl := range f.Slices {
			lo, hi := sl.SliceRange.Offset, sl.SliceRange.End()
			if lo < 0 || hi > int64(len(data)) || lo >= hi {
				continue
			}
			find(data, lo, hi, sl, nil, nil, r)
		}
	} else {
		find(data, 0, int64(len(data)), f, m, x, r)
	}
	slices.SortStableFunc(r.Hits, func(a, b Hit) int { return cmp.Or(cmp.Compare(a.Off, b.Off), cmp.Compare(a.Sig, b.Sig)) })
	return r
}

func find(data []byte, lo, hi int64, f *obj.File, m *code.Model, x *xref.Index, r *Result) {
	var exec []obj.Range
	mode := 0
	if f != nil {
		exec = execRanges(f, int64(len(data)))
		switch f.Arch {
		case "x86":
			mode = 32
		case "x86_64":
			mode = 64
		}
	}
	inExec := func(off int64) bool {
		for _, rg := range exec {
			if off >= rg.Offset && off < rg.End() {
				return true
			}
		}
		return false
	}
	if f != nil && f.Arch == "arm64" {
		armImmediates(data, lo, hi, exec, r)
	}
	for si, sg := range sigs {
		n := 0
		switch sg.Kind {
		case KindTable:
			for at := lo; at < hi; {
				i := bytes.Index(data[at:hi], sg.Bytes)
				if i < 0 {
					break
				}
				off := at + int64(i)
				at = off + int64(len(sg.Bytes))
				if !r.add(Hit{Sig: si, Off: off, Len: min(int64(sg.Len), hi-off), Code: inExec(off)}) {
					return
				}
				if n++; n >= maxPerSig {
					r.Capped = append(r.Capped, sg.Name)
					break
				}
			}
		case KindImmediate:
			for _, rg := range exec {
				s, e := max(rg.Offset, lo), min(rg.End(), hi)
				for at := s; at < e; {
					i := bytes.Index(data[at:e], sg.Bytes)
					if i < 0 {
						break
					}
					off := at + int64(i)
					at = off + 1
					if !endsInst(data[max(s, off-14):e], int(off-max(s, off-14)), len(sg.Bytes), mode) {
						continue
					}
					if !r.add(Hit{Sig: si, Off: off, Len: int64(len(sg.Bytes)), Code: true}) {
						return
					}
					if n++; n >= maxPerSig {
						r.Capped = append(r.Capped, sg.Name)
						break
					}
				}
			}
		}
	}
	if f == nil {
		return
	}
	sp := f.Space()
	for i := range r.Hits {
		h := &r.Hits[i]
		if h.Off < lo || h.Off >= hi || h.VA != 0 {
			continue
		}
		va, ok := sp.OffsetToVA(h.Off)
		if !ok {
			continue
		}
		h.VA = va
		link(h, m, x)
	}
}

func (r *Result) add(h Hit) bool {
	if len(r.Hits) >= MaxHits {
		r.Capped = append(r.Capped, "hits")
		return false
	}
	r.Hits = append(r.Hits, h)
	return true
}

// endsInst reports whether the n bytes at b[at:] end an x86 instruction
// that starts at most 14 bytes before: the immediate of mov, cmp, imul,
// add, xor, push… ARM64 constants are built with movz/movk and found by
// armImmediates instead; mode 0 (any other architecture) rejects them.
func endsInst(b []byte, at, n, mode int) bool {
	if mode == 0 {
		return false
	}
	for s := max(at-11, 0); s < at; s++ {
		xi, err := decode(b[s:min(len(b), s+15)], mode)
		if err == nil && xi.Len == at+n-s && xi.Op != 0 {
			return true
		}
	}
	return false
}

func decode(b []byte, mode int) (xi x86asm.Inst, err error) {
	defer func() {
		if recover() != nil {
			err = x86asm.ErrUnrecognized
		}
	}()
	return x86asm.Decode(b, mode)
}

// link puts the functions that use h on it: an immediate's holder, a
// table's referencing functions.
func link(h *Hit, m *code.Model, x *xref.Index) {
	add := func(start uint64) {
		if len(h.Funcs) < MaxFuncs && !slices.Contains(h.Funcs, start) {
			h.Funcs = append(h.Funcs, start)
		}
	}
	if h.Code && (h.Len <= 8 || sigs[h.Sig].Kind == KindImmediate) { // an ARM64 MOVZ/MOVK run is up to 16 bytes
		if fn, ok := m.FuncAt(h.VA); ok {
			add(fn.Start)
		}
	}
	if x != nil {
		for _, ref := range x.To(h.VA, h.VA+uint64(h.Len)) { //nolint:gosec // Len > 0
			if !ref.InCode {
				continue
			}
			h.Refs++
			if fn, ok := m.FuncAt(ref.From); ok {
				add(fn.Start)
			}
		}
	}
	slices.Sort(h.Funcs)
}

func execRanges(f *obj.File, size int64) []obj.Range {
	var out []obj.Range
	seen := map[obj.Range]bool{}
	try := func(off int64) {
		if rg, ok := funcmap.ExecSpan(f, off); ok && !seen[rg] && rg.Offset >= 0 && rg.Offset < size {
			seen[rg] = true
			rg.Length = min(rg.Length, size-rg.Offset)
			out = append(out, rg)
		}
	}
	for _, s := range f.Sections {
		if s.Size > 0 {
			try(s.Offset)
		}
	}
	for _, mp := range f.Mappings {
		if mp.Size > 0 {
			try(mp.Offset)
		}
	}
	return out
}
