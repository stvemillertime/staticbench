// Package rustmeta labels a Rust binary's functions with their crates.
// A
// stripped Rust binary has no symbols, but every panic site carries a
// core::panic::Location, a (file, line, column) record in read-only data
// whose file is the source path: /rustc/<commit>/library/core/src/…,
// ~/.cargo/registry/src/<index>/tokio-1.45.0/src/…, or the crate's own
// src/main.rs. The path names the crate, and the functions whose code
// loads the Location (lea rdx, [rip+loc] before a panic call) belong to
// it, or inline it.
//
// Two sources, best first:
//
//   - Mangled symbols (legacy _ZN…17h<hash>E and v0 _R…), when the binary
//     still has them: the path's first segment is the crate.
//   - Panic locations: Locations are found by shape (a pointer to a path
//     ending in .rs, its length, a plausible line and column), and the
//     xref index says which functions reference each. A function that
//     references a crate of its own and the standard library takes its
//     own (std code inlines everywhere), else the majority.
//
// Layout, checked on rustc 1.99 (Mach-O arm64): ptr, len, line u32, col
// u32, so 24 bytes on 64-bit and 16 on 32-bit; newer rustc writes the
// path NUL-terminated, older ones pack it. A pointer is read from the
// file; when it is 0 in an ELF the RELA R_*_RELATIVE addend for that slot
// gives it (a PIE), and in a Mach-O a chained-fixup rebase is decoded
// (the target in the low 36 bits, as a VA or an offset from the image
// base).
//
// Like the rest of the code model, nothing here trusts the file: every
// read is bounds-checked and every walk has a work cap.
package rustmeta

import (
	"bytes"
	"encoding/binary"
	"sort"
	"strings"

	"staticbench/internal/addr"
	"staticbench/internal/code"
	"staticbench/internal/code/xref"
	"staticbench/internal/format"
	"staticbench/internal/parsers/obj"
)

// Work caps.
const (
	maxScan      = 64 << 20 // bytes of data walked for Locations
	maxLocations = 1 << 18
	maxRelocs    = 1 << 20
	maxPath      = 1024
)

// Location is one panic location found in data.
type Location struct {
	VA        uint64
	Path      string
	Line, Col uint32
	Crate     string
	PathVA    uint64
	Relocated bool // the path pointer came from a relocation or fixup, not the file
}

// Result is what Label found.
type Result struct {
	Info *code.RustInfo
	// Crates maps a function's start to its crate.
	Crates    map[uint64]string
	Locations []Location // sorted by VA
	Capped    []string
}

// IsRust reports whether f looks like a Rust binary: a /rustc/<commit>/
// path, a cargo registry path, or a Rust-mangled symbol.
func IsRust(data []byte, f *obj.File) bool {
	if bytes.Contains(data, []byte("/rustc/")) || bytes.Contains(data, []byte("\\rustc\\")) ||
		bytes.Contains(data, []byte(".cargo/registry/")) || bytes.Contains(data, []byte(".cargo\\registry\\")) {
		return true
	}
	if f != nil {
		for _, s := range f.Symbols {
			if SymbolCrate(s.Name) != "" {
				return true
			}
		}
	}
	return false
}

// Commit is the rustc commit hash a /rustc/<hash>/ path names, or "".
func Commit(data []byte) string {
	for _, sep := range []string{"/rustc/", "\\rustc\\"} {
		rest := data
		for range 64 {
			i := bytes.Index(rest, []byte(sep))
			if i < 0 {
				break
			}
			rest = rest[i+len(sep):]
			if len(rest) >= 40 && isHex(rest[:40]) && (len(rest) == 40 || rest[40] == sep[len(sep)-1]) {
				return string(rest[:40])
			}
		}
	}
	return ""
}

func isHex(b []byte) bool {
	for _, c := range b {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

// Label finds f's Rust crates: symbols first, then panic locations
// referenced through x. It returns nil when f is not Rust. m and x may be
// nil (no function map, no xrefs: only Locations and the commit).
func Label(data []byte, f *obj.File, m *code.Model, x *xref.Index) *Result {
	if f == nil || !IsRust(data, f) {
		return nil
	}
	r := &Result{Info: &code.RustInfo{Commit: Commit(data), Crates: map[string]int{}}, Crates: map[uint64]string{}}
	if m != nil {
		for _, fn := range m.Funcs {
			if c := SymbolCrate(fn.Name); c != "" {
				r.Crates[fn.Start] = c
				r.Info.FromSymbols++
			}
		}
	}
	s := newScanner(data, f)
	r.Locations = s.locations()
	r.Capped = s.capped
	if m != nil && x != nil && len(r.Locations) > 0 {
		r.fromPanics(m, x)
	}
	for _, c := range r.Crates {
		r.Info.Crates[c]++
	}
	return r
}

// fromPanics labels each function that references Locations and has no
// crate from a symbol.
func (r *Result) fromPanics(m *code.Model, x *xref.Index) {
	byVA := make(map[uint64]string, len(r.Locations))
	for _, l := range r.Locations {
		byVA[l.VA] = l.Crate
	}
	votes := map[uint64]map[string]int{}
	for _, l := range r.Locations {
		for _, ref := range x.To(l.VA, l.VA+1) {
			if !ref.InCode {
				continue
			}
			fn, ok := m.FuncAt(ref.From)
			if !ok {
				continue
			}
			if votes[fn.Start] == nil {
				votes[fn.Start] = map[string]int{}
			}
			votes[fn.Start][l.Crate]++
		}
	}
	for start, v := range votes {
		if _, ok := r.Crates[start]; ok {
			continue
		}
		if c := pick(v); c != "" {
			r.Crates[start] = c
			r.Info.FromPanics++
		}
	}
}

// std are the standard library crates: they inline into every crate, so
// they lose to any other crate a function references.
var std = map[string]bool{"core": true, "alloc": true, "std": true, "proc_macro": true, "test": true}

// pick is the crate a function's Location votes name: the majority of the
// non-standard crates when there are any, else of the standard ones; ties
// go to the name that sorts first, so the result does not depend on map
// order.
func pick(v map[string]int) string {
	best, bestN, bestStd := "", 0, true
	names := make([]string, 0, len(v))
	for c := range v {
		names = append(names, c)
	}
	sort.Strings(names)
	for _, c := range names {
		n, isStd := v[c], std[c]
		switch {
		case best == "",
			bestStd && !isStd,
			bestStd == isStd && n > bestN:
			best, bestN, bestStd = c, n, isStd
		}
	}
	return best
}

// PathCrate is the crate a Rust source path belongs to, or "" when the
// path does not look like one:
//
//	/rustc/<commit>/library/core/src/…            core
//	…/.cargo/registry/src/<index>/tokio-1.45.0/…  tokio
//	…/.cargo/git/checkouts/foo-bar-1a2b3c/…       foo_bar
//	…/vendor/serde_json/…                         serde_json
//	/home/dev/sbhello/src/main.rs                 sbhello
//	src/main.rs, main.rs                          local
//
// Hyphens become underscores, as in the crate's identifier.
func PathCrate(path string) string {
	p := strings.ReplaceAll(path, "\\", "/")
	if !strings.HasSuffix(p, ".rs") {
		return ""
	}
	seg := strings.Split(p, "/")
	for i, s := range seg {
		switch {
		case s == "library" && i+2 < len(seg) && i >= 2 && seg[i-2] == "rustc":
			return ident(seg[i+1])
		case s == "registry" && i+3 < len(seg) && i > 0 && seg[i-1] == ".cargo" && seg[i+1] == "src":
			return ident(stripVersion(seg[i+3]))
		case s == "checkouts" && i+1 < len(seg) && i >= 2 && seg[i-1] == "git" && seg[i-2] == ".cargo":
			return ident(stripHash(seg[i+1]))
		case s == "vendor" && i+2 < len(seg):
			return ident(stripVersion(seg[i+1]))
		}
	}
	// The crate's own sources: the directory above src/.
	for i := len(seg) - 2; i >= 0; i-- {
		if seg[i] == "src" {
			if i == 0 || seg[i-1] == "" || seg[i-1] == "." {
				return "local"
			}
			return ident(seg[i-1])
		}
	}
	// A relative path is the crate rustc was building (rustc main.rs
	// writes "main.rs"); an absolute one outside src/ says nothing.
	if !strings.HasPrefix(p, "/") && !(len(p) > 2 && p[1] == ':') {
		return "local"
	}
	return ""
}

// Dependency reports whether path is a dependency's source rather than
// the crate being built: the standard library under /rustc/<commit>/, a
// cargo registry or git checkout, or a vendor directory (the detectors hide
// those functions as library code).
func Dependency(path string) bool {
	p := strings.ReplaceAll(path, "\\", "/")
	return strings.Contains(p, "/rustc/") || strings.Contains(p, ".cargo/registry/") ||
		strings.Contains(p, ".cargo/git/checkouts/") || strings.Contains(p, "/vendor/") || strings.HasPrefix(p, "vendor/")
}

// Deps are the crates r's Locations show as dependencies (Dependency);
// a crate that also has a non-dependency path is the one being built.
func (r *Result) Deps() map[string]bool {
	if r == nil {
		return nil
	}
	out := map[string]bool{}
	own := map[string]bool{}
	for _, l := range r.Locations {
		if l.Crate == "" {
			continue
		}
		if Dependency(l.Path) {
			out[l.Crate] = true
		} else {
			own[l.Crate] = true
		}
	}
	for c := range own {
		delete(out, c)
	}
	return out
}

// stripVersion drops a -<semver> suffix: tokio-1.45.0 → tokio.
func stripVersion(s string) string {
	for i := len(s) - 1; i > 0; i-- {
		if s[i] == '-' && i+1 < len(s) && s[i+1] >= '0' && s[i+1] <= '9' {
			return s[:i]
		}
	}
	return s
}

// stripHash drops a -<hex> suffix: foo-bar-1a2b3c4 → foo-bar.
func stripHash(s string) string {
	if i := strings.LastIndexByte(s, '-'); i > 0 && isHex([]byte(s[i+1:])) && len(s)-i > 4 {
		return s[:i]
	}
	return s
}

func ident(s string) string {
	s = strings.ReplaceAll(s, "-", "_")
	if s == "" || len(s) > 64 {
		return ""
	}
	for _, c := range s {
		if !(c == '_' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9') {
			return ""
		}
	}
	return s
}

// SymbolCrate is the crate a Rust-mangled symbol names, or "": legacy
// _ZN<len><crate>…17h<16 hex>E (the hash suffix is what tells it from a
// C++ name), or v0 _R… whose innermost path is a crate root
// C[s<disambiguator>_]<len><crate>. Mach-O's extra leading underscore is
// allowed (__ZN, __R).
func SymbolCrate(name string) string {
	n := strings.TrimPrefix(name, "_")
	if strings.HasPrefix(n, "_ZN") || strings.HasPrefix(n, "_R") {
		n = n[1:] // Mach-O: __ZN, __R
	}
	switch {
	case strings.HasPrefix(n, "ZN") && legacyHash(n):
		c := lenIdent(n[2:])
		return ident(c)
	case strings.HasPrefix(n, "R") && len(n) > 2:
		return v0Crate(n[1:])
	}
	return ""
}

// legacyHash reports whether a legacy name ends in 17h<16 hex>E.
func legacyHash(n string) bool {
	if i := strings.Index(n, ".llvm."); i > 0 {
		n = n[:i]
	}
	if len(n) < 20 || n[len(n)-1] != 'E' {
		return false
	}
	h := n[len(n)-20 : len(n)-1]
	return strings.HasPrefix(h, "17h") && isHex([]byte(h[3:]))
}

// lenIdent reads <decimal length><ident>.
func lenIdent(s string) string {
	i := 0
	for i < len(s) && i < 4 && s[i] >= '0' && s[i] <= '9' {
		i++
	}
	if i == 0 {
		return ""
	}
	n := 0
	for _, c := range s[:i] {
		n = n*10 + int(c-'0')
	}
	if n == 0 || i+n > len(s) {
		return ""
	}
	return s[i : i+n]
}

// v0Crate walks a v0 path (s is the symbol after _R) to its crate root:
// through nested paths (N<ns>), generic instantiations (I), inherent and
// trait impls (M, X: their impl path), qualified paths (Y over a basic
// type) and back references (B<base-62>_, which point earlier into s).
// The crate a generic is defined in wins over the one instantiating it,
// so drop glue for a Vec<String> in main is core's.
func v0Crate(s string) string {
	i := 0
	for i < len(s) && s[i] >= '0' && s[i] <= '9' { // an encoding version
		i++
	}
	for k := 0; k < 128 && i < len(s); k++ {
		switch s[i] {
		case 'N':
			i += 2
		case 'I':
			i++
		case 'M', 'X':
			i = skipDisambiguator(s, i+1)
		case 'Y':
			i++
			if i < len(s) && s[i] >= 'a' && s[i] <= 'z' {
				i++ // a basic type; the trait path follows
			}
		case 'B':
			j, _, ok := base62(s, i+1)
			if !ok || j >= uint64(i) { //nolint:gosec // i >= 0
				return ""
			}
			i = int(j) //nolint:gosec // j < i
		case 'C':
			i = skipDisambiguator(s, i+1)
			if i < len(s) && s[i] == 'u' {
				i++ // punycode; an ident with non-ASCII is rejected by ident
			}
			if i > len(s) {
				return ""
			}
			// A v0 identifier may have a "_" between its length and its
			// bytes (needed when it starts with a digit or "_").
			j := i
			for j < len(s) && j < i+4 && s[j] >= '0' && s[j] <= '9' {
				j++
			}
			if j < len(s) && s[j] == '_' && j > i {
				s = s[:j] + s[j+1:]
			}
			c := lenIdent(s[i:])
			return ident(c)
		default:
			return ""
		}
	}
	return ""
}

// skipDisambiguator skips s<base-62>_ at i.
func skipDisambiguator(s string, i int) int {
	if i < len(s) && s[i] == 's' {
		if _, end, ok := base62(s, i+1); ok {
			return end
		}
		return len(s) + 1
	}
	return i
}

// base62 reads a v0 base-62 number at i ("_" is 0, else digits then "_"
// is value+1) and returns it and the index after the "_". Disambiguators
// are 64-bit hashes (11 digits), so the value saturates rather than
// wrapping; a back reference that large points nowhere.
func base62(s string, i int) (n uint64, end int, ok bool) {
	if i < len(s) && s[i] == '_' {
		return 0, i + 1, true
	}
	var v uint64
	for j := i; j < len(s) && j < i+16; j++ {
		c := s[j]
		var d uint64
		switch {
		case c >= '0' && c <= '9':
			d = uint64(c - '0')
		case c >= 'a' && c <= 'z':
			d = uint64(c-'a') + 10
		case c >= 'A' && c <= 'Z':
			d = uint64(c-'A') + 36
		case c == '_':
			return v + 1, j + 1, true
		default:
			return 0, 0, false
		}
		if v > (1<<63)/62 {
			v = 1 << 63
		} else {
			v = v*62 + d
		}
	}
	return 0, 0, false
}

// scanner finds Locations in f's data.
type scanner struct {
	data   []byte
	f      *obj.File
	sp     *addr.Space
	order  binary.ByteOrder
	ptr    int
	rela   []relative // sorted by At
	base   uint64     // Mach-O: the image base chained-fixup offsets are from
	capped []string
}

type relative struct{ at, val uint64 }

func newScanner(data []byte, f *obj.File) *scanner {
	s := &scanner{data: data, f: f, sp: f.Space(), order: binary.LittleEndian, ptr: 8}
	if f.Endian == "be" {
		s.order = binary.BigEndian
	}
	if f.Bits == 32 {
		s.ptr = 4
	}
	if f.Format == format.ELF {
		s.relocs()
	}
	if f.Format == format.MachO {
		s.base = ^uint64(0)
		for _, m := range f.Mappings {
			if m.Size > 0 && m.Addr < s.base {
				s.base = m.Addr
			}
		}
		if s.base == ^uint64(0) {
			s.base = 0
		}
	}
	return s
}

func (s *scanner) capOnce(t string) {
	for _, c := range s.capped {
		if c == t {
			return
		}
	}
	s.capped = append(s.capped, t)
}

// ELF relocation types whose addend is the slot's value (B + A).
var relativeType = map[string]uint32{"x86_64": 8, "arm64": 1027, "riscv64": 3, "ppc64": 22, "s390x": 12}

// relocs reads the RELA R_*_RELATIVE entries of a 64-bit ELF: in a PIE
// the pointer slots hold 0 in the file and the addend holds the pointer.
// REL and RELR slots already hold their addend in the file.
func (s *scanner) relocs() {
	typ, ok := relativeType[s.f.Arch]
	if !ok || s.f.Bits != 64 {
		return
	}
	for _, sec := range s.f.Sections {
		if sec.Type != 4 || sec.Size <= 0 || sec.Offset < 0 || sec.Offset+sec.Size > int64(len(s.data)) { // SHT_RELA
			continue
		}
		b := s.data[sec.Offset : sec.Offset+sec.Size]
		for i := 0; i+24 <= len(b); i += 24 {
			if len(s.rela) >= maxRelocs {
				s.capOnce("relocations")
				break
			}
			if uint32(s.order.Uint64(b[i+8:])) == typ { //nolint:gosec // ELF64_R_TYPE is the low 32 bits
				s.rela = append(s.rela, relative{s.order.Uint64(b[i:]), s.order.Uint64(b[i+16:])})
			}
		}
	}
	sort.Slice(s.rela, func(i, j int) bool { return s.rela[i].at < s.rela[j].at })
}

func (s *scanner) relocated(va uint64) (uint64, bool) {
	i := sort.Search(len(s.rela), func(i int) bool { return s.rela[i].at >= va })
	if i < len(s.rela) && s.rela[i].at == va {
		return s.rela[i].val, true
	}
	return 0, false
}

func (s *scanner) word(b []byte) uint64 {
	if s.ptr == 4 {
		return uint64(s.order.Uint32(b))
	}
	return s.order.Uint64(b)
}

// pointer resolves the pointer stored at va (raw is its file value).
func (s *scanner) pointer(va, raw uint64) (uint64, bool, bool) {
	if raw != 0 {
		if _, ok := s.sp.VAToOffset(raw); ok {
			return raw, false, true
		}
		if s.f.Format == format.MachO && raw>>63 == 0 {
			t := raw & (1<<36 - 1)
			if _, ok := s.sp.VAToOffset(t); ok {
				return t, true, true
			}
			if _, ok := s.sp.VAToOffset(s.base + t); ok {
				return s.base + t, true, true
			}
		}
		return 0, false, false
	}
	if v, ok := s.relocated(va); ok {
		return v, true, true
	}
	return 0, false, false
}

// locations walks the file bytes of every non-executable section (every
// mapping when there are no section headers) for Location records.
func (s *scanner) locations() []Location {
	type rng struct {
		off, size int64
	}
	var rs []rng
	for _, sec := range s.f.Sections {
		if sec.Size > 0 && sec.Addr != 0 && !s.isExec(sec) {
			rs = append(rs, rng{sec.Offset, sec.Size})
		}
	}
	if len(s.f.Sections) == 0 {
		for _, m := range s.f.Mappings {
			rs = append(rs, rng{m.Offset, m.Size})
		}
	}
	var out []Location
	type pathKey struct{ va, n uint64 }
	paths := map[pathKey]string{} // path → crate, so a path read once is not re-read
	walked := int64(0)
	recSize := 2*s.ptr + 8
	for _, r := range rs {
		lo, hi := max(r.off, 0), min(r.off+r.size, int64(len(s.data)))
		if hi-lo < int64(recSize) {
			continue
		}
		if walked += hi - lo; walked > maxScan {
			s.capOnce("rust locations scan")
			break
		}
		va0, ok := s.sp.OffsetToVA(lo)
		if !ok {
			continue
		}
		// Align to the pointer size by VA.
		start := lo + int64((uint64(s.ptr)-va0%uint64(s.ptr))%uint64(s.ptr)) //nolint:gosec // small
		for off := start; off+int64(recSize) <= hi; off += int64(s.ptr) {
			b := s.data[off : off+int64(recSize)]
			n := s.word(b[s.ptr:])
			if n < 4 || n > maxPath {
				continue
			}
			line, col := s.order.Uint32(b[2*s.ptr:]), s.order.Uint32(b[2*s.ptr+4:])
			if line == 0 || line > 1<<22 || col == 0 || col > 1<<16 {
				continue
			}
			va := va0 + uint64(off-lo) //nolint:gosec // off >= lo
			p, rel, ok := s.pointer(va, s.word(b))
			if !ok {
				continue
			}
			key := pathKey{p, n}
			crate, seen := paths[key]
			var path string
			if !seen {
				path = s.pathAt(p, n)
				crate = PathCrate(path)
				paths[key] = crate
			}
			if crate == "" {
				continue
			}
			if path == "" {
				path = s.pathAt(p, n)
			}
			if len(out) >= maxLocations {
				s.capOnce("rust locations")
				return out
			}
			out = append(out, Location{VA: va, Path: path, Line: line, Col: col, Crate: crate, PathVA: p, Relocated: rel})
			off += int64(recSize - s.ptr) // the loop adds the last word
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].VA < out[j].VA })
	return out
}

func (s *scanner) isExec(sec obj.Section) bool {
	switch s.f.Format {
	case format.PE:
		return sec.Flags&(0x20|0x20000000) != 0
	case format.ELF:
		return sec.Flags&0x4 != 0
	case format.MachO:
		return sec.Flags&(0x80000000|0x400) != 0
	}
	return false
}

// pathAt is the n-byte path at va, or "" when it is not printable text.
func (s *scanner) pathAt(va, n uint64) string {
	off, ok := s.sp.VAToOffset(va)
	if !ok || off < 0 || off+int64(n) > int64(len(s.data)) { //nolint:gosec // n <= maxPath
		return ""
	}
	b := s.data[off : off+int64(n)] //nolint:gosec // n <= maxPath
	for _, c := range b {
		if c < 0x20 || c >= 0x7f {
			return ""
		}
	}
	return string(b)
}
