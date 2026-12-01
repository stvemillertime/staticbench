package gen

import (
	"encoding/binary"
	"fmt"
)

// RustCommit is the rustc commit the Rust fixtures' library paths name.
const RustCommit = "58cf8f9c35b355199727627d07ae34a4e2846d67"

// RustInfo says where RustELF and RustPE put things, as VAs.
type RustInfo struct {
	Text  uint64
	Funcs []uint64 // function starts, in RustFuncs order
	// Locs are the Location records by name: tokio1, tokio2, core,
	// local, serde.
	Locs map[string]uint64
}

// RustFuncs are the fixtures' functions and the crate each one's panic
// locations name: tokio (two tokio Locations and one core), sbhello (its
// own src/main.rs), core (a core Location only), none (no Location), and
// serde_json (a packed path with no NUL, as rustc before 1.8x wrote it).
var RustFuncs = []string{"tokio", "sbhello", "core", "", "serde_json"}

// rustPaths are the Location file paths.
var rustPaths = map[string]string{
	"tokio1": "/home/dev/.cargo/registry/src/index.crates.io-1949cf8c6b5b557f/tokio-1.45.0/src/runtime/park.rs",
	"tokio2": "/home/dev/.cargo/registry/src/index.crates.io-1949cf8c6b5b557f/tokio-1.45.0/src/sync/mpsc/chan.rs",
	"core":   "/rustc/" + RustCommit + "/library/core/src/panicking.rs",
	"local":  "/home/dev/sbhello/src/main.rs",
	"serde":  "/home/dev/.cargo/registry/src/index.crates.io-1949cf8c6b5b557f/serde_json-1.0.140/src/de.rs",
}

var rustLocOrder = []string{"tokio1", "tokio2", "core", "local", "serde"}

// rustRefs are the Locations each RustFuncs function loads.
var rustRefs = [][]string{{"tokio1", "tokio2", "core"}, {"local"}, {"core"}, nil, {"serde"}}

const rustFuncSize = 0x40

// RustELF builds an inert x86-64 ELF PIE (ET_DYN at 0) like a stripped
// Rust binary: .text functions that lea panic Locations (with .eh_frame
// ranges), the paths in .rodata, the Locations in .data.rel.ro with their
// path pointers 0 in the file and R_X86_64_RELATIVE entries in .rela.dyn
// giving them. Nothing in it runs.
func RustELF(opts ...Option) ([]byte, RustInfo) {
	return rustBin(ELF, true, false, append([]Option{ELF64, DLL}, opts...))
}

// RustELFARM64 is RustELF for AArch64: the functions load the Locations
// with adrp/add pairs and .rela.dyn holds R_AARCH64_RELATIVE.
func RustELFARM64(opts ...Option) ([]byte, RustInfo) {
	return rustBin(ELF, true, true, append([]Option{ELF64, DLL, AArch64}, opts...))
}

// RustPE builds the same as a PE32+ with absolute path pointers in
// .rdata (strings and Locations together) and .pdata ranges.
func RustPE(opts ...Option) ([]byte, RustInfo) {
	return rustBin(PE, false, false, append([]Option{PE64}, opts...))
}

func rustBin(build func(...Option) []byte, elfPIE, arm bool, opts []Option) ([]byte, RustInfo) {
	le := binary.LittleEndian
	// Strings: every path NUL-terminated except serde's, which runs into
	// the next one (a packed &str).
	var strs []byte
	strOff := map[string]int{}
	for _, k := range rustLocOrder {
		strOff[k] = len(strs)
		strs = append(strs, rustPaths[k]...)
		if k != "serde" {
			strs = append(strs, 0)
		}
	}
	strs = append(strs, "trailing text\x00"...)
	strs = append(strs, make([]byte, (8-len(strs)%8)%8)...)
	const locSize = 24
	locs := make([]byte, locSize*len(rustLocOrder))
	text := Code(rustFuncSize*len(RustFuncs), 0x77)
	if arm {
		nops := a64Code{}
		nops.pad(len(text))
		text = nops.b
	}
	var fns []Func
	for i := range RustFuncs {
		fns = append(fns, Func{Off: uint32(i * rustFuncSize), Size: rustFuncSize}) //nolint:gosec // small
	}
	var rela []byte
	if elfPIE {
		rela = make([]byte, 24*len(rustLocOrder))
	}
	secs := func() []Option {
		o := []Option{Section(".text", text), Functions(fns...)}
		if elfPIE {
			return append(o, Section(".rodata", strs), Section(".data.rel.ro", locs), Section(".rela.dyn", rela))
		}
		return append(o, Section(".rdata", append(append([]byte(nil), strs...), locs...)))
	}
	var lay Layout
	first := build(append(append(secs(), opts...), Record(&lay))...)
	base, _ := imageBase(first)
	at := func(name string) uint64 {
		s, ok := lay.Section(name)
		if !ok {
			panic("gen.rustBin: no section " + name)
		}
		return base + s.Addr
	}
	in := RustInfo{Text: at(".text"), Locs: map[string]uint64{}}
	strVA, locVA := uint64(0), uint64(0)
	if elfPIE {
		strVA, locVA = at(".rodata"), at(".data.rel.ro")
	} else {
		strVA = at(".rdata")
		locVA = strVA + uint64(len(strs))
	}
	for i, k := range rustLocOrder {
		l := locs[i*locSize:]
		pathVA := strVA + uint64(strOff[k]) //nolint:gosec // small
		if elfPIE {
			r := rela[i*24:]
			le.PutUint64(r, locVA+uint64(i*locSize)) //nolint:gosec // small
			typ := uint64(8)                         // R_X86_64_RELATIVE, no symbol
			if arm {
				typ = 1027 // R_AARCH64_RELATIVE
			}
			le.PutUint64(r[8:], typ)
			le.PutUint64(r[16:], pathVA)
		} else {
			le.PutUint64(l, pathVA)
		}
		le.PutUint64(l[8:], uint64(len(rustPaths[k])))
		le.PutUint32(l[16:], uint32(10+i))     //nolint:gosec // a line
		le.PutUint32(l[20:], uint32(5+i))      //nolint:gosec // a column
		in.Locs[k] = locVA + uint64(i*locSize) //nolint:gosec // small
	}
	for i, refs := range rustRefs {
		fn := in.Text + uint64(i*rustFuncSize) //nolint:gosec // small
		in.Funcs = append(in.Funcs, fn)
		c := text[i*rustFuncSize:]
		p := 0
		if arm {
			a := a64Code{va: fn}
			for _, k := range refs {
				a.w(a64Adrp(2, a.pc(), in.Locs[k]), a64AddLo(2, 2, in.Locs[k])) // adrp x2 / add x2: &Location
			}
			a.w(a64Ret)
			copy(c, a.b)
			continue
		}
		for _, k := range refs {
			copy(c[p:], []byte{0x48, 0x8d, 0x15})                               // lea rdx, [rip+loc]
			next := fn + uint64(p+7)                                            //nolint:gosec // small
			le.PutUint32(c[p+3:], uint32(int32(int64(in.Locs[k])-int64(next)))) //nolint:gosec // small
			p += 7
		}
		c[p] = 0xc3 // ret
	}
	data := build(append(append(secs(), opts...), Record(&lay))...)
	if len(data) != len(first) {
		panic(fmt.Sprintf("gen.rustBin: layout moved (%d → %d bytes)", len(first), len(data)))
	}
	return data, in
}
