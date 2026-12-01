// Package boiler identifies boilerplate functions: the
// Go runtime and standard library by their pclntab names, Rust's
// standard crates (and other crates) by the crate labels rustmeta
// puts on functions, C runtime entry stubs by name and, in stripped
// files, by the byte shape of the MSVC and glibc entry stubs, and the
// statically linked library ranges those form. The views collapse what
// it finds, so the functions left are the sample's own. There is no
// signature database: the names come from the file, and the stub shapes
// are a handful of byte patterns.
//
// Classify is pure and cheap: string tests on names, and a few byte
// compares at the entry point and its call targets. The caller runs it
// under buffer.Guard in a bus job.
package boiler

import (
	"cmp"
	"encoding/binary"
	"fmt"
	"slices"
	"strings"

	"staticbench/internal/code"
	"staticbench/internal/parsers/obj"
)

// Group is a kind of boilerplate.
type Group uint8

const (
	None      Group = iota
	GoRuntime       // the Go runtime and standard library
	GoLib           // third-party Go packages (a module path with a dot)
	RustStd         // core, alloc, std and the crates std links in
	RustLib         // other Rust crates (not the local crate)
	CRT             // C runtime start-up and security-check stubs
	numGroups
)

var groupNames = [numGroups]string{"", "Go runtime", "Go libraries", "Rust std", "Rust crates", "C runtime"}

func (g Group) String() string {
	if g < numGroups {
		return groupNames[g]
	}
	return fmt.Sprintf("group(%d)", uint8(g))
}

// Groups lists the groups in display order.
func Groups() []Group { return []Group{GoRuntime, GoLib, RustStd, RustLib, CRT} }

// GroupInfo is one group's extent.
type GroupInfo struct {
	Group Group
	Funcs int
	Bytes uint64
	// Ranges are the address runs of consecutive functions in the group:
	// the statically linked library's extent.
	Ranges []code.Chunk
}

// Result says which functions are boilerplate.
type Result struct {
	groups map[uint64]Group // function start -> group
	Info   []GroupInfo      // in Groups() order, only the groups present
	// Stubs counts functions recognised by an entry-stub shape rather
	// than a name.
	Stubs int
}

// Of is the group of the function starting at start.
func (r *Result) Of(start uint64) Group {
	if r == nil {
		return None
	}
	return r.groups[start]
}

// Len is how many functions are boilerplate.
func (r *Result) Len() int {
	if r == nil {
		return 0
	}
	return len(r.groups)
}

// Summary is "1,402 boilerplate functions (Go runtime 1,390, C runtime 12)".
func (r *Result) Summary() string {
	if r.Len() == 0 {
		return "no boilerplate"
	}
	var parts []string
	for _, g := range r.Info {
		parts = append(parts, fmt.Sprintf("%s %d", g.Group, g.Funcs))
	}
	return fmt.Sprintf("%d boilerplate functions (%s)", r.Len(), strings.Join(parts, ", "))
}

// Classify sorts m's functions (and seeds named as CRT stubs) into
// groups. data and f are read only for the entry-stub shapes. deps names
// the Rust crates whose sources are dependencies (rustmeta.Result.Deps):
// a crate that is neither standard nor a dependency is the sample's own.
// Crates from mangled symbols alone are not in it, so with no deps every
// non-standard crate except "local" counts as a library.
func Classify(data []byte, f *obj.File, m *code.Model, deps map[string]bool) *Result {
	r := &Result{groups: map[uint64]Group{}}
	if m == nil {
		return r
	}
	goBin := m.Go != nil
	for _, fn := range m.Funcs {
		if g := ofFunc(fn, goBin, deps); g != None {
			r.groups[fn.Start] = g
		}
	}
	for _, s := range m.Seeds {
		if _, ok := r.groups[s.VA]; !ok && crtName(s.Name) {
			r.groups[s.VA] = CRT
		}
	}
	r.stubs(data, f, m)
	r.fill(m)
	r.info(m)
	return r
}

func ofFunc(fn code.Func, goBin bool, deps map[string]bool) Group {
	if fn.Crate != "" {
		switch {
		case rustStd[fn.Crate]:
			return RustStd
		case fn.Crate == "local":
			return None
		case deps == nil || deps[fn.Crate]:
			return RustLib
		}
		return None
	}
	if fn.Name == "" {
		return None
	}
	if crtName(fn.Name) {
		return CRT
	}
	if goBin {
		return goGroup(fn.Name)
	}
	return None
}

// rustStd are the crates of the Rust standard library and the crates
// std itself links in.
var rustStd = map[string]bool{
	"core": true, "alloc": true, "std": true, "proc_macro": true, "test": true,
	"panic_unwind": true, "panic_abort": true, "compiler_builtins": true, "unwind": true,
	"hashbrown": true, "std_detect": true, "rustc_demangle": true, "adler": true, "adler2": true,
	"miniz_oxide": true, "gimli": true, "addr2line": true, "object": true, "memchr": true,
	"libc": true, "cfg_if": true, "rustc_std_workspace_core": true, "rustc_std_workspace_alloc": true,
	"backtrace": true, "dlmalloc": true, "wasi": true, "windows_targets": true, "r_efi": true,
}

// goGroup is the group of a Go function name: the package path is the
// text up to the first '.' after the last '/'.
func goGroup(name string) Group {
	switch {
	case strings.HasPrefix(name, "type:"), strings.HasPrefix(name, "go:"), strings.HasPrefix(name, "_rt0_"),
		strings.HasPrefix(name, "type.."), strings.HasPrefix(name, "gcWriteBarrier"), strings.HasPrefix(name, "aeshash"):
		return GoRuntime
	}
	pkg := name
	if i := strings.LastIndexByte(pkg, '/'); i >= 0 {
		if j := strings.IndexByte(pkg[i:], '.'); j >= 0 {
			pkg = pkg[:i+j]
		}
	} else if j := strings.IndexByte(pkg, '.'); j >= 0 {
		pkg = pkg[:j]
	} else {
		return None
	}
	first, _, _ := strings.Cut(pkg, "/")
	switch {
	case first == "main" || pkg == "main":
		return None
	case first == "vendor" || first == "internal" || !strings.Contains(first, "."):
		return GoRuntime
	}
	return GoLib
}

// crtNames are C runtime start-up, security-cookie and stack-probe
// functions, by name, as symbols, exports or PLT entries call them.
var crtNames = map[string]bool{
	"mainCRTStartup": true, "wmainCRTStartup": true, "WinMainCRTStartup": true, "wWinMainCRTStartup": true,
	"_DllMainCRTStartup": true, "DllMainCRTStartup": true, "__tmainCRTStartup": true, "_CRT_INIT": true,
	"__security_init_cookie": true, "__security_check_cookie": true, "__report_gsfailure": true,
	"__C_specific_handler": true, "__chkstk": true, "___chkstk_ms": true, "__alloca_probe": true, "_alloca_probe": true,
	"__isa_available_init": true, "pre_c_init": true, "pre_cpp_init": true, "_initterm": true, "_initterm_e": true,
	"_pei386_runtime_relocator": true, "__dyn_tls_init": true, "__dyn_tls_dtor": true, "__main": true,
	"__do_global_ctors": true, "__do_global_dtors": true, "_start": true, "_init": true, "_fini": true,
	"__libc_csu_init": true, "__libc_csu_fini": true, "frame_dummy": true, "register_tm_clones": true,
	"deregister_tm_clones": true, "__do_global_dtors_aux": true, "_dl_relocate_static_pie": true,
	"__stack_chk_fail_local": true, "dyld_stub_binder": true, "__libc_start_main": true,
}

var crtPrefixes = []string{"__scrt_", "__acrt_", "__vcrt_", "_RTC_", "__GSHandlerCheck", "__x86.get_pc_thunk", "__mingw_", "_GLOBAL__sub_I_", "__crt"}

func crtName(n string) bool {
	if n == "" {
		return false
	}
	if crtNames[n] || crtNames[strings.TrimPrefix(n, "_")] {
		return true
	}
	for _, p := range crtPrefixes {
		if strings.HasPrefix(n, p) {
			return true
		}
	}
	return false
}

// stub is an entry-point byte shape: fixed bytes, with -1 for any byte,
// and the offsets of rel32 call targets that are CRT too.
type stub struct {
	name  string
	arch  string
	shape []int
	calls []int // offsets of the E8 bytes whose targets are CRT functions
}

var stubs = []stub{
	// MSVC x64 mainCRTStartup: sub rsp, 28h; call __security_init_cookie;
	// add rsp, 28h; jmp __scrt_common_main_seh.
	{"MSVC x64 entry", "x86_64", []int{0x48, 0x83, 0xec, 0x28, 0xe8, -1, -1, -1, -1, 0x48, 0x83, 0xc4, 0x28, 0xe9}, []int{4}},
	// MSVC x86 mainCRTStartup: call __security_init_cookie; jmp __tmainCRTStartup.
	{"MSVC x86 entry", "x86", []int{0xe8, -1, -1, -1, -1, 0xe9}, []int{0}},
	// MSVC x64 _DllMainCRTStartup's prologue.
	{"MSVC x64 DLL entry", "x86_64", []int{0x48, 0x89, 0x5c, 0x24, 0x08, 0x48, 0x89, 0x74, 0x24, 0x10, 0x57, 0x48, 0x83, 0xec, 0x20, 0x49, 0x8b, 0xf8, 0x8b, 0xda, 0x48, 0x8b, 0xf1}, nil},
	// glibc x86-64 _start (with and without endbr64).
	{"glibc _start", "x86_64", []int{0x31, 0xed, 0x49, 0x89, 0xd1, 0x5e, 0x48, 0x89, 0xe2, 0x48, 0x83, 0xe4, 0xf0}, nil},
	{"glibc _start", "x86_64", []int{0xf3, 0x0f, 0x1e, 0xfa, 0x31, 0xed, 0x49, 0x89, 0xd1, 0x5e, 0x48, 0x89, 0xe2}, nil},
	// glibc i386 _start.
	{"glibc _start", "x86", []int{0x31, 0xed, 0x5e, 0x89, 0xe1, 0x83, 0xe4, 0xf0}, nil},
	{"glibc _start", "x86", []int{0xf3, 0x0f, 0x1e, 0xfb, 0x31, 0xed, 0x5e, 0x89, 0xe1}, nil},
}

// stubs marks the entry point (and the CRT functions it calls) when its
// bytes have a known stub's shape.
func (r *Result) stubs(data []byte, f *obj.File, m *code.Model) {
	if f == nil || f.EntryOffset < 0 || f.EntryOffset >= int64(len(data)) {
		return
	}
	b := data[f.EntryOffset:]
	for _, s := range stubs {
		if s.arch != f.Arch || !shapeAt(b, s.shape) {
			continue
		}
		start := f.Entry
		if fn, ok := m.FuncAt(f.Entry); ok {
			start = fn.Start
		}
		if r.groups[start] != CRT {
			r.groups[start] = CRT
			r.Stubs++
		}
		for _, c := range s.calls {
			if c+5 > len(b) || b[c] != 0xe8 {
				continue
			}
			to := uint64(int64(f.Entry) + int64(c) + 5 + int64(int32(binary.LittleEndian.Uint32(b[c+1:])))) //nolint:gosec // a rel32 target
			if fn, ok := m.FuncAt(to); ok && fn.Start == to && r.groups[to] == None {
				r.groups[to] = CRT
				r.Stubs++
			} else if _, ok := m.SeedAt(to); ok && r.groups[to] == None {
				r.groups[to] = CRT
				r.Stubs++
			}
		}
		return
	}
}

func shapeAt(b []byte, shape []int) bool {
	if len(b) < len(shape) {
		return false
	}
	for i, v := range shape {
		if v >= 0 && int(b[i]) != v {
			return false
		}
	}
	return true
}

// fill puts a nameless, crate-less function sitting between two
// functions of the same library group into that group: the statically
// linked library's range runs through it.
func (r *Result) fill(m *code.Model) {
	fs := m.Funcs
	for i := 1; i+1 < len(fs); i++ {
		f := fs[i]
		if f.Name != "" || f.Crate != "" || r.groups[f.Start] != None {
			continue
		}
		g, h := r.groups[fs[i-1].Start], r.groups[fs[i+1].Start]
		if g != None && g == h && g != CRT {
			r.groups[f.Start] = g
		}
	}
}

// info builds each group's counts and ranges.
func (r *Result) info(m *code.Model) {
	by := map[Group]*GroupInfo{}
	ends := map[uint64]uint64{}
	for _, f := range m.Funcs {
		ends[f.Start] = f.End
	}
	starts := make([]uint64, 0, len(r.groups))
	for s := range r.groups {
		starts = append(starts, s)
	}
	slices.Sort(starts)
	// Consecutive functions of one group, in map order, form a range.
	idx := map[uint64]int{}
	for i, f := range m.Funcs {
		idx[f.Start] = i
	}
	for _, s := range starts {
		g := r.groups[s]
		gi := by[g]
		if gi == nil {
			gi = &GroupInfo{Group: g}
			by[g] = gi
		}
		gi.Funcs++
		end, ok := ends[s]
		if !ok {
			end = s + 1 // a seed with no range
		}
		gi.Bytes += end - s
		i, inMap := idx[s]
		if n := len(gi.Ranges); n > 0 && inMap && i > 0 && r.groups[m.Funcs[i-1].Start] == g && gi.Ranges[n-1].End >= m.Funcs[i-1].Start {
			gi.Ranges[n-1].End = max(gi.Ranges[n-1].End, end)
			continue
		}
		gi.Ranges = append(gi.Ranges, code.Chunk{Start: s, End: end})
	}
	for _, g := range Groups() {
		if gi := by[g]; gi != nil {
			slices.SortFunc(gi.Ranges, func(a, b code.Chunk) int { return cmp.Compare(a.Start, b.Start) })
			r.Info = append(r.Info, *gi)
		}
	}
}
