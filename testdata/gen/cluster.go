package gen

import (
	"encoding/binary"
	"fmt"
)

// ClusterInfo is Cluster's fixture for the commonality finder:
// a group of malware builds that share a string, a
// function and a Rich header, a second group that shares one technique
// with it, and goodware that shares the runtime code and two strings
// with all of them. Every file is inert: the code is only decoded,
// never run.
type ClusterInfo struct {
	Members [][]byte // the group's builds
	Other   [][]byte // a second group's builds: only the technique in common
	// Line2 are three more builds of the group from another build line:
	// every string and the planted function, and another import table,
	// so another imphash.
	Line2 [][]byte
	Good  [][]byte // goodware: the runtime code and the Good* strings

	// What every member has and no other file does.
	String  string // ASCII
	Wide    string // UTF-16LE
	Partial string // ASCII, in all but the last member
	// Code is the planted function as member 0 holds it. Its operands
	// (five immediates, a RIP-relative displacement and a call target)
	// differ in every member, so only a masked pattern matches them all.
	// CodeAt is where the function starts in each member.
	Code   []byte
	CodeAt []int64

	// What members and Other share.
	TechString string
	TechCode   []byte

	// What every file has, goodware included: GoodChaff is the string a
	// chaff filter built from Good knows; GoodString and Runtime are
	// what only a scan of the goodware finds.
	GoodChaff  string
	GoodString string
	Runtime    []byte
}

// clusterRich is the group's Rich header; the other files have another
// or none.
var clusterRich = []RichTool{{ID: 0x0109, Build: 33140, Count: 7}, {ID: 0x0105, Build: 33140, Count: 21}, {ID: 0x0102, Build: 33140, Count: 3}}

// plantedFunc is the group's shared function with its operands set from
// v: five immediates, a RIP-relative displacement and a call target
// that differ in every build, between opcodes that do not.
func plantedFunc(v uint32) []byte {
	le := binary.LittleEndian
	u32 := func(x uint32) []byte { var b [4]byte; le.PutUint32(b[:], x); return b[:] }
	code := []byte{0x55, 0x48, 0x89, 0xe5, 0x48, 0x83, 0xec, 0x40} // push rbp; mov rbp, rsp; sub rsp, 0x40
	code = append(code, 0xb8)                                      // mov eax, imm32
	code = append(code, u32(0x1000+v*0x101)...)
	code = append(code, 0x48, 0x8d, 0x0d) // lea rcx, [rip+disp32]
	code = append(code, u32(0x2000+v*0x333)...)
	code = append(code, 0x41, 0xb8) // mov r8d, imm32
	code = append(code, u32(0xc0de0000+v)...)
	// Arithmetic with a per-build constant every few instructions, so
	// no window of 24 bytes is free of an operand.
	code = append(code, 0x48, 0x31, 0xc8) // xor rax, rcx
	code = append(code, 0x48, 0x05)       // add rax, imm32
	code = append(code, u32(0x5bd1e995+v*0x10001)...)
	code = append(code, 0x4c, 0x31, 0xc0, 0x48, 0x0f, 0xaf, 0xc1) // xor rax, r8; imul rax, rcx
	code = append(code, 0x48, 0x2d)                               // sub rax, imm32
	code = append(code, u32(0x27d4eb2f+v*0x20003)...)
	code = append(code, 0x49, 0x89, 0xc1, 0x48, 0xf7, 0xd0) // mov r9, rax; not rax
	code = append(code, 0x48, 0x35)                         // xor rax, imm32
	code = append(code, u32(0x165667b1+v*0x30005)...)
	code = append(code, 0x4c, 0x01, 0xc8, 0x48, 0x0f, 0xc8, 0x49, 0x31, 0xc2) // add rax, r9; bswap rax; xor r10, rax
	code = append(code, 0xe8)                                                 // call rel32
	code = append(code, u32(0xffff8000+v*0x40)...)
	code = append(code, 0x85, 0xc0, 0x75, 0x05)             // test eax, eax; jne +5
	code = append(code, 0x48, 0x89, 0xec, 0x5d, 0xc3, 0xcc) // mov rsp, rbp; pop rbp; ret; int3
	for len(code)%16 != 0 {
		code = append(code, 0xcc)
	}
	return code
}

// techFunc is the technique both groups share: a key-schedule loop,
// byte for byte the same in each.
func techFunc() []byte {
	b := []byte{
		0x53,             // push rbx
		0x48, 0x31, 0xdb, // xor rbx, rbx
		0x41, 0x0f, 0xb6, 0x04, 0x1a, // movzx eax, byte [r10+rbx]
		0x41, 0x02, 0x04, 0x19, // add al, [r9+rbx]
		0x40, 0x00, 0xc6, // add sil, al
		0x40, 0x0f, 0xb6, 0xf6, // movzx esi, sil
		0x41, 0x8a, 0x0c, 0x32, // mov cl, [r10+rsi]
		0x41, 0x88, 0x0c, 0x1a, // mov [r10+rbx], cl
		0x41, 0x88, 0x04, 0x32, // mov [r10+rsi], al
		0x48, 0xff, 0xc3, // inc rbx
		0x5b, 0xc3, // pop rbx; ret
	}
	for len(b)%16 != 0 {
		b = append(b, 0xcc)
	}
	return b
}

// Cluster builds the fixture: n builds of the group (at least 2), two of
// the second group and three goodware files. Each file carries about
// code bytes of its own generated code and data bytes of its own data, so
// size sets what a run has to read (the tests pass a few KiB, the budget
// benchmark a megabyte of each).
func Cluster(n, code, data int, seed uint64) ClusterInfo {
	c := ClusterInfo{
		String:     `Global\{4F1C-77A2}-sbdrift-mutex`,
		Wide:       `\\.\pipe\sbdrift_ctl_77a2`,
		Partial:    "sbdrift: beacon interval %u jitter %u",
		TechString: "sbksa: schedule %d rounds over %s",
		GoodChaff:  "This program requires a newer version of the runtime.",
		GoodString: "sbruntime: unhandled exception in worker %d",
		Runtime:    CodeX64(1024, 0x7717),
		TechCode:   techFunc(),
	}
	text := func(own uint64, parts ...[]byte) []byte {
		// The file's own code first, of a length that differs from file
		// to file, so what is shared sits at a different offset in each.
		t := CodeX64(code+16*int(own%29), seed<<8|own)
		for len(t)%16 != 0 {
			t = append(t, 0xcc)
		}
		for _, p := range parts {
			t = append(t, p...)
		}
		return t
	}
	strs := func(own uint64, ascii, wide []string) []byte {
		for i := range 6 {
			ascii = append(ascii, fmt.Sprintf("own-%04x-%d: %x", own, i, Random(8, seed<<8|own+uint64(i)<<32)))
		}
		return Strings(ascii, wide).Data
	}
	for i := range n {
		own := uint64(i + 1)
		fn := plantedFunc(uint32(i)) //nolint:gosec // a small index
		if i == 0 {
			c.Code = fn
		}
		ascii := []string{c.String, c.TechString, c.GoodChaff, c.GoodString}
		if i < n-1 || n < 3 {
			ascii = append(ascii, c.Partial)
		}
		var lay Layout
		t := text(own, fn, c.TechCode, c.Runtime)
		b := PE(PE64, Section(".text", t), Section(".rdata", strs(own, ascii, []string{c.Wide})),
			Section(".data", Random(data, seed<<8|own)), Rich(clusterRich...), Imports("kernel32.dll", "CreateMutexW", "CreateNamedPipeW", "Sleep"), Record(&lay))
		c.Members = append(c.Members, b)
		at := int64(-1)
		for _, s := range lay.Sections {
			if s.Name == ".text" {
				at = s.Offset + int64(len(t)-len(fn)-len(c.TechCode)-len(c.Runtime))
			}
		}
		c.CodeAt = append(c.CodeAt, at)
	}
	for i := range 3 {
		own := uint64(50 + i)
		t := text(own, plantedFunc(uint32(own)), c.TechCode, c.Runtime) //nolint:gosec // a small index
		c.Line2 = append(c.Line2, PE(PE64, Section(".text", t),
			Section(".rdata", strs(own, []string{c.String, c.TechString, c.GoodChaff, c.GoodString, c.Partial}, []string{c.Wide})),
			Section(".data", Random(data, seed<<8|own)), Rich(clusterRich...), Imports("advapi32.dll", "RegOpenKeyExW", "RegSetValueExW")))
	}
	for i := range 2 {
		own := uint64(100 + i)
		c.Other = append(c.Other, PE(PE64, Section(".text", text(own, c.TechCode, c.Runtime)),
			Section(".rdata", strs(own, []string{c.TechString, c.GoodChaff, c.GoodString}, nil)),
			Section(".data", Random(data, seed<<8|own)), Imports("ws2_32.dll", "connect", "send", "recv")))
	}
	for i := range 3 {
		own := uint64(200 + i)
		c.Good = append(c.Good, PE(PE64, Section(".text", text(own, c.Runtime)),
			Section(".rdata", strs(own, []string{c.GoodChaff, c.GoodString}, nil)),
			Section(".data", Random(data, seed<<8|own)), Imports("user32.dll", "MessageBoxW")))
	}
	return c
}
