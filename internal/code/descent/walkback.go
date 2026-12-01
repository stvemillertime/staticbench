package descent

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"slices"
	"sort"

	"staticbench/internal/code/funcmap"
)

// The prologue walk-back. With no function map entry for va, the
// start is the nearest candidate below va whose descent reaches va. The
// candidates, nearest first, are the map's seeds (entry point, exports,
// TLS callbacks: they are function starts even when nothing states the
// extent) and byte patterns that open a function on this architecture
// where the byte before is padding, a return, or the section start. The
// walk stops at the end of the function the map has below va, the start
// of va's executable section, or MaxWalkBack.

func (in Input) walkBack(va uint64) (*Result, error) {
	cands, floor := in.candidates(va)
	tried := 0
	for _, c := range cands {
		if tried >= maxTried || in.tk.Now() {
			break
		}
		d := in.heuristic(c)
		d.run(c, nil)
		tried += MaxInsts - d.budget
		if d.reaches(va) {
			note := fmt.Sprintf("heuristic start: walked back %#x to %s", va-c, in.what(c))
			if c == va {
				note = "heuristic start at " + in.what(c)
			}
			return d.result(note), nil
		}
	}
	d := in.heuristic(va)
	d.run(va, nil)
	note := fmt.Sprintf("heuristic: no prologue in %#x bytes below reaches %#x; listing starts there", va-floor, va)
	return d.result(note), nil
}

// what names a candidate start: "a prologue" or the seed it is.
func (in Input) what(c uint64) string {
	if s, ok := in.Model.SeedAt(c); ok {
		if s.Name != "" {
			return fmt.Sprintf("%s (%s)", s.Name, s.Source)
		}
		return s.Source.String() + " seed"
	}
	return "a prologue"
}

func (d *descender) reaches(va uint64) bool {
	for _, ins := range d.insts {
		if s := ins.line.Addr; s <= va && va < s+uint64(ins.line.Len) { //nolint:gosec // Len >= 1
			return true
		}
	}
	return false
}

// candidates are the walk-back starts for va, nearest first, and the
// lowest address the walk considered.
func (in Input) candidates(va uint64) ([]uint64, uint64) {
	off, _ := in.Space.VAToOffset(va)
	e, _ := funcmap.ExecSpan(in.File, off)
	secLo := va - uint64(off-e.Offset) //nolint:gosec // off is inside e
	floor := secLo
	if va-floor > MaxWalkBack {
		floor = va - MaxWalkBack
	}
	if m := in.Model; m != nil {
		// The map's functions below va end where unknown code may begin.
		i := sort.Search(len(m.Funcs), func(i int) bool { return m.Funcs[i].Start > va })
		for j := i - 1; j >= 0 && j >= i-maxNestBack; j-- {
			if f := m.Funcs[j]; f.End <= va && f.End > floor {
				floor = f.End
			}
		}
	}
	var out []uint64
	seen := map[uint64]bool{}
	add := func(c uint64) {
		if !seen[c] && len(out) < maxCandidates {
			seen[c] = true
			out = append(out, c)
		}
	}
	// Seeds at or below va, nearest first.
	var seeds []uint64
	if m := in.Model; m != nil {
		i := sort.Search(len(m.Seeds), func(i int) bool { return m.Seeds[i].VA > va })
		for j := i - 1; j >= 0 && m.Seeds[j].VA >= floor && len(seeds) < maxCandidates; j-- {
			if !m.Seeds[j].NotExec {
				seeds = append(seeds, m.Seeds[j].VA)
			}
		}
	}
	// Prologues, nearest first, merged with the seeds by distance.
	pro := in.prologues(va, floor, secLo)
	for len(seeds) > 0 || len(pro) > 0 {
		switch {
		case len(pro) == 0 || (len(seeds) > 0 && seeds[0] >= pro[0]):
			add(seeds[0])
			seeds = seeds[1:]
		default:
			add(pro[0])
			pro = pro[1:]
		}
	}
	return out, floor
}

const maxNestBack = 64

// prologues scans down from va to floor for prologue patterns; secLo is
// the section start (a prologue there needs no padding before it).
func (in Input) prologues(va, floor, secLo uint64) []uint64 {
	if va < floor {
		return nil
	}
	lo, ok := in.Space.VAToOffset(floor)
	if !ok {
		return nil
	}
	hiOff, _ := in.Space.VAToOffset(va)
	hiOff = min(hiOff+16, int64(len(in.Data)))
	if lo < 0 || lo >= hiOff {
		return nil
	}
	win := in.Data[lo:hiOff] // read under the caller's buffer.Guard
	base := floor
	step := in.Dec.Step()
	var out []uint64
	for p := int(va - floor); p >= 0 && len(out) < maxCandidates; p-- { //nolint:gosec // <= MaxWalkBack
		pva := base + uint64(p) //nolint:gosec // p >= 0
		if step > 1 && pva%uint64(step) != 0 {
			continue
		}
		atSec := pva == secLo
		var prev []byte
		if p >= step {
			prev = win[p-step : p]
		}
		if in.isPrologue(win[p:], prev, atSec, pva) {
			out = append(out, pva)
		}
	}
	return out
}

// x86 and x86-64 prologues: frame setup, hot-patch pads, CET landing pads,
// and the x64 register spills and stack allocations MSVC opens with.
var (
	x86Prologues = [][]byte{
		{0x55, 0x8b, 0xec},       // push ebp; mov ebp, esp
		{0x55, 0x89, 0xe5},       // push ebp; mov ebp, esp (AT&T toolchains)
		{0x8b, 0xff, 0x55, 0x8b}, // mov edi, edi; push ebp (hot-patch)
		{0xf3, 0x0f, 0x1e, 0xfb}, // endbr32
		{0x83, 0xec},             // sub esp, imm8
		{0x81, 0xec},             // sub esp, imm32
	}
	x64Prologues = [][]byte{
		{0x55, 0x48, 0x89, 0xe5},                               // push rbp; mov rbp, rsp
		{0x55, 0x48, 0x8b, 0xec},                               // push rbp; mov rbp, rsp
		{0xf3, 0x0f, 0x1e, 0xfa},                               // endbr64
		{0x48, 0x89, 0x5c, 0x24},                               // mov [rsp+x], rbx
		{0x48, 0x89, 0x4c, 0x24},                               // mov [rsp+x], rcx
		{0x48, 0x89, 0x54, 0x24},                               // mov [rsp+x], rdx
		{0x4c, 0x89, 0x44, 0x24},                               // mov [rsp+x], r8
		{0x48, 0x83, 0xec},                                     // sub rsp, imm8
		{0x48, 0x81, 0xec},                                     // sub rsp, imm32
		{0x48, 0x8b, 0xc4},                                     // mov rax, rsp
		{0x40, 0x53},                                           // push rbx (REX)
		{0x40, 0x55},                                           // push rbp (REX)
		{0x40, 0x56},                                           // push rsi (REX)
		{0x40, 0x57},                                           // push rdi (REX)
		{0x41, 0x54}, {0x41, 0x55}, {0x41, 0x56}, {0x41, 0x57}, // push r12..r15
	}
)

// isPrologue reports whether b opens a function: a pattern for the
// architecture, at the section start or after padding or a return.
func (in Input) isPrologue(b, prev []byte, atSec bool, va uint64) bool {
	switch in.Dec.Arch() {
	case "x86", "x86_64":
		pats := x86Prologues
		if in.Dec.Arch() == "x86_64" {
			pats = x64Prologues
		}
		if !slices.ContainsFunc(pats, func(p []byte) bool { return bytes.HasPrefix(b, p) }) {
			return false
		}
		if atSec {
			return true
		}
		if len(prev) == 0 {
			return false
		}
		switch prev[len(prev)-1] {
		case 0xcc, 0x90, 0xc3: // int3 or nop padding, ret
			return true
		case 0x00:
			return va%16 == 0
		}
		return false
	case "arm64":
		if len(b) < 4 {
			return false
		}
		w := binary.LittleEndian.Uint32(b)
		pro := w&0xffc07fff == 0xa9807bfd || // stp x29, x30, [sp, #-n]!
			w == 0xd503233f || // paciasp
			w == 0xd503245f || // bti c
			w&0xff8003ff == 0xd10003ff // sub sp, sp, #imm
		if !pro {
			return false
		}
		if atSec || len(prev) < 4 {
			return atSec
		}
		pw := binary.LittleEndian.Uint32(prev)
		return pw == 0xd65f03c0 || pw == 0xd503201f || pw == 0 || // ret, nop, padding
			pw&0xfc000000 == 0x14000000 // b (a tail call)
	}
	return false
}
