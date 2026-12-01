package xref

import (
	"staticbench/internal/code/a64"
	"staticbench/internal/format"
)

// pairWindow is how many instructions after an ADRP the scanner looks
// for the ADD, LDR or STR that adds the low 12 bits. Compilers schedule
// the two apart, and one page often serves several loads; the window
// ends early wherever the page register is overwritten or flow leaves
// the straight line.
const pairWindow = 12

// thunkWindow is how far past a slot load a BR through the loaded
// register may sit for the sequence to be an import stub (an AArch64 PLT
// entry has an ADD in between).
const thunkWindow = 3

// arm64 is the ARM64 pass: one aligned walk over each executable
// section matching ADRP pairs, ADR and LDR (literal) by bit pattern, then
// a second walk for BL and B to the import stubs the first one found or
// the function map named.
func (s *scanner) arm64() {
	for i := range s.secs {
		sc := s.secs[i]
		if !sc.exec {
			continue
		}
		b := s.data[sc.off : sc.off+int64(sc.hi-sc.lo)] //nolint:gosec // bounded in sections()
		s.pages(b, sc.lo)
		s.links(b, sc.lo)
	}
	if len(s.thunks) == 0 {
		return
	}
	for i := range s.secs {
		sc := s.secs[i]
		if !sc.exec {
			continue
		}
		b := s.data[sc.off : sc.off+int64(sc.hi-sc.lo)] //nolint:gosec // bounded in sections()
		s.branchCalls(b, sc.lo)
	}
}

// align4 is the first index of b (at VA base) that is 4-byte aligned in
// VA terms: AArch64 instructions are.
func align4(base uint64) int { return int((4 - base%4) % 4) } //nolint:gosec // < 4

// pages matches the address-forming instructions of one code section.
func (s *scanner) pages(b []byte, base uint64) {
	for i := align4(base); i+4 <= len(b); i += 4 {
		w := le32(b[i:])
		pc := base + uint64(i) //nolint:gosec // i >= 0
		if rd, page, ok := a64.ADRP(w, pc); ok {
			if rd != 31 {
				s.pair(b, base, i, rd, page)
			}
			continue
		}
		if _, to, ok := a64.ADR(w, pc); ok {
			if s.mapped(to) {
				s.add(Xref{From: pc, At: pc, To: to, Kind: KindPCRel, Conf: Pattern, Op: OpLea, InCode: true})
			}
			continue
		}
		if _, to, _, ok := a64.LdrLit(w, pc); ok && s.mapped(to) {
			s.add(Xref{From: pc, At: pc, To: to, Kind: KindPCRel, Conf: Pattern, Op: OpLoad, InCode: true})
		}
	}
}

// pair follows the ADRP at b[i:] (page into register r) through the
// next pairWindow instructions, recording every ADD, LDR or STR that
// uses r as its base, until r is overwritten or flow leaves the line.
func (s *scanner) pair(b []byte, base uint64, i, r int, page uint64) {
	adrp := base + uint64(i) //nolint:gosec // i >= 0
	for k := 1; k <= pairWindow; k++ {
		j := i + 4*k
		if j+4 > len(b) {
			return
		}
		w := le32(b[j:])
		va := adrp + uint64(4*k) //nolint:gosec // k > 0
		if rd, rn, imm, ok := a64.AddImm(w); ok && rn == r {
			if to := page + imm; s.mapped(to) {
				s.add(Xref{From: va, At: va, To: to, Kind: KindPage, Conf: Pattern, Op: OpLea, InCode: true, Page: adrp})
			}
			if rd == r {
				return
			}
			continue
		}
		if l, ok := a64.LdStUimm(w); ok && l.Rn == r {
			to := page + uint64(l.Off) //nolint:gosec // Off >= 0 for the unsigned form
			if s.mapped(to) {
				op := OpLoad
				switch l.Op {
				case a64.Store:
					op = OpStore
				case a64.Prefetch:
					op = OpOther
				}
				if op == OpLoad && !l.SIMD && s.stubJump(b, j, l.Rt) {
					op = OpJmp
					if _, slot := s.slots[to]; slot {
						s.thunks[adrp] = to // adrp/ldr/br through a slot: an import stub
					}
				}
				s.add(Xref{From: va, At: va, To: to, Kind: KindPage, Conf: Pattern, Op: op, InCode: true, Page: adrp})
			}
			if l.Op == a64.Load && !l.SIMD && l.Rt == r {
				return
			}
			continue
		}
		if a64.Ends(w) || (a64.Call(w) && (r <= 18 || r == 30)) || a64.Writes(w, r) {
			return
		}
	}
}

// stubJump reports whether a BR through register rt follows the load at
// b[j:] within thunkWindow instructions, with rt not rewritten first.
func (s *scanner) stubJump(b []byte, j, rt int) bool {
	for k := 1; k <= thunkWindow; k++ {
		q := j + 4*k
		if q+4 > len(b) {
			return false
		}
		w := le32(b[q:])
		if rn, ok := a64.BR(w); ok {
			return rn == rt
		}
		if a64.Ends(w) || a64.Writes(w, rt) {
			return false
		}
	}
	return false
}

// links notes the target of every BL in one code section (callTargets).
func (s *scanner) links(b []byte, base uint64) {
	for i := align4(base); i+4 <= len(b); i += 4 {
		va := base + uint64(i) //nolint:gosec // i >= 0
		if to, link, ok := a64.Branch(le32(b[i:]), va); ok && link && to != va {
			s.called(va, to)
		}
	}
}

// branchCalls finds BL (and B, a tail call) to import stubs and PLT
// entries: calls through their slots (import references on ARM64).
func (s *scanner) branchCalls(b []byte, base uint64) {
	conf := Pattern
	if s.f.Format == format.ELF || s.f.Format == format.MachO { // the stub's slot is loader metadata
		conf = Exact
	}
	for i := align4(base); i+4 <= len(b); i += 4 {
		w := le32(b[i:])
		va := base + uint64(i) //nolint:gosec // i >= 0
		to, link, ok := a64.Branch(w, va)
		if !ok || to == va {
			continue
		}
		slot, ok := s.thunks[to]
		if !ok {
			continue
		}
		op := OpJmp
		if link {
			op = OpCall
		}
		s.add(Xref{From: va, At: va, To: slot, Kind: KindImport, Conf: conf, Op: op, InCode: true})
	}
}
