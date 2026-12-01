package stackstr

import (
	"encoding/binary"
	"math/bits"

	"staticbench/internal/code"
	"staticbench/internal/code/a64"
)

// modeARM64 selects the AArch64 matcher.
const modeARM64 = -64

// AArch64 frame registers.
const (
	regSP = 31
	regFP = 29
)

// scanARM64 is the stack-string scan on AArch64. Compilers build a stack string by
// putting halfwords into a register (movz, then movk for the rest) and
// storing it into the frame (str, stur, strb, strh, stp off sp or x29),
// a chunk at a time; wzr/xzr stores write the terminator. The a64
// tracker replays the movs; each mov becomes a register load of the
// value built so far and each frame store a store, and the run is
// replayed into a frame by emit, as on x86. A run ends at a gap of more
// than MaxGap bytes of other instructions, a change of frame register,
// anything that moves sp or x29, or the end of straight-line flow.
func (s *scanner) scanARM64(va func(int64) (uint64, bool), m *code.Model) {
	var run []store
	flush := func() {
		if len(run) > 0 {
			s.emit(run, va, m)
		}
		run = run[:0]
	}
	var t a64.Tracker
	lastEnd := -1
	var got []store
	for i := int((4 - s.base%4) % 4); i+4 <= len(s.data); i += 4 {
		w := binary.LittleEndian.Uint32(s.data[i:])
		before := t.Mask()
		mv, isMov := t.Step(w, i/4)
		got = got[:0]
		switch {
		case isMov && mv.Rd != 31:
			v, _, _, _ := t.Known(mv.Rd)
			n := 4
			if mv.Wide {
				n = 8
			}
			got = append(got, store{off: i, end: i + 4, val: binary.LittleEndian.AppendUint64(nil, v)[:n], reg: mv.Rd, load: true, base: -1})
		default:
			got = armStores(w, i, got)
		}
		// A register the tracker forgot (rewritten by something else) no
		// longer holds what the run built.
		for lost := before &^ t.Mask(); lost != 0; lost &= lost - 1 {
			if len(run) > 0 {
				run = append(run, store{off: i, end: i + 4, reg: bits.TrailingZeros32(lost), load: true, base: -1})
			}
		}
		if len(got) > 0 {
			if lastEnd >= 0 && i-lastEnd > MaxGap {
				flush()
			}
			for _, st := range got {
				if len(run) > 0 && !st.load {
					if b := frameBase(run); b >= 0 && b != st.base {
						// The movs since the last store build what this one
						// stores: they start the new run.
						k := len(run)
						for k > 0 && run[k-1].load {
							k--
						}
						tail := append([]store(nil), run[k:]...)
						run = run[:k]
						flush()
						run = append(run, tail...)
					}
				}
				run = append(run, st)
			}
			lastEnd = i + 4
		} else if lastEnd >= 0 && i+4-lastEnd > MaxGap {
			flush()
			lastEnd = -1
		}
		if a64.Ends(w) || a64.Writes(w, regSP) || a64.Writes(w, regFP) {
			flush()
			lastEnd = -1
			if a64.Ends(w) {
				t.Reset()
			}
		}
		if len(s.r.Strings) >= MaxStrings {
			return
		}
	}
	flush()
}

// armStores appends the frame stores w makes (one, or two for STP): an
// integer store off sp or x29 with an immediate offset and no
// writeback. A zero-register source stores zeros.
func armStores(w uint32, i int, out []store) []store {
	l, ok := a64.LdStUimm(w)
	if !ok {
		l, ok = a64.LdStImm9(w)
	}
	if !ok {
		l, ok = a64.LdStPair(w)
	}
	if !ok || l.Op != a64.Store || l.SIMD || l.Writeback || (l.Rn != regSP && l.Rn != regFP) || l.Size > 8 {
		return out
	}
	one := func(rt int, disp int64) store {
		st := store{off: i, end: i + 4, base: l.Rn, disp: disp, reg: rt, size: l.Size}
		if rt == 31 { // wzr/xzr
			st.val, st.reg = make([]byte, l.Size), -1
		}
		return st
	}
	out = append(out, one(l.Rt, l.Off))
	if l.Pair {
		out = append(out, one(l.Rt2, l.Off+int64(l.Size)))
	}
	return out
}
