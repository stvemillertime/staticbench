package cryptoconst

import (
	"encoding/binary"

	"staticbench/internal/code/a64"
	"staticbench/internal/parsers/obj"
)

// armImmediates finds the catalogue's immediates in AArch64 code, where
// they are never whole bytes: a constant is built in a register by MOVZ
// (or MOVN) and MOVK, a halfword each. The a64 tracker replays each
// executable range's straight runs; a register whose value equals a
// signature once a MOVK completes it is a hit covering the instructions
// that built it (the MOVZ/MOVN through that MOVK). A
// 32-bit signature matches a W register, or an X register whose upper
// half is still zero; a 64-bit one only an X register.
func armImmediates(data []byte, lo, hi int64, exec []obj.Range, r *Result) {
	type want struct {
		sig  int
		wide bool
	}
	byVal := map[uint64][]want{}
	for si, sg := range sigs {
		if sg.Kind != KindImmediate {
			continue
		}
		switch len(sg.Bytes) {
		case 4:
			byVal[uint64(binary.LittleEndian.Uint32(sg.Bytes))] = append(byVal[uint64(binary.LittleEndian.Uint32(sg.Bytes))], want{si, false})
		case 8:
			byVal[binary.LittleEndian.Uint64(sg.Bytes)] = append(byVal[binary.LittleEndian.Uint64(sg.Bytes)], want{si, true})
		}
	}
	per := map[int]int{}
	for _, rg := range exec {
		s, e := max(rg.Offset, lo), min(rg.End(), hi)
		s += (4 - (s-rg.Offset)%4) % 4 // instructions are aligned within the section
		var t a64.Tracker
		for at := s; at+4 <= e; at += 4 {
			w := binary.LittleEndian.Uint32(data[at:])
			i := int((at - s) / 4)
			m, ok := t.Step(w, i)
			if !ok {
				if a64.Ends(w) {
					t.Reset()
				}
				continue
			}
			if !m.Keep {
				continue // a MOVZ/MOVN alone sets one halfword: never a whole signature
			}
			v, steps, start, known := t.Known(m.Rd)
			if !known || steps < 2 {
				continue
			}
			for _, wt := range byVal[v] {
				if wt.wide != m.Wide && (wt.wide || v>>32 != 0) {
					continue
				}
				if per[wt.sig] >= maxPerSig {
					continue
				}
				off := s + int64(start)*4
				if !r.add(Hit{Sig: wt.sig, Off: off, Len: at + 4 - off, Code: true}) {
					return
				}
				if per[wt.sig]++; per[wt.sig] == maxPerSig {
					r.Capped = append(r.Capped, sigs[wt.sig].Name)
				}
			}
		}
	}
}
