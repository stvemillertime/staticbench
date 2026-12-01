package hood

import (
	"encoding/binary"
	"math/bits"
	"slices"
	"strconv"
	"strings"

	"staticbench/internal/disasm"
)

// Const is an immediate in a function's code that is worth matching: not
// small, not a mask or a power of two, not an address, not a stack frame
// size.
type Const struct {
	VA    uint64 // the instruction
	Off   int    // where its bytes start, from the start of the code given
	Size  int    // 4 or 8
	Value uint64
}

// MaxConsts is how many constants a neighborhood takes to the cart.
const MaxConsts = 8

// MaxConstScan bounds the code Constants decodes (one function, on
// demand, off the UI goroutine).
const MaxConstScan = 64 << 10

// Constants decodes b (at base) linearly with dec and returns its
// distinct interesting immediates, first first, at most MaxConsts. An
// immediate counts only when its encoding is the instruction's last 4 or
// 8 bytes, so its span in the file is known. isAddr reports values the
// image loads (left out: they move with the layout). x86 and x64 only;
// ARM64 immediates are bit fields, never whole bytes.
func Constants(dec disasm.Decoder, b []byte, base uint64, isAddr func(uint64) bool) []Const {
	if dec == nil || (dec.Arch() != "x86" && dec.Arch() != "x86_64") {
		return nil
	}
	b = b[:min(len(b), MaxConstScan)]
	var out []Const
	var seen []uint64
	for off := 0; off < len(b) && len(out) < MaxConsts; {
		in, err := dec.Decode(b[off:], base+uint64(off)) //nolint:gosec // off >= 0
		n := max(in.Len, 1)
		if err == nil && in.Flow != disasm.Invalid && off+n <= len(b) {
			if c, ok := constOf(in, b[off:off+n], isAddr); ok && !slices.Contains(seen, c.Value) {
				c.VA, c.Off = in.Addr, off+n-c.Size
				seen = append(seen, c.Value)
				out = append(out, c)
			}
		}
		off += n
	}
	return out
}

// constOf is the instruction's interesting immediate.
func constOf(in disasm.Inst, raw []byte, isAddr func(uint64) bool) (Const, bool) {
	if in.Flow != disasm.Fallthrough {
		return Const{}, false
	}
	switch in.Mnemonic {
	case "sub", "add", "and", "enter", "ret":
		if len(in.Operands) > 0 && isStack(in.Operands[0].Text) || in.Mnemonic == "and" || in.Mnemonic == "enter" {
			return Const{}, false // frames and alignment masks
		}
	}
	for _, o := range in.Operands {
		if o.Kind != disasm.OpImm {
			continue
		}
		v, ok := parseImm(o.Text)
		if !ok {
			continue
		}
		size := 0
		switch {
		case len(raw) >= 8 && binary.LittleEndian.Uint64(raw[len(raw)-8:]) == v && v > 0xffffffff:
			size = 8
		case len(raw) >= 4 && binary.LittleEndian.Uint32(raw[len(raw)-4:]) == uint32(v): //nolint:gosec // low half
			size, v = 4, uint64(uint32(v)) //nolint:gosec // low half
		default:
			continue
		}
		if !interestingValue(v, size) || (isAddr != nil && isAddr(v)) {
			continue
		}
		return Const{Size: size, Value: v}, true
	}
	return Const{}, false
}

func isStack(reg string) bool {
	switch reg {
	case "rsp", "esp", "sp", "rbp", "ebp":
		return true
	}
	return false
}

// parseImm reads "0x1234", "-0x10" or "42" as its two's complement.
func parseImm(s string) (uint64, bool) {
	neg := strings.HasPrefix(s, "-")
	u, err := strconv.ParseUint(strings.TrimPrefix(s, "-"), 0, 64)
	if err != nil {
		return 0, false
	}
	if neg {
		u = -u
	}
	return u, true
}

// interestingValue leaves out what every program has: small numbers,
// their negatives, masks (2^n - 1, ~(2^n - 1)) and powers of two, and
// values with too few or too many bits set to tell programs apart.
func interestingValue(v uint64, size int) bool {
	w := 8 * size
	if size == 4 {
		v &= 0xffffffff
	}
	neg := (^v + 1)
	if size == 4 {
		neg &= 0xffffffff
	}
	switch {
	case v < 0x10000, neg < 0x10000:
		return false
	}
	ones := bits.OnesCount64(v)
	if ones < 4 || ones > w-4 {
		return false
	}
	low := v & -v
	if (v+low)&(v+low-1) == 0 { // one run of ones: a mask
		return false
	}
	return true
}
