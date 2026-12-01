package transform

import (
	"bytes"
	"errors"
	"testing"
)

// FuzzEveryTransform: every built-in transform that
// is not a decompressor (FuzzZlib… cover those), with fuzzed parameters:
// the byte operations, xor and its kin, rc4, aes and chacha20, the text
// decoders, slice, skip and take, and the PE fixes. None panics, writes
// to its input, returns an error that is not one of the three, or gives
// more than four times its input (base85 and the like) plus a little.
func FuzzEveryTransform(f *testing.F) {
	f.Add([]byte("hello world, hello world"), uint8(0), []byte{0x41}, []byte("0123456789abcdef"), int64(3), uint8(0))
	f.Add(bytes.Repeat([]byte{0x90}, 64), uint8(7), bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 16), int64(-1), uint8(1))
	f.Add([]byte{}, uint8(20), []byte{}, []byte{}, int64(1<<62), uint8(2))
	var ops []*Spec
	for _, s := range All() {
		if !s.Expands {
			ops = append(ops, s)
		}
	}
	f.Fuzz(func(t *testing.T, in []byte, which uint8, b1, b2 []byte, n int64, word uint8) {
		lowerCaps(t, 1<<20, 1<<20)
		s := ops[int(which)%len(ops)]
		p := Params{}
		bi := 0
		for _, par := range s.Params {
			switch par.Kind {
			case Bytes:
				p[par.Name] = Value{B: [][]byte{b1, b2}[bi%2]}
				bi++
			case Int:
				p[par.Name] = Value{N: n}
			case Word:
				if len(par.Values) > 0 {
					p[par.Name] = Value{W: par.Values[int(word)%len(par.Values)]}
				}
			case Float:
				p[par.Name] = Value{F: float64(n)}
			}
		}
		before := bytes.Clone(in)
		out, err := s.Fn(in, p)
		if !bytes.Equal(in, before) {
			t.Fatalf("%s changed its input", s.Name)
		}
		if err != nil {
			if !errors.Is(err, ErrInput) && !errors.Is(err, ErrParam) && !errors.Is(err, ErrTooLarge) {
				t.Fatalf("%s: an error that is not ErrInput, ErrParam or ErrTooLarge: %v", s.Name, err)
			}
			return
		}
		if len(out) > 4*len(in)+64 {
			t.Fatalf("%s: %d bytes from %d", s.Name, len(out), len(in))
		}
	})
}
