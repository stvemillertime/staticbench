package mutate

import (
	"encoding/binary"
	"strings"
)

// Stack strings (x86/x64): the string built on the stack by code, as hex
// patterns. From cerebro.html, after frenchstack (@notareverser), bobstack
// (@bitsofbinary) and push imm32 (Stairwell). Immediates are little-endian,
// so the string's bytes appear in order inside each instruction. No
// pattern starts or ends with a jump.
//
// The stores of a real build are seldom one after another:
// a compiler puts other instructions between
// them, an x64 one a REX prefix before some (48 c7 45: mov qword; 41 b8:
// mov r8d), and a frame over 127 bytes has 32-bit displacements. So two
// stores are joined by a jump (between), every store takes either
// displacement, and a register form takes r8-r15.

const (
	addrEBP = "(45 | 85) [1-4]"                         // [ebp/rbp + disp8 | disp32]
	addrESP = "(04 | 44 | 84) 24 [0-4]"                 // [esp/rsp], + disp8 | disp32
	addrAny = "(45 | 85 | 04 24 | 44 24 | 84 24) [0-4]" // off either
	// between is what may lie between two stores of a string: a REX
	// prefix, and the instructions a compiler put there (a lea, a call's
	// arguments, a store of another string). Twenty-four bytes is three or
	// four of them (measured on real builds: 16 finds 66%, 24 and 32 68%).
	between = " [0-24] "
	// rex is an opcode with or without a REX prefix before it.
	rex = "(%s | 4? %s)"
)

// op is an opcode that may have a REX prefix (r8-r15).
func op(o string) string { return strings.ReplaceAll(rex, "%s", o) }

// movStore is mov byte/word/dword [addr], imm per whole size-byte chunk,
// between jumps. The short tail is left out: how it is stored depends on
// whether the compiler folds the NUL terminator into it ("ntdll\0" is
// dword "ntdl" + word "l\0"). A string shorter than one chunk is matched
// with nul NUL bytes ("cmd\0" as one dword).
func movStore(b []byte, size int, addr string, nul int) []Out {
	full := func(x []byte) [][]byte {
		var o [][]byte
		for _, c := range chunks(x, size) {
			if len(c) == size {
				o = append(o, c)
			}
		}
		return o
	}
	c := full(b)
	if len(c) == 0 {
		c = full(append(append([]byte{}, b...), make([]byte, nul)...))
	}
	if len(c) == 0 {
		return nil
	}
	// A word store's 66 comes before a REX prefix, so that one is its own.
	opc := map[int]string{4: "c7", 2: "66 " + op("c7"), 1: "c6"}[size]
	parts := make([]string, len(c))
	for i, x := range c {
		parts[i] = opc + " " + addr + " " + hx(x)
	}
	return hexOut(strings.Join(parts, between))
}

// pushChain is push imm32 per four-byte chunk, last chunk first; the push
// opcode 0x68 reads as "h". With no NULs an unaligned tail (padded with
// bytes nobody knows) is left out; with nulls it is padded with zeros,
// and a separate push 0 carries the terminator when the padding does not.
func pushChain(b []byte, nulls int) []byte {
	c := chunks(b, 4)
	for i, j := 0, len(c)-1; i < j; i, j = i+1, j-1 {
		c[i], c[j] = c[j], c[i]
	}
	rem := len(b) % 4
	switch {
	case nulls == 0:
		if rem != 0 && len(c) > 1 {
			c = c[1:]
		}
	case rem != 0:
		c[0] = append(append([]byte{}, c[0]...), make([]byte, 4-rem)...)
	}
	var o []byte
	if nulls > 0 && (rem == 0 || 4-rem < nulls) {
		o = append(o, 0x6a, 0) // push 0
	}
	for _, x := range c {
		o = append(o, 0x68)
		o = append(o, x...)
	}
	return o
}

// perByte is one instruction (or pair) per character, sep between two.
func perByte(b []byte, sep string, f func(byte) string) []Out {
	parts := make([]string, len(b))
	for i, c := range b {
		parts[i] = f(c)
	}
	return hexOut(strings.Join(parts, sep))
}

func le32(n int) string {
	var w [4]byte
	binary.LittleEndian.PutUint32(w[:], uint32(n)) //nolint:gosec // n <= MaxInput+1
	return hx(w[:])
}

func stackStrings() {
	g := gStack
	add(g, "stackpush", `push imm32 chain ("h" text)`, "the string pushed four bytes at a time, last chunk first (Meterpreter style)", func(s string, b []byte) []Out { return printableOrHex(pushChain(b, 0)) })
	add(g, "stackpush_null", "push imm32 chain, NUL-terminated", "the pushed string with its NUL terminator", func(s string, b []byte) []Out { return printableOrHex(pushChain(b, 1)) })
	add(g, "stackpush_2null", "push imm32 chain, 2 NULs", "the pushed string with a wide (two-byte) terminator", func(s string, b []byte) []Out { return printableOrHex(pushChain(b, 2)) })
	add(g, "smallstack", "mov byte [ebp/esp], imm8 (frenchstack)", "one mov byte per character, off ebp or esp", func(s string, b []byte) []Out {
		return perByte(b, between, func(c byte) string { return "c6 " + addrAny + " " + hex2(c) })
	})
	add(g, "movebp", "mov byte [ebp], imm8", "one mov byte [ebp+d] per character", func(s string, b []byte) []Out { return movStore(b, 1, addrEBP, 1) })
	add(g, "mov1_esp", "mov byte [esp], imm8 (bobstack)", "one mov byte [esp+d] per character", func(s string, b []byte) []Out { return movStore(b, 1, addrESP, 1) })
	add(g, "mov2_ebp", "mov word [ebp], imm16", "two characters per mov word [ebp+d]", func(s string, b []byte) []Out { return movStore(b, 2, addrEBP, 1) })
	add(g, "mov2_esp", "mov word [esp], imm16 (bobstack)", "two characters per mov word [esp+d]", func(s string, b []byte) []Out { return movStore(b, 2, addrESP, 1) })
	add(g, "mov4_ebp", "mov dword [ebp], imm32", "four characters per mov dword [ebp+d]", func(s string, b []byte) []Out { return movStore(b, 4, addrEBP, 1) })
	add(g, "mov4_esp", "mov dword [esp], imm32 (bobstack)", "four characters per mov dword [esp+d]", func(s string, b []byte) []Out { return movStore(b, 4, addrESP, 1) })
	add(g, "largestack", "mov dword [ebp], char (frenchstack)", "one character per mov dword [ebp+d], zero-extended", func(s string, b []byte) []Out {
		return perByte(b, between, func(c byte) string { return "c7 " + addrEBP + " " + hex2(c) + " 00 00 00" })
	})
	// The jump after the store's opcode is its ModRM and displacement,
	// and what lies before the next mov; the last store ends at its
	// opcode.
	add(g, "register", "mov reg, char; mov word [..], reg", "each character loaded into a register, then stored as a word", func(s string, b []byte) []Out {
		return perByte(b, " [2-16] ", func(c byte) string { return "b? " + hex2(c) + " 00 00 00 66 " + op("89") })
	})
	add(g, "pushpop", "push imm8; pop / store", "each character pushed as an imm8, then popped or stored", func(s string, b []byte) []Out {
		if len(b) < 2 {
			return nil
		}
		parts := []string{"6a " + hex2(b[0]) + " 5?"}
		for _, c := range b[1 : len(b)-1] {
			parts = append(parts, "6a "+hex2(c)+" 66 89 ?? ?? 5?")
		}
		return hexOut(strings.Join(parts, " "))
	})
	// The call's rel32 is the string's length, plus 1 when the string
	// carries its NUL terminator.
	add(g, "calloverstring", "call over string; pop reg", "a call over the inline string, then a pop of its address", func(s string, b []byte) []Out {
		return hexOut("e8 (" + le32(len(b)) + " " + hx(b) + " | " + le32(len(b)+1) + " " + hx(b) + " 00) 5?")
	})
	add(g, "movabs_x64", "x64 movabs reg, imm64 chain", "eight characters per movabs into a register (x64)", func(s string, b []byte) []Out {
		var parts []string
		for _, x := range chunks(b, 8) {
			if len(x) == 8 {
				parts = append(parts, "4? b? "+hx(x))
			}
		}
		if len(parts) == 0 {
			return nil
		}
		// Between two: the store of the register (48 89 45 d0, or with a
		// SIB byte and a 32-bit displacement), and what else is there.
		return hexOut(strings.Join(parts, " [3-24] "))
	})
	add(g, "wide_mov2_ebp", "UTF-16: mov word [ebp], char", "the UTF-16 string, a character per mov word [ebp+d]", func(s string, b []byte) []Out { return movStore(wide(s, false), 2, addrEBP, 2) })
	add(g, "wide_mov4_ebp", "UTF-16: mov dword [ebp], 2 chars", "the UTF-16 string, two characters per mov dword [ebp+d]", func(s string, b []byte) []Out { return movStore(wide(s, false), 4, addrEBP, 2) })
	add(g, "wide_mov2_esp", "UTF-16: mov word [esp], char", "the UTF-16 string, a character per mov word [esp+d]", func(s string, b []byte) []Out { return movStore(wide(s, false), 2, addrESP, 2) })
	add(g, "wide_mov4_esp", "UTF-16: mov dword [esp], 2 chars", "the UTF-16 string, two characters per mov dword [esp+d]", func(s string, b []byte) []Out { return movStore(wide(s, false), 4, addrESP, 2) })
}

// printableOrHex is b as text when at least half of it is printable, as
// a hex string otherwise. The push chains are case-sensitive bytes, not
// text: they never get nocase.
func printableOrHex(b []byte) []Out {
	if printable(b) {
		return text(b)
	}
	return hexOut(hx(b))
}

func printable(b []byte) bool {
	n := 0
	for _, c := range b {
		if c >= 0x20 && c < 0x7f {
			n++
		}
	}
	return 2*n >= len(b)
}
