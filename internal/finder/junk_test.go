package finder

import (
	"context"
	"hash/maphash"
	"testing"

	"staticbench/internal/parsers"
	"staticbench/internal/parsers/obj"
	"staticbench/testdata/gen"
)

// junkBuild is one PE32 build whose .text and .reloc hold bytes that
// read as text and are not, next to strings that are text in a code
// section. own makes the build's own code differ.
func junkBuild(own uint64, rdata []string) []byte {
	t := gen.CodeX64(512+16*int(own), own)
	for len(t)%16 != 0 {
		t = append(t, 0xcc)
	}
	// push ebp; mov ebp, esp; cmp ebp, [esp+0x20]; jz; mov eax, [ebp+8]:
	// ";l$ t}" between two opcodes.
	t = append(t, 0x55, 0x8b, 0xec, 0x3b, 0x6c, 0x24, 0x20, 0x74, 0x7d, 0x8b, 0x45, 0x08)
	// Eight pushes after an opcode, then a zero that is the next
	// instruction's: a terminator after, no boundary before.
	t = append(t, 0x8b, 0xec)
	t = append(t, "QRSVWPQR"...)
	t = append(t, 0x00, 0xc3)
	// Text in a code section, each delimited as a compiler would: after
	// int3 padding, after the string before it, behind a Delphi length,
	// behind a Pascal length byte, and as UTF-16LE.
	t = append(t, 0xcc, 0xcc)
	t = append(t, junkAfterPad+"\x00"+junkAfterNUL+"\x00"...)
	t = append(t, 0xff, 0xff, 0xff, 0xff, byte(len(junkDelphi)), 0, 0, 0)
	t = append(t, junkDelphi+"\x00"...)
	t = append(t, byte(len(junkPascal)))
	t = append(t, junkPascal+"\x00\x00"...)
	t = append(t, wide(junkWide)...)
	t = append(t, 0, 0, 0xc3)
	opts := []gen.Option{gen.PE32, gen.Section(".text", t),
		// HIGHLOW entries whose two bytes are both printable.
		gen.Relocs(0x1643, 0x1657, 0x1664, 0x1750, 0x1752, 0x1956, 0x195b, 0x1961)}
	if rdata != nil {
		opts = append(opts, gen.Section(".rdata", gen.Strings(rdata, nil).Data))
	}
	return gen.PE(opts...)
}

const (
	junkReloc    = "C6W6d6P7R7V9[9a9"
	junkCode     = ";l$ t}"
	junkPushes   = "QRSVWPQR"
	junkAfterPad = "sbjunk: after the padding"
	junkAfterNUL = "sbjunk: after a string"
	junkDelphi   = "sbjunk: a Delphi string"
	junkPascal   = "sbjunk: a short string"
	junkWide     = "sbjunk: wide in text"
)

// Relocation entries and code bytes that read as text are not rows; a
// string a compiler put in a code section still is.
func TestJunkStrings(t *testing.T) {
	var ms []Member
	for i := range 3 {
		ms = append(ms, member(t, junkBuild(uint64(i+1), nil)))
	}
	for _, m := range ms {
		// The fixture holds what it is meant to: strx reads each junk
		// run as a string.
		for _, s := range []string{junkReloc, junkCode, junkPushes} {
			rc, ok := find(m.X.strs, &m.X.sb, hashOf(s))
			if !ok || rc.flags&fJunk == 0 {
				t.Fatalf("%q: extracted %v, junk %v; want an extracted string marked junk", s, ok, rc.flags&fJunk != 0)
			}
		}
		if m.X.Junk < 3 {
			t.Errorf("Extract.Junk = %d, want at least 3", m.X.Junk)
		}
	}
	res, err := Run(context.Background(), ms, Options{}, Env{})
	if err != nil {
		t.Fatal(err)
	}
	rows := res.Rows()
	for _, s := range []string{junkReloc, junkCode, junkPushes} {
		if i, _ := row(rows, "s:"+s); i >= 0 {
			t.Errorf("%q is a row: it is not text", s)
		}
	}
	for _, s := range []string{junkAfterPad, junkAfterNUL, junkDelphi, junkPascal, junkWide} {
		i, it := row(rows, "s:"+s)
		if i < 0 {
			t.Errorf("%q is not a row: it is text in a code section", s)
			continue
		}
		if it.Cover != 3 || it.Wide != (s == junkWide) {
			t.Errorf("%q: cover %d, wide %v", s, it.Cover, it.Wide)
		}
	}
	if res.Dropped.Junk != 3 {
		t.Errorf("Dropped.Junk = %d, want the 3 planted runs", res.Dropped.Junk)
	}
}

// A run that is junk where it is first seen and text later in the same
// file is a candidate, located where it is text.
func TestJunkStringAlsoText(t *testing.T) {
	var ms []Member
	for i := range 3 {
		ms = append(ms, member(t, junkBuild(uint64(i+1), []string{junkPushes})))
	}
	res, err := Run(context.Background(), ms, Options{}, Env{})
	if err != nil {
		t.Fatal(err)
	}
	i, it := row(res.Rows(), "s:"+junkPushes)
	if i < 0 {
		t.Fatalf("%q is in .rdata of every build and is not a row (dropped %+v)", junkPushes, res.Dropped)
	}
	for m := range ms {
		l, ok := res.Locate(it, m)
		f, _ := parsers.Parse(ms[m].Data)
		sec, _ := f.SectionAt(l.Offset)
		if !ok || sec.Name != ".rdata" {
			t.Errorf("member %d: located in %q (%v), want .rdata", m, sec.Name, ok)
		}
	}
	// Junk in two members of three: dropped. In one of three: kept.
	plain := gen.PE(gen.PE32, gen.Section(".rdata", gen.Strings([]string{junkCode}, nil).Data))
	two := []Member{member(t, junkBuild(1, nil)), member(t, junkBuild(2, nil)), member(t, plain)}
	one := []Member{member(t, junkBuild(1, nil)), member(t, plain), member(t, gen.PE(gen.PE32, gen.Seed(9), gen.Section(".rdata", gen.Strings([]string{junkCode, "other"}, nil).Data)))}
	for name, c := range map[string]struct {
		ms   []Member
		want bool
	}{"junk in 2 of 3": {two, false}, "junk in 1 of 3": {one, true}} {
		res, err := Run(context.Background(), c.ms, Options{}, Env{})
		if err != nil {
			t.Fatal(err)
		}
		if i, _ := row(res.Rows(), "s:"+junkCode); (i >= 0) != c.want {
			t.Errorf("%s: row %v, want %v", name, i >= 0, c.want)
		}
	}
}

// A buffer with no section table, and a mapping that stands in for one,
// have no ground to call a string code.
func TestJunkNeedsSections(t *testing.T) {
	data := junkBuild(1, nil)
	x, err := Sample(context.Background(), data, nil)
	if err != nil {
		t.Fatal(err)
	}
	if x.Junk != 0 {
		t.Errorf("a raw buffer has %d junk strings", x.Junk)
	}
	f, _ := parsers.Parse(data)
	bare := *f
	bare.Sections = nil
	if j := junkRanges(&bare); len(j.exec)+len(j.reloc) != 0 {
		t.Errorf("no sections: %+v", j)
	}
	// Overlapping sections are one range.
	if got := union([]obj.Range{{Offset: 8, Length: 8}, {Offset: 0, Length: 10}, {Offset: 16, Length: 4}, {Offset: 40, Length: 0}, {Offset: 30, Length: 2}}); len(got) != 2 || got[0] != (obj.Range{Offset: 0, Length: 20}) || got[1] != (obj.Range{Offset: 30, Length: 2}) {
		t.Errorf("union = %+v", got)
	}
}

func hashOf(s string) uint64 { return maphash.String(seed, s) }
