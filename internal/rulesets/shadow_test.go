package rulesets

import (
	"slices"
	"testing"
)

const partsSrc = `
private rule helper { condition: filesize > 10 }
rule A : tag1 {
    meta:
        author = "x"
    strings:
        $s1 = "krnl32.dll" ascii wide
        $h1 = { 8B 45 ?? [2-4] ( 01 | 02 ) 89 }
        $r = /ab+c/i
        $x = "key" xor(1-255)
    condition:
        is_pe_dll and filesize < 2MB and helper and 2 of them
}
rule B { condition: is_pe or is_elf }
rule C { strings: $a = "q" condition: (is_pe and $a) and 5 > filesize and true }
`

// TestCompileTextShadow: the set with its shadows compiles, and the
// shadow keeps the guard (rulesrc's TestParseRulesAndShadow reads them).
func TestCompileTextShadow(t *testing.T) {
	ps, err := ParseRules(partsSrc)
	if err != nil {
		t.Fatal(err)
	}
	_, text, ok := ps[1].Shadow()
	if !ok {
		t.Fatal("A has no shadow")
	}
	c, err := CompileText(DraftsName, DefaultPrelude, partsSrc+"\n"+text)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Yara.Destroy()
	for _, r := range c.Rules {
		if r.Name == "A__nearmiss" && !slices.Equal(r.Guard.Formats, []string{"pe"}) {
			t.Fatalf("shadow guard %+v", r.Guard)
		}
	}
	if _, err := CompileText(DraftsName, DefaultPrelude, "rule Bad { condition: nope }"); err == nil {
		t.Fatal("bad rule compiled")
	}
}
