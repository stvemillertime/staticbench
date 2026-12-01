package rulesrc

import (
	"slices"
	"strings"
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

func TestParseRulesAndShadow(t *testing.T) {
	ps, err := ParseRules(partsSrc)
	if err != nil {
		t.Fatal(err)
	}
	if len(ps) != 4 || !ps[0].Private || ps[1].Name != "A" {
		t.Fatalf("%+v", ps)
	}
	a := ps[1]
	var ids, bodies []string
	for _, p := range a.Patterns {
		ids = append(ids, p.ID)
		bodies = append(bodies, p.Body)
	}
	if !slices.Equal(ids, []string{"$s1", "$h1", "$r", "$x"}) ||
		!slices.Equal(bodies, []string{`"krnl32.dll"`, "{ 8B 45 ?? [2-4] ( 01 | 02 ) 89 }", "/ab+c/i", `"key"`}) {
		t.Fatalf("patterns %v %v", ids, bodies)
	}
	if !slices.Equal(a.Patterns[0].Mods, []string{"ascii", "wide"}) || !slices.Equal(a.Patterns[3].Mods, []string{"xor"}) || a.Patterns[1].Line != 8 {
		t.Fatalf("mods %+v", a.Patterns)
	}
	if !slices.Equal(a.GuardTerms, []string{"is_pe_dll", "filesize < 2MB", "helper"}) {
		t.Fatalf("guard terms %q", a.GuardTerms)
	}
	if ps[2].GuardTerms != nil || len(ps[2].Patterns) != 0 {
		t.Fatalf("B: %+v", ps[2])
	}
	if !slices.Equal(ps[3].GuardTerms, []string{"5 > filesize"}) {
		t.Fatalf("C: %q", ps[3].GuardTerms)
	}
	if _, _, ok := ps[2].Shadow(); ok {
		t.Fatal("B has no strings, so no shadow")
	}
	if _, _, ok := ps[0].Shadow(); ok {
		t.Fatal("a private rule has no shadow")
	}
	name, text, ok := a.Shadow()
	if !ok || name != "A__nearmiss" || !strings.Contains(text, "is_pe_dll\n        and filesize < 2MB\n        and helper\n        and any of them") {
		t.Fatalf("%s\n%s", name, text)
	}
}

func FuzzParseRules(f *testing.F) {
	f.Add(partsSrc)
	f.Add(`rule X { strings: $ = { 00 } $ = "a" condition: any of them }`)
	f.Add(`rule Y { strings: $a = condition: $a }`)
	f.Add(`rule Z { strings: $a = { 01 ( 02 | { 03 } ) condition: $a }`)
	f.Fuzz(func(t *testing.T, src string) {
		ps, err := ParseRules(src)
		if err != nil {
			return
		}
		for _, p := range ps {
			for _, d := range p.Patterns {
				if d.ID == "" || d.ID[0] != '$' {
					t.Fatalf("bad pattern id %q", d.ID)
				}
			}
			if name, text, ok := p.Shadow(); ok && (!strings.HasPrefix(text, "rule "+name) || !strings.Contains(text, "any of them")) {
				t.Fatalf("bad shadow %q", text)
			}
			if p.Start < 0 || p.End > len(src) || p.Start > p.End {
				t.Fatalf("range %d..%d of %d", p.Start, p.End, len(src))
			}
		}
		// Renaming a rule renames it and only it (the A/B diff's variants).
		if len(ps) > 0 {
			out, err := RenameRule(src, ps[0].Name, ps[0].Name+"__vB")
			if err != nil {
				t.Fatalf("rename %s: %v", ps[0].Name, err)
			}
			qs, err := ParseRules(out)
			if err != nil || len(qs) != len(ps) || qs[0].Name != ps[0].Name+"__vB" {
				t.Fatalf("after rename: %v %+v", err, qs)
			}
		}
	})
}

func TestCondTagsAndRename(t *testing.T) {
	ps, err := ParseRules(partsSrc)
	if err != nil {
		t.Fatal(err)
	}
	a := ps[1]
	if a.Cond != "is_pe_dll and filesize < 2MB and helper and 2 of them" || !slices.Equal(a.Tags, []string{"tag1"}) {
		t.Fatalf("cond %q tags %q", a.Cond, a.Tags)
	}
	if ps[2].Cond != "is_pe or is_elf" || ps[2].Tags != nil {
		t.Fatalf("B: %q %q", ps[2].Cond, ps[2].Tags)
	}
	// A string holding "rule A" and a reference to A elsewhere stay.
	src := "rule A { strings: $s = \"rule A\" condition: $s }\nrule B { condition: A }\n"
	got, err := RenameRule(src, "A", "A__vB")
	if err != nil {
		t.Fatal(err)
	}
	if got != "rule A__vB { strings: $s = \"rule A\" condition: $s }\nrule B { condition: A }\n" {
		t.Fatalf("%q", got)
	}
	if _, err := RenameRule(src, "C", "D"); err == nil {
		t.Fatal("renamed a missing rule")
	}
}
