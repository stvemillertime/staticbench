package rulesrc

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

const tricky = `import "pe"   // trailing comment
/* a comment with { braces } and "quotes" */
private rule helper_one { condition: filesize > 10 }

global rule g_size { condition: filesize < 50MB }
rule Wild_a { condition: true }
rule Wild_b { condition: Wild_a }

rule Tagged : tag1 tag2
{
  meta:
    note = "brace } in a string \" and an escaped quote {"
  strings:
    $re = /a\}b\/c{2}[}]/is   // regex with braces and an escaped slash
    $hex = { 4D 5A [2-4] ( 90 | CC ) ?? // comment inside hex
             00 }
    $txt = "x{y"
  condition:
    helper_one and $re and #hex > 0 and @txt[1] < filesize \ 2 and !txt[1] == 3 and
    pe.number_of_sections > 1 and 1 of (Wild_a, Wild_b) and any of ($*)
}
`

func TestSplitTricky(t *testing.T) {
	p, err := split(tricky)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.imports) != 1 || p.imports[0].Module != "pe" || p.imports[0].Line != 1 {
		t.Fatalf("imports = %+v", p.imports)
	}
	var names []string
	for _, r := range p.rules {
		names = append(names, r.Name)
	}
	if want := []string{"helper_one", "g_size", "Wild_a", "Wild_b", "Tagged"}; !slices.Equal(names, want) {
		t.Fatalf("rules = %v, want %v", names, want)
	}
	if !p.rules[0].Private || p.rules[0].Global || !p.rules[1].Global {
		t.Errorf("modifiers: %+v %+v", p.rules[0], p.rules[1])
	}
	tg := p.rules[4]
	if tg.Line != 9 {
		t.Errorf("Tagged line %d, want 9", tg.Line)
	}
	refs := map[Ref]bool{}
	for _, r := range tg.Refs {
		refs[r] = true
	}
	for _, want := range []Ref{{Name: "helper_one"}, {Name: "Wild_a"}, {Name: "Wild_b"}, {Name: "pe"}} {
		if !refs[want] {
			t.Errorf("Tagged refs %v lack %v", tg.Refs, want)
		}
	}
	if refs[Ref{Name: "number_of_sections"}] || refs[Ref{Name: "txt"}] || refs[Ref{Name: "hex"}] {
		t.Errorf("Tagged refs include a field or a pattern: %v", tg.Refs)
	}
	if strings.Contains(tg.Norm, "comment") {
		t.Errorf("Norm keeps comments: %s", tg.Norm)
	}
}

func TestNormIgnoresLayout(t *testing.T) {
	a, err := split("rule x { strings: $a = \"q\" condition: $a }")
	if err != nil {
		t.Fatal(err)
	}
	b, err := split("// header\nrule   x\n{\n  strings:\n\t$a = \"q\"   /* c */\n  condition:\n    $a\n}\n")
	if err != nil {
		t.Fatal(err)
	}
	if a.rules[0].Norm != b.rules[0].Norm {
		t.Fatalf("%q != %q", a.rules[0].Norm, b.rules[0].Norm)
	}
	c, _ := split("rule x { strings: $a = \"Q\" condition: $a }")
	if c.rules[0].Norm == a.rules[0].Norm {
		t.Fatal("string case change not reflected")
	}
}

// TestLogic: a rule's name, tags, meta section and comments are not what
// it matches; its modifiers, strings and condition are.
func TestLogic(t *testing.T) {
	logic := func(src string) string {
		t.Helper()
		p, err := split(src)
		if err != nil || len(p.rules) != 1 {
			t.Fatalf("split(%q) = %v, %v", src, p.rules, err)
		}
		return p.rules[0].Logic
	}
	base := logic(`rule x { meta: author = "a" strings: $a = "q" condition: $a }`)
	if want := `{ strings : $a = "q" condition : $a }`; base != want {
		t.Fatalf("logic = %q, want %q", base, want)
	}
	for name, src := range map[string]string{
		"renamed":       `rule y { meta: author = "a" strings: $a = "q" condition: $a }`,
		"tags":          `rule x : apt loader { meta: author = "a" strings: $a = "q" condition: $a }`,
		"meta edited":   `rule x { meta: author = "b" reference = "https://x" version = 3 strings: $a = "q" condition: $a }`,
		"no meta":       `rule x { strings: $a = "q" condition: $a }`,
		"comments":      "// why\nrule x {\n meta: author = \"a\" // who\n strings: $a = \"q\" /* the marker */\n condition: $a // any\n}",
		"meta key name": `rule x { meta: strings = "s" condition = true meta = 1 strings: $a = "q" condition: $a }`,
	} {
		if got := logic(src); got != base {
			t.Errorf("%s: logic = %q, want %q", name, got, base)
		}
	}
	for name, src := range map[string]string{
		"string":    `rule x { meta: author = "a" strings: $a = "Q" condition: $a }`,
		"modifier":  `rule x { meta: author = "a" strings: $a = "q" wide condition: $a }`,
		"condition": `rule x { meta: author = "a" strings: $a = "q" condition: $a and filesize < 10 }`,
		"private":   `private rule x { meta: author = "a" strings: $a = "q" condition: $a }`,
		"global":    `global rule x { meta: author = "a" strings: $a = "q" condition: $a }`,
	} {
		if got := logic(src); got == base {
			t.Errorf("%s: logic did not change", name)
		}
	}
	// A condition with no meta and no strings, and "for … : (…)" in it.
	if got := logic(`rule x { meta: a = 1 condition: for any i in (0..2) : (uint8(i) == 0) }`); got != `{ condition : for any i in ( 0 . . 2 ) : ( uint8 ( i ) = = 0 ) }` {
		t.Errorf("for-condition logic = %q", got)
	}
}

func TestSplitErrors(t *testing.T) {
	for _, src := range []string{
		"rule x { condition: true",
		"rule x { strings: $a = \"open",
		"/* never closed",
		"include \"other.yar\"",
		"import pe",
		"condition: true",
		"rule",
		"rule x { condition: filesize / 2 }", // '/' opens a regex, as in YARA-X
	} {
		if _, err := split(src); err == nil {
			t.Errorf("split(%q) accepted", src)
		}
	}
}

func TestStripImportsKeepsLines(t *testing.T) {
	src := "import \"pe\"\nimport \"math\"\nrule x { condition: true }\n"
	p, err := split(src)
	if err != nil {
		t.Fatal(err)
	}
	out := stripImports(src, p.imports)
	if strings.Contains(out, "import") || strings.Count(out, "\n") != strings.Count(src, "\n") || len(out) != len(src) {
		t.Fatalf("stripImports = %q", out)
	}
}

func FuzzSplit(f *testing.F) {
	f.Add(tricky)
	f.Add(DefaultPrelude)
	f.Add("rule a { strings: $ = /x\\/y/ condition: all of them }")
	f.Fuzz(func(t *testing.T, src string) {
		p, err := split(src)
		if err != nil {
			return
		}
		out := stripImports(src, p.imports)
		if len(out) != len(src) {
			t.Fatalf("stripImports changed the length")
		}
		for _, r := range p.rules {
			if r.Name == "" || r.Norm == "" {
				t.Fatalf("empty rule %+v", r)
			}
		}
	})
}

func TestDepOrder(t *testing.T) {
	files := []File{
		{Rel: "a.yar", Raw: "rule A { condition: Helper and Z }"},
		{Rel: "b.yar", Raw: "rule B { condition: true }"},
		{Rel: "helper.yar", Raw: "private rule Helper { condition: Deep }"},
		{Rel: "y/deep.yar", Raw: "rule Deep { condition: true }"},
		{Rel: "z.yar", Raw: "rule Z { condition: A or broken"},
	}
	var got []string
	for _, f := range depOrder(files) {
		got = append(got, f.Rel)
	}
	if want := "y/deep.yar helper.yar a.yar b.yar z.yar"; strings.Join(got, " ") != want {
		t.Errorf("order %v, want %s", got, want)
	}
	// Nothing names a later file: the same slice, in path order.
	same := files[1:2]
	if out := depOrder(same); &out[0] != &same[0] {
		t.Error("an ordered set was copied")
	}
	// A cycle ends, with every file kept once.
	cyc := []File{{Rel: "a.yar", Raw: "rule A { condition: B }"}, {Rel: "b.yar", Raw: "rule B { condition: A }"}}
	if out := depOrder(cyc); len(out) != 2 {
		t.Errorf("cycle: %v", out)
	}
}

// FuzzDepOrder: whatever the files hold, the order ends and keeps every
// file exactly once.
func FuzzDepOrder(f *testing.F) {
	f.Add("rule A { condition: B }\x00rule B { condition: A }\x00rule C { condition: C and A")
	f.Add("private rule H { condition: true }\x00rule A { condition: H }\x00")
	f.Fuzz(func(t *testing.T, s string) {
		var files []File
		for i, raw := range strings.Split(s, "\x00") {
			files = append(files, File{Rel: fmt.Sprintf("f%03d.yar", i), Raw: raw})
		}
		out := depOrder(files)
		if len(out) != len(files) {
			t.Fatalf("%d files in, %d out", len(files), len(out))
		}
		seen := map[string]bool{}
		for _, f := range out {
			if seen[f.Rel] {
				t.Fatalf("%s twice", f.Rel)
			}
			seen[f.Rel] = true
		}
	})
}
