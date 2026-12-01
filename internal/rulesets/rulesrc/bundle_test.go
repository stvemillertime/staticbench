package rulesrc

import (
	"slices"
	"strings"
	"testing"
)

func TestClosureAndMeta(t *testing.T) {
	src := &Source{Set: Set{Name: "prod"}, Prelude: File{Rel: PreludeRel, Raw: DefaultPrelude}, PreludeImports: []string{"pe", "elf", "macho", "dotnet", "math", "hash", "time"},
		Files: []File{
			{Rel: "a/A.yar", Raw: `import "pe"
private rule h2 { condition: h1 and math.entropy(0, 4) > 0 }
private rule h1 { condition: is_pe_dll }
rule A : t1 t2 {
    meta:
        author = "me"
        ttp = "T1055, T1027"
        version = 3
        neg = -5
        ok = true
    strings:
        $x = "meta = \"no\""
    condition:
        h2 and $x
}`},
			{Rel: "b/B.yar", Raw: `rule B { condition: A and hash.md5(0, 1) == "x" }
rule C { condition: is_elf }`},
		}}
	b, err := src.Closure([]string{"B"})
	if err != nil {
		t.Fatal(err)
	}
	if got, want := b.Names(), []string{"is_pe", "is_pe_dll", "h1", "h2", "A", "B"}; !slices.Equal(got, want) {
		t.Fatalf("closure %v, want %v", got, want)
	}
	if !slices.Equal(b.Imports, []string{"pe", "math", "hash"}) {
		t.Fatalf("imports %v", b.Imports)
	}
	std := b.Standalone("hdr")
	if !strings.HasPrefix(std, "// hdr\n\nimport \"pe\"\nimport \"math\"\nimport \"hash\"\n\nprivate rule is_pe ") || strings.Contains(std, "is_elf") {
		t.Fatalf("standalone:\n%s", std)
	}
	if body := b.Body(false); strings.Contains(body, "is_pe ") || !strings.HasPrefix(body, "private rule h1") {
		t.Fatalf("body:\n%s", body)
	}
	if _, err := src.Closure([]string{"is_pe"}); err == nil {
		t.Error("a prelude helper as a closure root")
	}
	if _, err := src.Closure([]string{"Nope"}); err == nil {
		t.Error("an unknown rule")
	}

	ms, err := ReadMeta(src.Files[0].Raw)
	if err != nil {
		t.Fatal(err)
	}
	if len(ms) != 3 || ms[2].Name != "A" || !ms[0].Private {
		t.Fatalf("%+v", ms)
	}
	a := ms[2]
	if a.Get("author") != "me" || a.Get("version") != "3" || a.Get("neg") != "-5" || a.Get("ok") != "true" || a.Get("x") != "" {
		t.Fatalf("meta %+v", a.Meta)
	}
	if !slices.Equal(a.All("ttp"), []string{"T1055", "T1027"}) || !slices.Equal(a.Tags, []string{"t1", "t2"}) {
		t.Fatalf("ttp %v tags %v", a.All("ttp"), a.Tags)
	}
	if len(a.Meta) != 5 {
		t.Fatalf("meta read past its section: %+v", a.Meta)
	}
	rules, err := src.ReadRules()
	if err != nil || len(rules) != 5 || src.Rules != nil {
		t.Fatalf("ReadRules %v %d (source changed: %v)", err, len(rules), src.Rules)
	}
}

func FuzzReadMeta(f *testing.F) {
	f.Add(partsSrc)
	f.Add(`rule A { meta: a = "x" b = 1 c = -2 d = true strings: $a = "y" condition: $a }`)
	f.Add(`rule A : t { meta: a = condition: true }`)
	f.Fuzz(func(t *testing.T, src string) {
		ms, err := ReadMeta(src)
		if err != nil {
			return
		}
		names, err := RuleNames(src)
		if err != nil || len(names) != len(ms) {
			t.Fatalf("ReadMeta found %d rules, RuleNames %v (%v)", len(ms), names, err)
		}
		for _, m := range ms {
			for _, kv := range m.Meta {
				_ = kv.Text()
			}
		}
		s := &Source{Set: Set{Name: "f"}, Prelude: File{Rel: PreludeRel, Raw: DefaultPrelude}, Files: []File{{Rel: "f.yar", Raw: src}}}
		if b, err := s.Closure(names); err == nil {
			_ = b.Standalone("x")
		}
	})
}
