package rulesets

import (
	"math"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"staticbench/internal/format"
	"staticbench/testdata/gen"
)

func TestGuards(t *testing.T) {
	fx := newFixture(t)
	fx.write(t, "drafts", "g.yar", `
private rule my_pe { condition: is_pe and filesize > 1KB }
global rule G { condition: filesize <= 0x100000 }
rule PE      { condition: is_pe }
rule DLL     { condition: is_pe_dll and filesize < 2MB }
rule DotNet  { strings: $a = "x" condition: $a and is_dotnet }
rule ELF     { condition: is_elf and 10 < filesize }
rule MachO   { condition: is_macho }
rule Either  { condition: is_pe or is_elf }
rule Paren   { strings: $a = "y" condition: (is_pe and $a) }
rule Nested  { strings: $a = "z" condition: my_pe and (is_pe or $a) }
rule Not     { condition: not is_pe }
rule Both    { condition: is_pe and is_elf }
rule Exact   { condition: filesize == 77 and is_elf }
rule Plain   { strings: $a = "q" condition: $a }
`)
	c := fx.mustCompile(t, "drafts")
	const mb = 1 << 20
	want := map[string]Guard{
		"G":      {Formats: nil, MaxSize: mb},
		"PE":     {Formats: []string{"pe"}, MaxSize: mb},
		"DLL":    {Formats: []string{"pe"}, MaxSize: mb},
		"DotNet": {Formats: []string{"pe"}, MaxSize: mb},
		"ELF":    {Formats: []string{"elf"}, MinSize: 11, MaxSize: mb},
		"MachO":  {Formats: []string{"macho"}, MaxSize: mb},
		"Either": {MaxSize: mb},
		"Paren":  {MaxSize: mb},
		"Nested": {Formats: []string{"pe"}, MinSize: 1025, MaxSize: mb},
		"my_pe":  {Formats: []string{"pe"}, MinSize: 1025, MaxSize: mb},
		"Not":    {MaxSize: mb},
		"Both":   {Formats: []string{}, MaxSize: mb},
		"Exact":  {Formats: []string{"elf"}, MinSize: 77, MaxSize: 77},
		"Plain":  {MaxSize: mb},
	}
	for _, r := range c.Rules {
		w, ok := want[r.Name]
		if !ok {
			t.Fatalf("unexpected rule %s", r.Name)
		}
		if !guardEq(r.Guard, w) {
			t.Errorf("%s: guard %+v (%s), want %+v", r.Name, r.Guard, r.Guard, w)
		}
	}
	if g := SetGuard(c.Rules); g.Formats != nil || g.MaxSize != mb || g.MinSize != 0 {
		t.Errorf("set guard %+v", g)
	}
	pe := []Rule{{Name: "a", Guard: Guard{Formats: []string{"pe"}, MaxSize: 10}},
		{Name: "b", Guard: Guard{Formats: []string{"elf"}, MinSize: 5, MaxSize: 20}},
		{Name: "p", Private: true, Guard: AnyFile()}}
	if g := SetGuard(pe); !guardEq(g, Guard{Formats: []string{"elf", "pe"}, MaxSize: 20}) {
		t.Errorf("union %+v", g)
	}
	if g := SetGuard(pe[2:]); g.Admits("pe", 1) || g.Admits("unknown", 0) {
		t.Errorf("a set with no public rule admits files: %+v", g)
	}
}

// An edited helper is no longer trusted: it narrows nothing.
func TestGuardEditedHelper(t *testing.T) {
	fx := newFixture(t)
	prelude := filepath.Join(fx.rulesets, ProdName, PreludeRel)
	edited := strings.Replace(DefaultPrelude, "uint32(0) == 0x464C457F", "uint32(0) == 0x464C457F or true", 1)
	if err := os.WriteFile(prelude, []byte(edited), 0o600); err != nil {
		t.Fatal(err)
	}
	fx.write(t, "drafts", "g.yar", "rule E { condition: is_elf }\nrule P { condition: is_pe }\n")
	c := fx.mustCompile(t, "drafts")
	if c.Rules[0].Guard.Narrowed() || !slices.Equal(c.Rules[1].Guard.Formats, []string{"pe"}) {
		t.Fatalf("guards %+v", c.Rules)
	}
}

// Every guard is a superset: no rule matches a file its guard excludes.
// The files are the generator's well-formed and malformed variants plus
// truncations, scanned for real.
func TestGuardSuperset(t *testing.T) {
	fx := newFixture(t)
	fx.write(t, "drafts", "g.yar", `
rule PE  { condition: is_pe }
rule DLL { condition: is_pe_dll }
rule NET { condition: is_dotnet }
rule ELF { condition: is_elf }
rule MAC { condition: is_macho }
rule Small { condition: filesize < 4KB and true }
`)
	c := fx.mustCompile(t, "drafts")
	pool := NewPool(c.Yara, 1, 0)
	defer pool.Close()
	guards := map[string]Guard{}
	for _, r := range c.Rules {
		guards[r.Name] = r.Guard
	}
	var files [][]byte
	for _, v := range gen.Wellformed() {
		files = append(files, v.Data)
	}
	for _, v := range gen.Malformed() {
		files = append(files, v.Data)
	}
	for _, f := range files[:len(files):len(files)] {
		for _, n := range []int{8, 20, 26, 64, 300} {
			if n < len(f) {
				files = append(files, f[:n])
			}
		}
	}
	checked := 0
	for i, f := range files {
		fi := format.Sniff(f)
		ms, err := pool.Scan(ctx, f)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range ms {
			g := guards[m.Identifier()]
			v := g.Check(fi.Format, int64(len(f)))
			if v == Skip || v == Check && !g.AdmitsData(f) {
				t.Errorf("file %d (%s, %d bytes) matched %s outside its guard %s", i, fi.Format, len(f), m.Identifier(), g)
			}
			checked++
		}
	}
	// AdmitsData agrees with the helpers on every file, both ways.
	for i, f := range files {
		ms, _ := pool.Scan(ctx, f)
		hit := map[string]bool{}
		for _, m := range ms {
			hit[m.Identifier()] = true
		}
		for name, fm := range map[string]string{"PE": "pe", "ELF": "elf", "MAC": "macho"} {
			if got := (Guard{Formats: []string{fm}, MaxSize: math.MaxInt64}).AdmitsData(f); got != hit[name] {
				t.Errorf("file %d: AdmitsData(%s) = %v, helper matched %v", i, fm, got, hit[name])
			}
		}
	}
	if checked < 20 {
		t.Fatalf("only %d matches checked", checked)
	}
}

func guardEq(a, b Guard) bool {
	if b.MaxSize == 0 {
		b.MaxSize = math.MaxInt64
	}
	if (a.Formats == nil) != (b.Formats == nil) {
		return false
	}
	return slices.Equal(a.Formats, b.Formats) && a.MinSize == b.MinSize && a.MaxSize == b.MaxSize
}
