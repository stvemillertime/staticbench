package cart

import (
	"strings"
	"testing"
)

const appendRule = `rule X
{
    meta:
        author = "sm"
    strings:
        $a = "one" ascii
    condition:
        $a
}
`

func TestAppendTo(t *testing.T) {
	items := []Item{
		{ID: 1, Kind: KindString, Snippet: `$s1 = "krnl32.dll" ascii`, Body: `"krnl32.dll"`, Mods: []string{"ascii"}},
		{ID: 2, Kind: KindHex, Snippet: `$h1 = { 6B 72 }`, Body: `{ 6B 72 }`},
		{ID: 3, Kind: KindFeature, Snippet: `pe.imphash() == "ea96"`},
		{ID: 4, Kind: KindRule, Snippet: "rule Y { condition: true }"},
		{ID: 5, Kind: KindString, Pending: "hashing…"},
	}
	out, res, err := AppendTo(appendRule, items)
	if err != nil {
		t.Fatal(err)
	}
	if res.Strings != 2 || res.Conds != 1 || res.Skipped != 2 || !res.Widened {
		t.Errorf("res %+v", res)
	}
	for _, want := range []string{
		"        $a = \"one\" ascii\n        $cart_1 = \"krnl32.dll\" ascii  // F-0001\n        $cart_2 = { 6B 72 }  // F-0002\n    condition:\n",
		"        (($a) or any of ($cart_*))\n        and pe.imphash() == \"ea96\"\n}\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("no %q in\n%s", want, out)
		}
	}
	// Again: the rule has them, and the names do not clash.
	if _, res, err := AppendTo(out, items[:3]); err == nil || res.Had != 3 {
		t.Errorf("added twice: %+v %v", res, err)
	}
	out2, res, err := AppendTo(out, []Item{{ID: 6, Kind: KindString, Body: `"two"`, Snippet: `$s2 = "two"`}})
	if err != nil || res.Widened || !strings.Contains(out2, `$cart_3 = "two"  // F-0006`) {
		t.Errorf("third string: %+v %v\n%s", res, err, out2)
	}
	// A rule with no strings section gets one; one with no condition is refused.
	out, _, err = AppendTo("rule Z { condition: filesize < 1MB }", items[:1])
	if err != nil || !strings.Contains(out, "strings:\n        $cart_1 = \"krnl32.dll\" ascii") || !strings.Contains(out, "(filesize < 1MB) or any of ($cart_*)") {
		t.Errorf("no strings section: %v\n%s", err, out)
	}
	if _, _, err := AppendTo("rule Z { }", items[:1]); err == nil {
		t.Error("a rule with no condition took an item")
	}
	if _, _, err := AppendTo(appendRule, items[3:]); err == nil {
		t.Error("a rule copy was added")
	}
}

func FuzzAppendTo(f *testing.F) {
	f.Add(appendRule, `"x"`, "ascii")
	f.Add("rule Z { condition: true }", `{ 4D 5A }`, "")
	f.Add("condition: } condition:", "", "")
	f.Fuzz(func(t *testing.T, text, body, mod string) {
		items := []Item{
			{ID: 1, Kind: KindString, Body: body, Snippet: "$s1 = " + body, Mods: []string{mod}},
			{ID: 2, Kind: KindFeature, Snippet: body},
		}
		out, res, err := AppendTo(text, items)
		if err == nil && (res.Added() == 0 || out == "") {
			t.Fatalf("no error and nothing added: %+v", res)
		}
	})
}
