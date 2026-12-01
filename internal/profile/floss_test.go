package profile

import (
	"testing"

	"staticbench/internal/evidence"
	"staticbench/internal/session"
)

// FLOSS's tags, sections and structures of a string are query fields:
// over the string and its occurrences.
func TestFLOSSStringFields(t *testing.T) {
	str := func(text string, kids ...map[string]string) *session.Entry {
		e := &session.Entry{Evidence: evidence.New(evidence.StringValueKey(evidence.EncASCII, text), "strx", text)}
		for _, m := range kids {
			e.Children = append(e.Children, evidence.Evidence{Kind: evidence.KindString, Source: "floss", Value: "static", Meta: m})
		}
		return e
	}
	api := str("RegOpenKeyExA", map[string]string{"tags": "#common #winapi", "section": ".idata", "structure": "import table"})
	two := str("two", map[string]string{"tags": "#capa", "section": ".text"}, map[string]string{"section": ".rdata"})
	plain := str("plain")
	for _, c := range []struct {
		src  string
		want []bool
	}{
		{`tags == "#winapi"`, []bool{true, false, false}},
		{`tags ~ "#c*"`, []bool{true, true, false}},
		{`has tags`, []bool{true, true, false}},
		{`section == ".rdata"`, []bool{false, true, false}},
		{`structure == "import table"`, []bool{true, false, false}},
		{`not has section`, []bool{false, false, true}},
	} {
		f, err := Compile(c.src)
		if err != nil {
			t.Fatalf("%s: %v", c.src, err)
		}
		for i, e := range []*session.Entry{api, two, plain} {
			if got := f.Match(e, nil); got != c.want[i] {
				t.Errorf("%s on %s = %v", c.src, e.Value, got)
			}
		}
	}
}

// A profile's strings.kinds may say dotnet for the kind stored as us:
// the lens keeps a .NET user string either way.
func TestStringKindDotnet(t *testing.T) {
	us := &session.Entry{Evidence: evidence.New(evidence.StringValueKey(evidence.EncUTF16LE, "http://gate"), "strx", "http://gate")}
	us.Meta = map[string]string{"type": "us", "encoding": evidence.EncUTF16LE}
	plain := &session.Entry{Evidence: evidence.New(evidence.StringValueKey(evidence.EncASCII, "plain"), "strx", "plain")}
	plain.Meta = map[string]string{"type": "static", "encoding": evidence.EncASCII}
	for _, kind := range []string{"dotnet", "us"} {
		p := &Profile{ID: "k", Strings: StringOpts{Kinds: []string{kind}}}
		if err := p.Validate(); err != nil {
			t.Fatalf("kinds = [%s]: %v", kind, err)
		}
		l, err := NewLens(p, nil)
		if err != nil {
			t.Fatal(err)
		}
		if !l.Keep(us, nil) || l.Keep(plain, nil) {
			t.Errorf("kinds = [%s]: user string kept %v, plain kept %v", kind, l.Keep(us, nil), l.Keep(plain, nil))
		}
	}
	if err := (&Profile{ID: "k", Strings: StringOpts{Kinds: []string{"net"}}}).Validate(); err == nil {
		t.Error("an unknown kind validated")
	}
}
