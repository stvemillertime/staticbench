package cart

import (
	"crypto/md5" //nolint:gosec // the Rich hash is md5 by convention
	"encoding/binary"
	"encoding/hex"
	"strings"
	"testing"

	yara_x "github.com/VirusTotal/yara-x/go"

	"staticbench/internal/evidence"
	"staticbench/internal/rulesets"
	"staticbench/testdata/gen"
)

// matches compiles cond as a rule's condition against the default
// prelude and reports whether it matches data.
func matches(t *testing.T, cond string, data []byte) bool {
	t.Helper()
	rules, err := yara_x.Compile(rulesets.DefaultPrelude + "\nrule t {\n condition:\n  " + cond + "\n}")
	if err != nil {
		t.Fatalf("%s does not compile: %v", cond, err)
	}
	res, err := rules.Scan(data)
	if err != nil {
		t.Fatal(err)
	}
	return len(res.MatchingRules()) > 0
}

// TestBytesFeatureRulesMatch: a feature of a bytes field whose key holds
// decoded UTF-16 text or hex becomes a condition on the bytes YARA-X
// holds, and the rule matches the file it came from.
func TestBytesFeatureRulesMatch(t *testing.T) {
	rlo := "invoice\xe2\x80\xaefdp.exe"
	dotnet, _ := gen.DotNet(gen.DotNetSpec{
		UserStrings:    []string{"Form1", rlo, " pad "},
		PublicKeyToken: []byte{0xb7, 0x7a, 0x5c, 0x56, 0x19, 0x34, 0xe0, 0x89},
	})
	named := gen.PE(gen.Resource(10, 1, 1033, []byte("data")), gen.ResourceNames(5))
	asm, _ := gen.Assembly(gen.DotNetAssembly()) // The native parser's values, now with spans
	cases := []struct {
		path, value string
		data        []byte
		want        bool
	}{
		{"dotnet.user_strings", "Form1", dotnet, true},
		{"dotnet.user_strings", rlo, dotnet, true},
		{"dotnet.user_strings", "Form2", dotnet, false},
		{"dotnet.user_strings", "F\x00o\x00r\x00m\x001\x00", dotnet, true}, // a key from before features/5
		{"dotnet.assembly_refs.public_key_or_token", "b77a5c561934e089", dotnet, true},
		{"dotnet.assembly_refs.public_key_or_token", "b77a5c561934e08a", dotnet, false},
		{"dotnet.user_strings", "oeh", asm, true},
		{"dotnet.user_strings", "Привет", asm, true},
		{"dotnet.user_strings", "evil\u202etxt.exe", asm, true},
		{"dotnet.user_strings", "oeh!", asm, false},
		{"dotnet.classes.methods.name", "Main", asm, true},
		{"dotnet.resources.name", "Sb.Gen.payload.bin", asm, true},
		{"pe.resources.name_string", "ABCDE", named, true},
		{"pe.resources.name_string", "ABCDF", named, false},
	}
	for _, c := range cases {
		cond, _, problem := FeatureCondition(c.path, c.value)
		if problem != "" {
			t.Errorf("%s=%q: %s", c.path, c.value, problem)
			continue
		}
		if got := matches(t, cond, c.data); got != c.want {
			t.Errorf("%s=%q: %s matches %v, want %v", c.path, c.value, cond, got, c.want)
		}
	}

	// " pad " is keyed trimmed, "pad": the evidence's Meta["raw"] gives
	// the cart the bytes the key lost.
	k := must(evidence.FeatureKey("dotnet.user_strings", "pad"))
	pk, _ := evidence.ParseKey(k)
	ev := evidence.New(pk, "dotnet", " pad ")
	ev.Meta = map[string]string{"path": "dotnet.user_strings", "raw": "20007000610064002000"}
	items := Build([]evidence.CartItem{det(1, k, nil)}, env(dotnet, []evidence.Evidence{ev}, nil))
	if len(items) != 1 || items[0].Snippet == "" || !matches(t, items[0].Snippet, dotnet) {
		t.Errorf("trimmed user string: %+v", items)
	}
	if cond, _, _ := FeatureCondition("dotnet.user_strings", "pad"); matches(t, cond, dotnet) {
		t.Errorf("%s matched without the raw bytes", cond)
	}
}

// TestRichConditionsMatch: the parser's Rich hash and Rich tool are
// conditions on YARA-X's fields, and the rule matches the file they came
// from and no file of another toolchain.
func TestRichConditionsMatch(t *testing.T) {
	tools := []gen.RichTool{{ID: 0x0109, Build: 33140, Count: 7}, {ID: 0x0105, Build: 33140, Count: 21}}
	with := gen.PE(gen.Rich(tools...))
	other := gen.PE(gen.Rich(gen.RichTool{ID: 0x0109, Build: 33523, Count: 7}))
	plain := gen.PE()
	// The decoded header: "DanS", three zero words, then each entry.
	clear := append([]byte("DanS"), make([]byte, 12)...)
	for _, tl := range tools {
		clear = binary.LittleEndian.AppendUint32(clear, uint32(tl.ID)<<16|uint32(tl.Build))
		clear = binary.LittleEndian.AppendUint32(clear, tl.Count)
	}
	sum := md5.Sum(clear) //nolint:gosec // the Rich hash is md5 by convention
	cases := []struct {
		path, value string
		data        []byte
		want        bool
	}{
		{RichHashPath, hex.EncodeToString(sum[:]), with, true},
		{RichHashPath, hex.EncodeToString(sum[:]), other, false},
		{RichHashPath, hex.EncodeToString(sum[:]), plain, false},
		{RichToolPath, "265:33140", with, true},
		{RichToolPath, "261:33140", with, true},
		{RichToolPath, "265:33140", other, false}, // the id with another build
		{RichToolPath, "265:33523", with, false},
		{RichToolPath, "265:33140", plain, false},
	}
	for _, c := range cases {
		cond, mod, problem := FeatureCondition(c.path, c.value)
		if problem != "" || mod != "pe" {
			t.Errorf("%s=%q: %q %s", c.path, c.value, mod, problem)
			continue
		}
		if got := matches(t, cond, c.data); got != c.want {
			t.Errorf("%s=%q: %s matches %v, want %v", c.path, c.value, cond, got, c.want)
		}
	}
	// The hash's condition names two modules: a prelude without hash is
	// warned about, one with both is not.
	k := must(evidence.FeatureKey(RichHashPath, hex.EncodeToString(sum[:])))
	e := env(with, nil, nil)
	if it := Build([]evidence.CartItem{det(1, k, nil)}, e); len(it) != 1 || it[0].Snippet == "" || it[0].Problem != "" || it[0].Warn != "" {
		t.Errorf("rich hash in the cart: %+v", it)
	}
	e.Imports = []string{"pe"}
	if it := Build([]evidence.CartItem{det(1, k, nil)}, e); len(it) != 1 || !strings.Contains(it[0].Warn, "module hash") {
		t.Errorf("rich hash without hash imported: %+v", it)
	}
}
