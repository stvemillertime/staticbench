package cart

import (
	"crypto/sha256"
	"fmt"
	"slices"
	"strings"
	"testing"

	yara_x "github.com/VirusTotal/yara-x/go"

	"staticbench/internal/evidence"
	"staticbench/internal/rulesets"
)

var sample = evidence.BufferID{1, 2, 3}

// fixture is a synthetic sample: 4 KiB of a counting pattern.
func fixture() []byte {
	b := make([]byte, 4096)
	for i := range b {
		b[i] = byte(i * 7)
	}
	return b
}

func must(k evidence.Key, err error) string {
	if err != nil {
		panic(err)
	}
	return k.String()
}

func strEv(enc, text, typ string) evidence.Evidence {
	e := evidence.New(evidence.StringValueKey(enc, text), "strx", text)
	e.Meta = map[string]string{"encoding": enc, "type": typ}
	return e
}

// env serves data, evs and one rule source.
func env(data []byte, evs []evidence.Evidence, rules map[string]*RuleSource) Env {
	idx := map[string]*evidence.Evidence{}
	for i := range evs {
		idx[evs[i].Key] = &evs[i]
	}
	return Env{
		Sample:   sample,
		Evidence: func(k string) (*evidence.Evidence, bool) { e, ok := idx[k]; return e, ok },
		Read: func(sp evidence.Span) ([]byte, bool) {
			if !sp.Valid(int64(len(data))) {
				return nil, false
			}
			return data[sp.Offset:sp.End()], true
		},
		Rule: func(k string) (*RuleSource, bool, string) {
			if r, ok := rules[k]; ok {
				return r, false, ""
			}
			return nil, false, "no such rule"
		},
	}
}

func det(id evidence.CartID, key string, sp *evidence.Span) evidence.CartItem {
	return evidence.CartItem{ID: id, Key: key, Span: sp}
}

func TestBuildKinds(t *testing.T) {
	data := fixture()
	ascii := strEv(evidence.EncASCII, `%s\stager.dll`, "static")
	wide := strEv(evidence.EncUTF16LE, "kernel32", "static")
	wideU := strEv(evidence.EncUTF16LE, "naïve", "static")
	utf8 := strEv(evidence.EncUTF8, "naïve\"q", "static")
	dec := strEv(evidence.EncASCII, "decoded-c2.example", "decoded")
	blob := data[0x400:0x800]
	selBlob := evidence.SelectionKey(blob).String()
	imp := must(evidence.FeatureKey("pe.imphash", "f34d5f2d4577ed6d9ceec516c1f5a744"))
	rule := must(evidence.YaraKey("prod", "MAL_X"))
	capa := must(evidence.CapaKey("encrypt data using RC4"))
	sbk := must(evidence.FeatureKey("sb.pe.overlay_entropy", "7.9"))
	evs := []evidence.Evidence{ascii, wide, wideU, utf8, dec}
	rules := map[string]*RuleSource{rule: {Text: "rule MAL_X { condition: true }", File: "x.yar", Line: 3}}
	picked := []evidence.CartItem{
		det(1, ascii.Key, nil),
		det(3, wide.Key, nil),
		det(4, "", &evidence.Span{BufferID: sample, Offset: 0x10, Length: 8, Label: "selection"}),
		det(5, selBlob, &evidence.Span{BufferID: sample, Offset: 0x400, Length: 0x400, Label: "selection"}),
		det(6, "", &evidence.Span{BufferID: sample, Offset: 0x400, Length: 0x400, Label: "selection"}),
		det(7, imp, nil),
		det(8, rule, nil),
		det(9, capa, nil),
		det(10, "", &evidence.Span{BufferID: evidence.BufferID{9}, Label: "sample"}),
		det(11, sbk, nil),
		det(12, wideU.Key, nil),
		det(13, utf8.Key, nil),
		det(14, dec.Key, nil),
		det(15, "", &evidence.Span{BufferID: sample, Offset: 0x20, Length: 1, Label: "byte"}),
		{ID: 16, Key: ascii.Key, Span: &evidence.Span{BufferID: sample, Offset: 0, Length: 1}},
		det(17, evidence.StringValueKey(evidence.EncASCII, "not yet").String(), nil),
	}
	items := Build(picked, env(data, evs, rules))
	want := []struct {
		id      evidence.CartID
		kind    Kind
		snippet string
		state   string // "p" pending, "x" problem, "w" warning, "" clean
	}{
		{1, KindString, `$s1 = "%s\\stager.dll" ascii`, ""},
		{3, KindString, `$s2 = "kernel32" wide`, ""},
		{4, KindHex, "$h1 = " + HexPattern(data[0x10:0x18]), ""},
		{5, KindBlob, fmt.Sprintf(`hash.sha256(0x400, 1024) == "%x"`, sha256.Sum256(blob)), "w"},
		{6, KindBlob, "", "p"},
		{7, KindFeature, `pe.imphash() == "f34d5f2d4577ed6d9ceec516c1f5a744"`, ""},
		{8, KindRule, "// copy of yara:prod/MAL_X (x.yar:3)\nrule MAL_X { condition: true }", ""},
		{9, KindCapa, "", "x"},
		{10, KindOther, "", "x"},
		{11, KindFeature, "", "x"},
		{12, KindString, "$s3 = " + HexPattern([]byte("n\x00a\x00\xef\x00v\x00e\x00")), "w"},
		{13, KindString, `$s4 = "na\xC3\xAFve\"q"`, ""},
		{14, KindString, `$s5 = "decoded-c2.example" ascii`, "w"},
		{15, KindHex, "$h2 = " + HexPattern(data[0x20:0x21]), "w"},
		{16, KindString, `$s1 = "%s\\stager.dll" ascii`, "w"},
		{17, KindString, "", "p"},
	}
	if len(items) != len(want) {
		t.Fatalf("%d items, want %d: %+v", len(items), len(want), items)
	}
	for i, w := range want {
		it := items[i]
		if it.ID != w.id || it.Kind != w.kind || it.Snippet != w.snippet {
			t.Errorf("item %d: %v %v %q, want %v %v %q", i, it.ID, it.Kind, it.Snippet, w.id, w.kind, w.snippet)
		}
		state := ""
		switch {
		case it.Pending != "":
			state = "p"
		case it.Problem != "":
			state = "x"
		case it.Warn != "":
			state = "w"
		}
		if state != w.state {
			t.Errorf("%v: state %q (pending %q problem %q warn %q), want %q", it.ID, state, it.Pending, it.Problem, it.Warn, w.state)
		}
	}
	if s := Summary(items[:3]); s != `$s1 %s\stager.d…, $s2 kernel32, $h1 70777E85…` {
		t.Errorf("summary %q", s)
	}
	if items[0].Section() != SecStrings || items[3].Section() != SecCondition || items[6].Section() != SecRule || items[7].Section() != SecNone {
		t.Error("sections")
	}
}

func TestFeatureConditions(t *testing.T) {
	cases := []struct{ path, value, want string }{
		{"pe.number_of_sections", "7", "pe.number_of_sections == 7"},
		{"pe.sections.name", ".ndata", `for any section in pe.sections : (section.name == ".ndata")`},
		{"pe.machine", "MACHINE_AMD64", "pe.machine == pe.MACHINE_AMD64"},
		{"pe.machine", "34404", "pe.machine == 34404"},
		{"pe.is_signed", "true", "pe.is_signed"},
		{"pe.is_signed", "false", "not pe.is_signed"},
		{"pe.imports", "kernel32.dll!VirtualAlloc", `pe.imports("kernel32.dll", "VirtualAlloc")`},
		{"pe.imports", "ws2_32.dll!ord23", `pe.imports("ws2_32.dll", 23)`},
		{"pe.version_info", "CompanyName=Evil Corp", `pe.version_info["CompanyName"] == "Evil Corp"`},
		{"pe.dll_name", "bench.dll", `pe.dll_name iequals "bench.dll"`},
		{"pe.timestamp", "2024-03", "(pe.timestamp >= 1709251200 and pe.timestamp < 1711929600)"},
		{"pe.signatures.certificates.issuer", "CN=x", `for any signature in pe.signatures : (for any certificate in signature.certificates : (certificate.issuer == "CN=x"))`},
		{"pe.rich_signature.tools.toolid", "260", `for any tool in pe.rich_signature.tools : (tool.toolid == 260)`},
		{"dotnet.guids", "a-b", `for any guid in dotnet.guids : (guid == "a-b")`},
		{"elf.type", "ET_EXEC", "elf.type == elf.ET_EXEC"},
		{"macho.dylibs.name", "libz.dylib", `for any dylib in macho.dylibs : (dylib.name == "libz.dylib")`},
		{"macho.imports", "_dlsym", `for any imports_i in macho.imports : (imports_i == "_dlsym")`}, // not "import", a keyword
		{"pe.entry_point", "4096", "pe.entry_point == 4096"},
		// The parser's Rich facts that YARA-X can test.
		{"sb.pe.rich.hash", "0189C6E3b3eaece505b8a236df16d329", `hash.md5(pe.rich_signature.clear_data) == "0189c6e3b3eaece505b8a236df16d329"`},
		{"sb.pe.rich.tool", "148:21022", "pe.rich_signature.toolid(148, 21022) > 0"},
	}
	for _, c := range cases {
		got, mod, err := FeatureCondition(c.path, c.value)
		if err != "" || got != c.want {
			t.Errorf("%s=%s: %q (%s), want %q", c.path, c.value, got, err, c.want)
		}
		if mod == "" {
			t.Errorf("%s: no module", c.path)
		}
	}
	// An engine plugin's feature has no YARA-X field either, and the
	// message names the plugin.
	if got, mod, err := FeatureCondition("plugin.my_eng.config.c2", "10.0.0.1"); got != "" || mod != "plugin" || err != "plugin.my_eng.config.c2 comes from the plugin my_eng and has no YARA-X field: put its bytes in the cart instead" {
		t.Errorf("a plugin's feature: %q %q %q", got, mod, err)
	}
	if got, _, err := FeatureCondition("sb.pe.rich.checksum_valid", "false"); got != "" || !strings.Contains(err, "cannot be a rule's condition") || strings.Contains(err, "put its bytes") {
		t.Errorf("checksum_valid: %q %q", got, err)
	}
	for _, c := range [][2]string{{"sb.pe.rich.hash", "nothex"}, {"sb.pe.rich.hash", "0189"}, {"sb.pe.rich.tool", "148"}, {"sb.pe.rich.tool", "148:x"}, {"sb.pe.rich.tool", "70000:1"}, {"sb.pe.x", "1"}, {"pe.nope", "1"}, {"pe.number_of_sections", "seven"}, {"pe.machine", "NOT_A_MACHINE"}, {"pe.sections", "x"}, {"pe.version_info", "novalue"}} {
		if got, _, err := FeatureCondition(c[0], c[1]); err == "" {
			t.Errorf("%s=%s rendered %q", c[0], c[1], got)
		}
	}
}

// TestSnippetsCompile compiles every rendered snippet with YARA-X against
// the default prelude: strings and hex as a rule's strings, conditions as
// its condition, rule copies as they are.
func TestSnippetsCompile(t *testing.T) {
	data := fixture()
	var picked []evidence.CartItem
	var evs []evidence.Evidence
	add := func(k string, sp *evidence.Span) {
		picked = append(picked, det(evidence.CartID(len(picked)+1), k, sp))
	}
	for _, e := range []evidence.Evidence{
		strEv(evidence.EncASCII, `quote " back \ tab	end`, "static"),
		strEv(evidence.EncUTF16LE, "kernel32", "static"),
		strEv(evidence.EncUTF16LE, "naïve ☃ 𝄞", "static"),
		strEv(evidence.EncUTF8, "naïve\x01\xff", "static"),
	} {
		evs = append(evs, e)
		add(e.Key, nil)
	}
	add("", &evidence.Span{BufferID: sample, Offset: 0, Length: 256})
	blob := data[0x100:0x500]
	add(evidence.SelectionKey(blob).String(), &evidence.Span{BufferID: sample, Offset: 0x100, Length: 0x400})
	for _, c := range [][2]string{
		{"pe.imphash", "f34d5f2d4577ed6d9ceec516c1f5a744"},
		{"pe.number_of_sections", "7"},
		{"pe.sections.name", ".ndata"},
		{"pe.sections.raw_data_size", "512"},
		{"pe.machine", "MACHINE_AMD64"},
		{"pe.subsystem", "SUBSYSTEM_WINDOWS_GUI"},
		{"pe.is_signed", "false"},
		{"pe.imports", "kernel32.dll!VirtualAlloc"},
		{"pe.imports", "ws2_32.dll!ord23"},
		{"pe.version_info", "CompanyName=Evil \"Corp\""},
		{"pe.dll_name", "bench.dll"},
		{"pe.timestamp", "2024-03"},
		{"pe.signatures.certificates.issuer", "CN=x"},
		{"pe.signatures.countersignatures.chain.not_after", "2030-01"},
		{"pe.rich_signature.tools.toolid", "260"},
		{"pe.resources.type", "RESOURCE_TYPE_ICON"},
		{"pe.import_details.library_name", "kernel32.dll"},
		{"pe.export_details.name", "Run"},
		{"pe.overlay.size", "4096"},
		{"pe.os_version.major", "6"},
		{"dotnet.guids", "a-b"},
		{"dotnet.assembly.name", "x"},
		{"dotnet.classes.methods.name", "Main"},
		{"elf.type", "ET_EXEC"},
		{"elf.sections.name", ".text"},
		{"elf.symtab.name", "main"},
		{"macho.dylibs.name", "libz.dylib"},
		{"macho.imports", "_dlsym"},
		{"macho.cputype", "16777223"},
	} {
		k, err := evidence.FeatureKey(c[0], c[1])
		if err != nil {
			t.Fatal(err)
		}
		add(k.String(), nil)
	}
	rule := must(evidence.YaraKey("prod", "MAL_Copy"))
	add(rule, nil)
	rules := map[string]*RuleSource{rule: {Text: "rule MAL_Copy : tag1 {\n  strings:\n    $a = \"x\"\n  condition:\n    is_pe and $a\n}", File: "c.yar", Line: 1}}
	items := Build(picked, env(data, evs, rules))
	if len(items) != len(picked) {
		t.Fatalf("%d items for %d picked", len(items), len(picked))
	}
	for _, it := range items {
		if it.Snippet == "" {
			t.Errorf("%v (%s): no snippet: pending %q problem %q", it.ID, it.Key, it.Pending, it.Problem)
			continue
		}
		var src string
		switch it.Section() {
		case SecStrings:
			src = fmt.Sprintf("rule t {\n strings:\n  %s\n condition:\n  %s\n}", it.Snippet, it.Var)
		case SecCondition:
			src = fmt.Sprintf("rule t {\n condition:\n  %s\n}", it.Snippet)
		case SecRule:
			src = it.Snippet
		}
		if _, err := yara_x.Compile(rulesets.DefaultPrelude + "\n" + src); err != nil {
			t.Errorf("%v (%s) does not compile: %v\n%s", it.ID, it.Key, err, src)
		}
	}
}

func TestQuote(t *testing.T) {
	if got := Quote([]byte("a\"b\\c\td\ne\rf\x00\x7f\x80")); got != `"a\"b\\c\td\ne\rf\x00\x7F\x80"` {
		t.Errorf("Quote = %s", got)
	}
	if got := HexPattern([]byte{0x4d, 0x5a, 0}); got != "{ 4D 5A 00 }" {
		t.Errorf("HexPattern = %s", got)
	}
	if !strings.HasPrefix(shortHex(fixture()[:8]), "00070E15") {
		t.Error(shortHex(fixture()[:8]))
	}
}

func TestMaskedItems(t *testing.T) {
	sp := func(off, n int64) *evidence.Span {
		return &evidence.Span{BufferID: sample, Offset: off, Length: n, Label: "fn sub_1000"}
	}
	masked := func(f evidence.CartItem, lvl string) evidence.CartItem { f.Mask = lvl; return f }
	picked := []evidence.CartItem{
		masked(det(1, "", sp(0x10, 16)), "operands"),
		masked(det(2, "", sp(0x10, 16)), "operands"), // the same pattern reuses $h1
		masked(det(3, "", sp(0x10, 4000)), "operands"),
		masked(det(4, "", sp(0x20, 8)), "addresses"),
		det(5, "", sp(0x10, 16)), // plain bytes: unmasked hex
	}
	var asked []string
	env := Env{Sample: sample, Size: 1 << 16,
		Read: func(s evidence.Span) ([]byte, bool) { return make([]byte, s.Length), true },
		Masked: func(ss []evidence.Span, lvl string) (string, string, bool) {
			s := ss[0]
			asked = append(asked, lvl)
			if s.Offset == 0x20 {
				return "", "not code: @0x20 is in .rdata", false
			}
			return "{ 55 48 8B ?? }", "3 of 16 bytes wildcarded", true
		}}
	items := Build(picked, env)
	if len(items) != 5 {
		t.Fatalf("%d items", len(items))
	}
	if it := items[0]; it.Kind != KindHex || it.Snippet != "$h1 = { 55 48 8B ?? }" || !strings.Contains(it.Warn, "disasm-masked (operands)") || it.Short != "$h1 masked 16 B" {
		t.Errorf("masked: %+v", it)
	}
	if it := items[1]; it.Var != "$h1" || !strings.Contains(it.Warn, "same pattern") {
		t.Errorf("dup: %+v", it)
	}
	if it := items[2]; it.Problem == "" || !strings.Contains(it.Problem, "at most 2048") {
		t.Errorf("long: %+v", it)
	}
	if it := items[3]; it.Problem != "not code: @0x20 is in .rdata" {
		t.Errorf("not code: %+v", it)
	}
	if it := items[4]; it.Snippet != "$h2 = { 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 }" {
		t.Errorf("plain: %+v", it)
	}
	if len(asked) != 3 || asked[2] != "addresses" {
		t.Errorf("asked %v", asked)
	}
	env.Masked = nil
	if it := Build(picked[:1], env)[0]; !strings.Contains(it.Problem, "decoder") {
		t.Errorf("no masker: %+v", it)
	}
}

// A masked item with parts (a function's blocks) writes those, not the
// whole of its span, and its size is theirs. Parts
// further than a pattern's jump from the rest are left out and said;
// parts outside the span are a problem.
func TestMaskedParts(t *testing.T) {
	part := func(off, n int64) evidence.Span {
		return evidence.Span{BufferID: sample, Offset: off, Length: n, Label: "fn sub_1000"}
	}
	span := part(0x100, 0x3000)
	item := func(parts ...evidence.Span) evidence.CartItem {
		return evidence.CartItem{ID: 1, Span: &span, Mask: "operands", Parts: parts}
	}
	var asked [][]evidence.Span
	env := Env{Sample: sample, Size: 1 << 16,
		Masked: func(ss []evidence.Span, _ string) (string, string, bool) {
			asked = append(asked, ss)
			return "{ 55 [6-12] C3 }", "4 of 24 bytes wildcarded, 1 jump", true
		}}
	near, far := []evidence.Span{part(0x100, 0x40), part(0x150, 0x20)}, part(0x2f00, 0x30)
	it := Build([]evidence.CartItem{item(near...)}, env)[0]
	if it.Problem != "" || it.Short != "$h1 masked 96 B" || len(asked) != 1 || !slices.Equal(asked[0], near) || strings.Contains(it.Warn, "not in it") {
		t.Errorf("parts: %+v, asked %+v", it, asked)
	}
	it = Build([]evidence.CartItem{item(append(slices.Clone(near), far)...)}, env)[0]
	if it.Problem != "" || len(asked) != 2 || !slices.Equal(asked[1], near) || !strings.Contains(it.Warn, "48 B of the code are not in it") {
		t.Errorf("far part: %+v, asked %+v", it, asked)
	}
	// The envelope is over the limit, the code in it is not: no problem.
	// The whole span, with no parts, still is one.
	if it := Build([]evidence.CartItem{item()}, env)[0]; !strings.Contains(it.Problem, "at most 2048") {
		t.Errorf("whole span: %+v", it)
	}
	for name, bad := range map[string][]evidence.Span{
		"outside":   {part(0x80, 0x40)},
		"unordered": {part(0x150, 0x20), part(0x100, 0x40)},
		"overlap":   {part(0x100, 0x40), part(0x120, 0x40)},
	} {
		if it := Build([]evidence.CartItem{item(bad...)}, env)[0]; !strings.Contains(it.Problem, "parts are not inside its span") {
			t.Errorf("%s: %+v", name, it)
		}
	}
}
