package adapters

import (
	"bytes"
	"context"
	"crypto/sha256"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"staticbench/internal/engine"
	"staticbench/internal/engine/yarax"
	"staticbench/internal/engine/yarax/modschema"
	"staticbench/internal/evidence"
	"staticbench/internal/format"
	"staticbench/internal/parsers"
	"staticbench/internal/rulesets"
	"staticbench/testdata/gen"
)

func hermeticGit(t testing.TB) {
	t.Helper()
	empty := filepath.Join(t.TempDir(), "gitconfig")
	if err := os.WriteFile(empty, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GIT_CONFIG_GLOBAL", empty)
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
}

// prodWith makes a staticbench home whose prod set holds files (name ->
// source) and returns its RuleSets.
func prodWith(t testing.TB, files map[string]string) *engine.RuleSets {
	t.Helper()
	hermeticGit(t)
	home := t.TempDir()
	rsDir := filepath.Join(home, "rulesets")
	for name, src := range files {
		p := filepath.Join(rsDir, "prod", name)
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(src), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	rs := engine.NewRuleSets(rsDir, filepath.Join(home, "cache", "rules"), 2, 0)
	t.Cleanup(rs.Close)
	return rs
}

func memBuf(data []byte) *evidence.Buffer {
	b := evidence.NewBuffer(sha256.Sum256(data), data, nil)
	b.Format = format.Sniff(data)
	return b
}

// runAll runs e over buf without a cache and returns everything emitted.
func runAll(t testing.TB, e engine.Engine, buf *evidence.Buffer, path string) engine.Result {
	t.Helper()
	res, err := engine.Run(context.Background(), e, nil, buf, engine.Hints{Format: buf.Format, Path: path}, nil)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func byKey(ev []evidence.Evidence) map[string]evidence.Evidence {
	m := make(map[string]evidence.Evidence, len(ev))
	for _, e := range ev {
		m[e.Key] = e
	}
	return m
}

func TestRulesAdapter(t *testing.T) {
	marker := "sb-marker-7f3a"
	rs := prodWith(t, map[string]string{"t.yar": `
rule SB_Strings : loader stage1 {
  meta:
    author = "sb"
    score = 70
    ref = "a"
    ref = "b"
  strings:
    $a = "` + marker + `"
    $x = "xor-marker" xor(1-255)
    $never = "never-present-0001"
  condition:
    is_pe and ($a or $x or $never)
}
rule SB_Imports { condition: is_pe and pe.imports("kernel32.dll", "VirtualAlloc") }
rule SB_NoMatch { condition: is_elf }
private rule SB_Private { condition: is_pe }
`})
	xored := []byte("xor-marker")
	for i := range xored {
		xored[i] ^= 0x5a
	}
	blob := append(append([]byte(marker+"...."+marker+"...."), xored...), "...."...)
	data := gen.PE(gen.PE64, gen.Section(".rdata", blob), gen.Imports("kernel32.dll", "VirtualAlloc"))
	buf := memBuf(data)

	a := NewRules(rs)
	cfg := a.Config()
	ls, err := rs.Get(context.Background(), rulesets.ProdName)
	if err != nil {
		t.Fatal(err)
	}
	if cfg != "prod="+ls.Hash() {
		t.Fatalf("Config = %q, want prod=<compiled_hash>", cfg)
	}
	res := runAll(t, a, buf, "")
	got := byKey(res.Evidence)
	if len(got) != 2 {
		t.Fatalf("got %d rules, want 2: %v", len(got), slices.Collect(mapKeys(got)))
	}
	s, ok := got["yara:prod/SB_Strings"]
	if !ok {
		t.Fatal("SB_Strings missing")
	}
	if s.Kind != evidence.KindYaraRule || s.Source != "prod" || s.Value != "SB_Strings" || len(s.Spans) != 0 {
		t.Errorf("rule evidence = %+v", s)
	}
	if s.Meta["author"] != "sb" || s.Meta["score"] != "70" || s.Meta["ref"] != "a, b" || s.Meta["tags"] != "loader stage1" {
		t.Errorf("meta = %v", s.Meta)
	}
	if len(s.Children) != 2 {
		t.Fatalf("children = %+v, want $a and $x", s.Children)
	}
	ca, cx := s.Children[0], s.Children[1]
	if ca.Value != "$a" || len(ca.Spans) != 2 {
		t.Fatalf("$a child = %+v", ca)
	}
	for _, sp := range ca.Spans {
		if sp.BufferID != buf.ID || sp.Label != "$a" || string(data[sp.Offset:sp.End()]) != marker {
			t.Errorf("$a span %+v does not cover the marker", sp)
		}
	}
	if cx.Value != "$x" || len(cx.Spans) != 1 || cx.Spans[0].Label != "$x^0x5a" || !bytes.Equal(data[cx.Spans[0].Offset:cx.Spans[0].End()], xored) {
		t.Errorf("$x child = %+v", cx)
	}
	if imp := got["yara:prod/SB_Imports"]; len(imp.Children) != 0 || len(imp.Spans) != 0 {
		t.Errorf("condition-only rule = %+v", imp)
	}
}

func mapKeys[V any](m map[string]V) func(func(string) bool) {
	return func(yield func(string) bool) {
		for k := range m {
			if !yield(k) {
				return
			}
		}
	}
}

func TestRuleEvidenceCapsSpans(t *testing.T) {
	hits := make([]rulesets.Hit, MaxSpansPerPattern+5)
	for i := range hits {
		hits[i] = rulesets.Hit{Offset: int64(i), Length: 1, Xor: -1}
	}
	e, err := RuleEvidence(evidence.BufferID{1}, &rulesets.Match{Namespace: "prod", Rule: "R", Patterns: []rulesets.PatternMatch{{ID: "$a", Matches: hits}}})
	if err != nil {
		t.Fatal(err)
	}
	if c := e.Children[0]; len(c.Spans) != MaxSpansPerPattern || c.Meta["matches"] != "4101" {
		t.Errorf("child has %d spans, meta %v", len(c.Spans), c.Meta)
	}
	if _, err := RuleEvidence(evidence.BufferID{}, &rulesets.Match{Namespace: "prod", Rule: "1bad"}); err == nil {
		t.Error("invalid rule name accepted")
	}
}

func dump(t testing.TB) *yarax.Dump {
	t.Helper()
	if _, err := exec.LookPath("yr"); err != nil {
		t.Skip("yr not on PATH")
	}
	d, err := yarax.NewDump("")
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func writeTemp(t testing.TB, name string, data []byte) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), strings.ReplaceAll(name, "/", "_"))
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// checkFeatures asserts what holds for any features result: valid keys,
// spans inside the buffer, and paths that match their keys.
func checkFeatures(t *testing.T, buf *evidence.Buffer, ev []evidence.Evidence) {
	t.Helper()
	seen := map[string]bool{}
	for _, e := range ev {
		k, err := evidence.ParseKey(e.Key)
		if err != nil {
			t.Fatalf("invalid key %q: %v", e.Key, err)
		}
		if seen[e.Key] {
			t.Errorf("key %s emitted twice", e.Key)
		}
		seen[e.Key] = true
		if e.Kind != k.Kind {
			t.Errorf("%s: kind %v", e.Key, e.Kind)
		}
		if k.Kind == evidence.KindFeature {
			if e.Meta["path"] != k.Path {
				t.Errorf("%s: Meta path %q", e.Key, e.Meta["path"])
			}
			if strings.HasPrefix(k.Path, "macho.file.") {
				t.Errorf("%s: macho.file not folded", e.Key)
			}
		}
		for _, sp := range e.Spans {
			if sp.BufferID != buf.ID || !sp.Valid(buf.Size) {
				t.Errorf("%s: bad span %+v", e.Key, sp)
			}
		}
	}
}

// TestFeaturesMatchYARAX is the parity test: on every wellformed fixture,
// each YARA-X module leaf (yr dump) is a key, every mirrored parser
// feature merged into a YARA-X key (no drift), and the parser's spans
// landed on the pe.*/elf.*/macho.* keys.
func TestFeaturesMatchYARAX(t *testing.T) {
	d := dump(t)
	f := NewFeatures(d)
	if in := f.Info(); in.Name != "yarax-dump" || in.Slot != SlotFeatures {
		t.Fatalf("Info = %+v", in)
	}
	for _, v := range gen.Wellformed() {
		t.Run(v.Name, func(t *testing.T) {
			buf := memBuf(v.Data)
			path := writeTemp(t, v.Name, v.Data)
			res := runAll(t, f, buf, path)
			if len(res.Gaps) != 0 {
				t.Errorf("gaps: %v", res.Gaps)
			}
			checkFeatures(t, buf, res.Evidence)
			got := byKey(res.Evidence)

			// Every YARA-X leaf is there.
			outs, err := d.Outputs(context.Background(), yarax.Input{Path: path})
			if err != nil {
				t.Fatal(err)
			}
			want, err := BuildFeatures(buf, outs, nil)
			if err != nil {
				t.Fatal(err)
			}
			for _, e := range want.Features {
				if _, ok := got[e.Key]; !ok {
					t.Errorf("YARA-X leaf %s missing", e.Key)
				}
			}
			// Mirrored parser features merged, with spans.
			file, err := parsers.Parse(v.Data)
			if err != nil {
				t.Fatal(err)
			}
			for k, e := range got {
				if LayoutPath(e.Meta["path"]) || LayoutPath(featurePath(k)) {
					t.Errorf("%s: a layout path is emitted (fix/layout-features)", k)
				}
			}
			for _, ft := range file.Features {
				if ft.Mirror == "" || LayoutPath(FoldPath(ft.Mirror)) {
					continue // a layout path is dropped, mirrored or not
				}
				m := FoldPath(ft.Mirror)
				k, err := evidence.FeatureKey(m, evidence.NormalizeFeatureValue(m, ft.Value))
				if err != nil {
					t.Fatal(err)
				}
				e, ok := got[k.String()]
				if !ok {
					t.Errorf("%s=%q: no %s key", ft.Path, ft.Value, k)
					continue
				}
				if e.Meta["sb"] == "" {
					t.Errorf("%s: no Meta sb", k)
				}
				for _, s := range ft.Spans {
					if !slices.ContainsFunc(e.Spans, func(sp evidence.Span) bool { return sp.Offset == s.Offset && sp.Length == s.Length }) {
						t.Errorf("%s: span %+v not merged", k, s)
					}
				}
			}
			for _, e := range res.Evidence {
				if e.Meta["yara-x"] == "differs" {
					t.Errorf("drift: %s (mirror %s)", e.Key, e.Meta["mirror"])
				}
				if strings.HasPrefix(e.Key, "feature:sb.") && e.Meta["mirror"] != "" {
					t.Errorf("mirrored fact kept its sb key: %s", e.Key)
				}
			}
		})
	}
}

func TestFeaturesPEDetails(t *testing.T) {
	d := dump(t)
	data := gen.PE(gen.PE64, gen.Imports("KERNEL32.dll", "VirtualAlloc", "ExitProcess"), gen.Rich(gen.RichTool{ID: 0x0104, Build: 30729, Count: 3}))
	buf := memBuf(data)
	res := runAll(t, NewFeatures(d), buf, writeTemp(t, "pe", data))
	got := byKey(res.Evidence)
	imp, ok := got["feature:pe.imports=kernel32.dll!VirtualAlloc"]
	if !ok {
		t.Fatal("derived pe.imports missing")
	}
	if imp.Source != "pe" || imp.Meta["derived"] != "pe.import_details" || imp.Meta["sb"] != "sb.pe.imports" || len(imp.Spans) == 0 {
		t.Errorf("pe.imports = %+v", imp)
	}
	if _, ok := got["feature:pe.import_details.library_name=kernel32.dll"]; !ok {
		t.Error("library_name not lowercased")
	}
	if _, ok := got["feature:pe.timestamp=1970-01"]; !ok {
		t.Error("pe.timestamp not bucketed")
	}
	var imphash, machine bool
	for k, e := range got {
		if strings.HasPrefix(k, "feature:pe.imphash=") {
			imphash = e.Source == "sb.pe" && e.Meta["sb"] == "sb.pe.imphash"
		}
		if k == "feature:pe.machine=MACHINE_AMD64" {
			machine = e.Source == "pe" && len(e.Spans) > 0
		}
		if strings.HasPrefix(k, "feature:dotnet.") {
			t.Errorf("dotnet emitted for a native PE: %s", k)
		}
	}
	if !imphash || !machine {
		t.Errorf("imphash ok %v, machine ok %v", imphash, machine)
	}
	if len(res.Evidence) == 0 || !slices.ContainsFunc(res.Evidence, func(e evidence.Evidence) bool { return e.Kind == evidence.KindRegion }) {
		t.Error("no region evidence")
	}
}

func TestFeaturesFatFold(t *testing.T) {
	d := dump(t)
	data := gen.Fat(gen.MachO(gen.X86_64), gen.MachO(gen.ARM64))
	buf := memBuf(data)
	got := byKey(runAll(t, NewFeatures(d), buf, writeTemp(t, "fat", data)).Evidence)
	for _, k := range []string{"feature:macho.cputype=16777223", "feature:macho.cputype=16777228"} {
		if e, ok := got[k]; !ok || len(e.Spans) == 0 {
			t.Errorf("%s: present %v, spans %v", k, ok, e.Spans)
		}
	}
	// The thin x86_64 binary shares the key.
	thin := gen.MachO(gen.X86_64)
	tb := memBuf(thin)
	if _, ok := byKey(runAll(t, NewFeatures(d), tb, writeTemp(t, "thin", thin)).Evidence)["feature:macho.cputype=16777223"]; !ok {
		t.Error("thin binary key differs from the folded slice key")
	}
}

func TestFeaturesDexLnk(t *testing.T) {
	d := dump(t)
	for _, tc := range []struct {
		name string
		data []byte
		want []string
	}{
		{"dex", gen.DEX("Lcom/sb/Main;", "hello sb"), []string{"feature:dex.is_dex=true", "feature:dex.strings=Lcom/sb/Main;", "feature:dex.strings=hello sb"}},
		{"lnk", gen.LNK("sb link", 1_700_000_000), []string{"feature:lnk.is_lnk=true", "feature:lnk.name=sb link", "feature:lnk.creation_time=2023-11"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			buf := memBuf(tc.data)
			// No path: the dump adapter writes its own temp file.
			res := runAll(t, NewFeatures(d), buf, "")
			checkFeatures(t, buf, res.Evidence)
			got := byKey(res.Evidence)
			for _, k := range tc.want {
				if _, ok := got[k]; !ok {
					t.Errorf("%s missing", k)
				}
			}
		})
	}
}

func TestFeaturesNativeOnly(t *testing.T) {
	data := gen.PE(gen.PE64, gen.Imports("kernel32.dll", "Sleep"))
	buf := memBuf(data)
	f := NewFeatures(nil)
	if in := f.Info(); in.Name != "native" || in.Cover.Covers(evidence.FormatInfo{Format: format.DEX}) {
		t.Fatalf("Info = %+v", in)
	}
	res := runAll(t, f, buf, "")
	checkFeatures(t, buf, res.Evidence)
	got := byKey(res.Evidence)
	// Mirrored facts keep the YARA-X key without YARA-X.
	m, ok := got["feature:pe.machine=MACHINE_AMD64"]
	if !ok || m.Source != "sb.pe" || len(m.Spans) == 0 {
		t.Errorf("pe.machine = %+v (present %v)", m, ok)
	}
	if _, ok := got["feature:pe.imports=kernel32.dll!Sleep"]; !ok {
		t.Error("pe.imports missing")
	}
	if len(res.Gaps) != 1 || res.Gaps[0].Reason != evidence.GapPartial || !strings.Contains(res.Gaps[0].Detail, "native parsers only") {
		t.Errorf("gaps = %v", res.Gaps)
	}
}

func TestFeaturesDrift(t *testing.T) {
	data := gen.PE(gen.PE64)
	buf := memBuf(data)
	file, err := parsers.Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	outs := []yarax.Output{{Module: "pe", Tree: yarax.Tree{"is_pe": true, "machine": "MACHINE_I386"}}}
	res, err := BuildFeatures(buf, outs, file)
	if err != nil {
		t.Fatal(err)
	}
	got := byKey(res.Features)
	if e, ok := got["feature:pe.machine=MACHINE_I386"]; !ok || len(e.Spans) != 0 {
		t.Errorf("YARA-X value lost or given parser spans: %+v", e)
	}
	d, ok := got["feature:sb.pe.machine=MACHINE_AMD64"]
	if !ok || d.Meta["yara-x"] != "differs" || d.Meta["mirror"] != "pe.machine" {
		t.Errorf("drift not kept apart: %+v", d)
	}
	if _, ok := got["feature:pe.machine=MACHINE_AMD64"]; ok {
		t.Error("parser value invented a pe.* fact YARA-X contradicts")
	}
}

func TestFeaturesFlattenRules(t *testing.T) {
	buf := memBuf([]byte("x"))
	outs := []yarax.Output{
		{Module: "dotnet", Tree: yarax.Tree{"is_dotnet": false, "version": "v4"}},
		{Module: "pe", Tree: yarax.Tree{
			"is_pe":             true,
			"version_info":      yarax.Tree{"CompanyName": "SB Corp", "FileVersion": "1.0"},
			"version_info_list": []any{yarax.Tree{"key": "CompanyName", "value": "SB Corp"}},
			"sections":          []any{yarax.Tree{"name": []byte(".text")}, yarax.Tree{"name": []byte(".text")}, yarax.Tree{"name": []byte("")}},
			// The Rich header's blobs are not listed: sb.pe.rich.hash is
			// the header as one value.
			"rich_signature": yarax.Tree{"raw_data": []byte{0xff, 0x00}, "clear_data": []byte{0x44, 0x61}, "length": int64(2)},
			"dll_name":       strings.Repeat("A", 5000),
		}},
	}
	res, err := BuildFeatures(buf, outs, nil)
	if err != nil {
		t.Fatal(err)
	}
	var keys []string
	for _, e := range res.Features {
		keys = append(keys, e.Key)
	}
	want := []string{
		"feature:pe.is_pe=true",
		"feature:pe.rich_signature.length=2",
		"feature:pe.sections.name=.text",
		"feature:pe.version_info=CompanyName=SB Corp",
		"feature:pe.version_info=FileVersion=1.0",
	}
	if !slices.Equal(keys, want) {
		t.Errorf("keys =\n%s\nwant\n%s", strings.Join(keys, "\n"), strings.Join(want, "\n"))
	}
	if res.Skipped != 1 || !slices.Equal(res.SkippedPaths, []string{"pe.dll_name"}) {
		t.Errorf("skipped = %d %v, want 1 (the 5000-byte dll_name)", res.Skipped, res.SkippedPaths)
	}
}

// TestFeaturesBytesClasses: a bytes leaf is read by its class. UTF-16
// names are decoded, keeping their hidden characters; blobs are hex;
// text is kept. Meta["raw"] holds the bytes only when the key's value
// does not give them back.
func TestFeaturesBytesClasses(t *testing.T) {
	u16 := modschema.EncodeUTF16
	outs := []yarax.Output{
		{Module: "dotnet", Tree: yarax.Tree{
			"is_dotnet":     true,
			"user_strings":  []any{u16("Form1"), u16("a\u202eexe.txt"), []byte{0x00, 0xd8, 'A', 0}, u16(" pad ")},
			"constants":     []any{u16("1.0.15.0")},
			"assembly_refs": []any{yarax.Tree{"name": "mscorlib", "public_key_or_token": []byte{0xb7, 0x7a, 0x5c, 0x56, 0x19, 0x34, 0xe0, 0x89}}},
		}},
		{Module: "pe", Tree: yarax.Tree{
			"is_pe":     true,
			"pdb_path":  []byte(`C:\x.pdb`),
			"resources": []any{yarax.Tree{"type_string": []byte("S\x00J\x00\x00\x00"), "name_string": []byte{}}},
		}},
		{Module: "lnk", Tree: yarax.Tree{"is_lnk": true, "target_id_list": []any{yarax.Tree{"data": []byte{0x1f, 0x50}}}}},
	}
	res, err := BuildFeatures(memBuf([]byte("x")), outs, nil)
	if err != nil {
		t.Fatal(err)
	}
	got := byKey(res.Features)
	cases := []struct{ key, value, bytes, raw string }{
		{"feature:dotnet.user_strings=Form1", "Form1", "utf-16le", ""},
		{"feature:dotnet.user_strings=a\u202eexe.txt", "a\u202eexe.txt", "utf-16le", ""},
		{"feature:dotnet.user_strings=\uFFFDA", "\uFFFDA", "utf-16le", "00d84100"},
		{"feature:dotnet.user_strings=pad", " pad ", "utf-16le", "20007000610064002000"},
		{"feature:dotnet.constants=1.0.15.0", "1.0.15.0", "utf-16le", ""},
		{"feature:dotnet.assembly_refs.public_key_or_token=b77a5c561934e089", "b77a5c561934e089", "hex", ""},
		{`feature:pe.pdb_path=C:\x.pdb`, `C:\x.pdb`, "", ""},
		{"feature:pe.resources.type_string=SJ%00", "SJ\x00", "utf-16le", ""},
		{"feature:lnk.target_id_list.data=1f50", "1f50", "hex", ""},
	}
	for _, c := range cases {
		e, ok := got[c.key]
		if !ok {
			t.Errorf("%s missing", c.key)
			continue
		}
		if e.Value != c.value || e.Meta["raw"] != c.raw {
			t.Errorf("%s: value %q raw %q, want %q %q", c.key, e.Value, e.Meta["raw"], c.value, c.raw)
		}
		if c.bytes != "" && e.Meta["bytes"] != c.bytes {
			t.Errorf("%s: bytes %q, want %q", c.key, e.Meta["bytes"], c.bytes)
		}
	}
	for k := range got {
		if strings.Contains(k, "name_string") || strings.Contains(k, "%00o") {
			t.Errorf("unexpected key %s", k)
		}
	}
}

func TestFeaturesCap(t *testing.T) {
	vals := make([]any, MaxValuesPerPath+10)
	for i := range vals {
		vals[i] = "s" + strconv.Itoa(i)
	}
	res, err := BuildFeatures(memBuf([]byte("x")), []yarax.Output{{Module: "dex", Tree: yarax.Tree{"strings": vals}}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Features) != MaxValuesPerPath || !slices.Equal(res.Capped, []string{"dex.strings"}) {
		t.Errorf("%d features, capped %v", len(res.Features), res.Capped)
	}
}

// TestFeaturesMalformed runs every malformed fixture through YARA-X and the
// parsers: no failure, no panic, valid keys and spans.
func TestFeaturesMalformed(t *testing.T) {
	d := dump(t)
	f := NewFeatures(d)
	for _, v := range gen.Malformed() {
		buf := memBuf(v.Data)
		res, err := engine.Run(context.Background(), f, nil, buf, engine.Hints{Format: buf.Format, Path: writeTemp(t, v.Name, v.Data)}, nil)
		if err != nil {
			t.Errorf("%s: %v", v.Name, err)
			continue
		}
		t.Run(v.Name, func(t *testing.T) { checkFeatures(t, buf, res.Evidence) })
	}
}

func TestDefaultRouter(t *testing.T) {
	rs := prodWith(t, nil)
	r, err := Default(rs, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	plan := func(fi evidence.FormatInfo) map[string]string {
		out := map[string]string{}
		for _, rt := range r.Plan(fi) {
			if rt.Gap != nil {
				out[rt.Slot] = rt.Gap.String()
			} else {
				out[rt.Slot] = rt.Engine.Info().Name
			}
		}
		return out
	}
	pe := plan(evidence.FormatInfo{Format: format.PE, Arch: "x86_64"})
	if pe[SlotYara] != "yara-x" || pe[SlotFeatures] != "native" || pe[SlotCapa] != "capa: not enabled" {
		t.Errorf("PE plan = %v", pe)
	}
	// A buffer no format claims is the raw reader's (sb.raw);
	// a DEX is YARA-X's module alone, so without it there are no features.
	unk := plan(evidence.FormatInfo{Format: format.Unknown})
	if unk[SlotYara] != "yara-x" || unk[SlotFeatures] != "native" {
		t.Errorf("unknown plan = %v", unk)
	}
	if dex := plan(evidence.FormatInfo{Format: format.DEX}); !strings.HasPrefix(dex[SlotFeatures], "features: unsupported") {
		t.Errorf("dex plan = %v", dex)
	}
	if got := r.Slots(); !slices.Equal(got, []string{SlotYara, SlotFeatures, SlotCapa, SlotStrings}) {
		t.Errorf("slots = %v", got)
	}
}

// featurePath is a feature key's path: "pe.imports" of
// "feature:pe.imports=k32!x".
func featurePath(key string) string {
	p, _, _ := strings.Cut(strings.TrimPrefix(key, "feature:"), "=")
	return p
}

// TestFeaturesBytesFromYARAX: on real module output (yr dump of
// synthetic files) a .NET user string reads as text, a public key token
// as hex, and a resource name as text with the parser's view folded
// into YARA-X's key.
func TestFeaturesBytesFromYARAX(t *testing.T) {
	d := dump(t)
	dotnet, _ := gen.DotNet(gen.DotNetSpec{UserStrings: []string{"Form1"}, PublicKeyToken: []byte{0xb7, 0x7a, 0x5c, 0x56, 0x19, 0x34, 0xe0, 0x89}})
	named := gen.PE(gen.Resource(10, 1, 1033, []byte("data")), gen.ResourceNames(5))
	got := byKey(runAll(t, NewFeatures(d), memBuf(dotnet), writeTemp(t, "dotnet.dll", dotnet)).Evidence)
	for _, k := range []string{"feature:dotnet.user_strings=Form1", "feature:dotnet.assembly_refs.public_key_or_token=b77a5c561934e089"} {
		if _, ok := got[k]; !ok {
			t.Errorf("%s missing", k)
		}
	}
	got = byKey(runAll(t, NewFeatures(d), memBuf(named), writeTemp(t, "named.exe", named)).Evidence)
	e, ok := got["feature:pe.resources.name_string=ABCDE"]
	if !ok || e.Source != "pe" || e.Meta["sb"] != "sb.pe.resources.name_string" || len(e.Spans) != 1 {
		t.Errorf("resource name: %+v", e)
	}
	for k := range got {
		if strings.HasPrefix(k, "feature:sb.pe.resources.name_string") {
			t.Errorf("parser's name kept apart: %s", k)
		}
	}
	// Without YARA-X the parser's name has the same key.
	if _, ok := byKey(runAll(t, NewFeatures(nil), memBuf(named), "").Evidence)["feature:pe.resources.name_string=ABCDE"]; !ok {
		t.Error("native resource name not keyed by its mirror")
	}
}

// TestDotNetFeatureSpans: the native .NET parser's values
// land on YARA-X's dotnet.* keys with their bytes as spans, with YARA-X
// and without it, with the bytes reading YARA-X's values get
// (Meta["bytes"]), which the cart writes its condition from (cart's
// TestBytesFeatureRulesMatch).
func TestDotNetFeatureSpans(t *testing.T) {
	data, info := gen.Assembly(gen.DotNetAssembly())
	path := writeTemp(t, "asm.exe", data)
	keys := []string{
		"feature:dotnet.user_strings=oeh", "feature:dotnet.user_strings=evil\u202etxt.exe",
		"feature:dotnet.assembly_refs.public_key_or_token=b77a5c561934e089",
		"feature:dotnet.classes.methods.name=Main", "feature:dotnet.classes.fullname=Sb.Gen.Program.Inner",
		"feature:dotnet.resources.name=Sb.Gen.payload.bin", "feature:dotnet.modulerefs=kernel32",
		"feature:dotnet.assembly.name=sbgen", "feature:dotnet.module_name=sbgen.exe",
	}
	for _, f := range []*Features{NewFeatures(dump(t)), NewFeatures(nil)} {
		got := byKey(runAll(t, f, memBuf(data), path).Evidence)
		for _, k := range keys {
			e, ok := got[k]
			if !ok {
				t.Errorf("%s: %s missing", f.Info().Name, k)
				continue
			}
			if len(e.Spans) == 0 || !strings.HasPrefix(e.Meta["sb"], "sb.dotnet.") {
				t.Errorf("%s: %s: spans %v, meta %v", f.Info().Name, k, e.Spans, e.Meta)
			}
		}
		if e := got["feature:dotnet.user_strings=oeh"]; e.Spans[0].Offset != info.UserStrings[0] || e.Meta["bytes"] != "utf-16le" {
			t.Errorf("%s: oeh %+v", f.Info().Name, e)
		}
		for _, k := range []string{"feature:sb.dotnet.pinvoke=user32.dll!MessageBoxW", "feature:sb.dotnet.flags=ILONLY", "feature:sb.dotnet.entry_point=Sb.Gen.Program::Main"} {
			if _, ok := got[k]; !ok {
				t.Errorf("%s: %s missing", f.Info().Name, k)
			}
		}
		if e := got["feature:dotnet.assembly_refs.public_key_or_token=b77a5c561934e089"]; e.Meta["bytes"] != "hex" {
			t.Errorf("%s: token meta %v", f.Info().Name, e.Meta)
		}
	}
}
