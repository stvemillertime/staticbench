package evidence

import (
	"crypto/sha1" //nolint:gosec // grammar digest
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
)

var (
	sha1Hex   = strings.Repeat("ab", 20)
	sha256Hex = strings.Repeat("0f", 32)
)

func TestParseKeyValid(t *testing.T) {
	d1, _ := hex.DecodeString(sha1Hex)
	d256, _ := hex.DecodeString(sha256Hex)
	cases := []struct {
		in   string
		want Key
	}{
		{"yara:prod/APT_Loader_XorStub", Key{Kind: KindYaraRule, Ruleset: "prod", Name: "APT_Loader_XorStub"}},
		{"yara:vt-2026.q3/_r1", Key{Kind: KindYaraRule, Ruleset: "vt-2026.q3", Name: "_r1"}},
		{"yara:-x/a", Key{Kind: KindYaraRule, Ruleset: "-x", Name: "a"}},
		{"capa:encrypt data using RC4 PRGA", Key{Kind: KindCapaRule, Name: "encrypt data using RC4 PRGA"}},
		{"capa:link function at runtime on Windows/x64: via PEB", Key{Kind: KindCapaRule, Name: "link function at runtime on Windows/x64: via PEB"}},
		{"capa:100%25 ü", Key{Kind: KindCapaRule, Name: "100% ü"}},
		{"feature:pe.imphash=f34d5f2d4577ed6d9ceec516c1f5a744", Key{Kind: KindFeature, Path: "pe.imphash", Value: "f34d5f2d4577ed6d9ceec516c1f5a744"}},
		{"feature:pe.imports=kernel32.dll!VirtualAlloc", Key{Kind: KindFeature, Path: "pe.imports", Value: "kernel32.dll!VirtualAlloc"}},
		{"feature:sb.go.buildinfo.path=main/cmd/agent", Key{Kind: KindFeature, Path: "sb.go.buildinfo.path", Value: "main/cmd/agent"}},
		{"feature:pe.version_info.comment=a=b==c", Key{Kind: KindFeature, Path: "pe.version_info.comment", Value: "a=b==c"}},
		{"feature:pe.pdb_path=", Key{Kind: KindFeature, Path: "pe.pdb_path", Value: ""}},
		{"feature:plugin.foo_2.bar=%00%01%FF%0A%7F", Key{Kind: KindFeature, Path: "plugin.foo_2.bar", Value: "\x00\x01\xff\n\x7f"}},
		{"feature:sb.x= padded ", Key{Kind: KindFeature, Path: "sb.x", Value: " padded "}},
		{"string:" + sha1Hex, Key{Kind: KindString, Digest: d1}},
		{"region:resource:" + sha256Hex, Key{Kind: KindRegion, Region: "resource", Digest: d256}},
		{"region:sel:" + sha256Hex, Key{Kind: KindRegion, Region: "sel", Digest: d256}},
		{"region:x509-cert2:" + sha256Hex, Key{Kind: KindRegion, Region: "x509-cert2", Digest: d256}},
	}
	for _, c := range cases {
		got, err := ParseKey(c.in)
		if err != nil {
			t.Errorf("ParseKey(%q): %v", c.in, err)
			continue
		}
		if !got.Equal(c.want) {
			t.Errorf("ParseKey(%q) = %#v, want %#v", c.in, got, c.want)
		}
		if s := got.String(); s != c.in {
			t.Errorf("String() = %q, want %q", s, c.in)
		}
	}
}

func TestParseKeyInvalid(t *testing.T) {
	long := strings.Repeat
	cases := []string{
		"", "yara", "yara:", "unknown:x", "YARA:prod/a",
		// yara
		"yara:prod", "yara:/rule", "yara:prod/", "yara:prod/1rule", "yara:prod/a-b",
		"yara:.prod/a", "yara:pr od/a", "yara:prod/a/b", "yara:" + long("a", 65) + "/a",
		"yara:prod/" + long("a", 129),
		// capa
		"capa:", "capa: leading", "capa:trailing ", "capa:" + long("a", 513),
		"capa:bad%zz", "capa:lower%0a", "capa:trunc%4", "capa:needless%41",
		"capa:raw\ttab", "capa:raw\x7f", "capa:bad\xffutf8", "capa:%C3%A9",
		// feature
		"feature:pe", "feature:pe=1", "feature:pe.imphash", "feature:=x",
		"feature:Pe.imphash=x", "feature:pe..x=1", "feature:pe.1x=1", "feature:pe.x-y=1",
		"feature:.pe.x=1", "feature:pe.x.=1", "feature:pe.x=\n",
		"feature:pe.x=" + long("a", 4097), "feature:" + long("a.", 128) + "a=1",
		// string
		"string:", "string:" + sha1Hex[:39], "string:" + sha1Hex + "0", "string:" + strings.ToUpper(sha1Hex),
		"string:" + long("g", 40),
		// region
		"region:sel", "region::" + sha256Hex, "region:Sel:" + sha256Hex, "region:1sel:" + sha256Hex,
		"region:sel:" + sha256Hex[:63], "region:sel:" + strings.ToUpper(sha256Hex),
		"region:" + long("a", 33) + ":" + sha256Hex, "region:sel_x:" + sha256Hex,
		"region:buf:0x10+4",
	}
	for _, in := range cases {
		if k, err := ParseKey(in); err == nil {
			t.Errorf("ParseKey(%q) succeeded: %#v", in, k)
		} else if !errors.Is(err, ErrKey) {
			t.Errorf("ParseKey(%q) error %v does not wrap ErrKey", in, err)
		}
	}
}

func TestConstructors(t *testing.T) {
	k, err := YaraKey("prod", "Qak_Loader_A")
	if err != nil || k.String() != "yara:prod/Qak_Loader_A" {
		t.Fatalf("YaraKey: %v %q", err, k)
	}
	if _, err := YaraKey("prod", "bad-name"); err == nil {
		t.Error("YaraKey accepted bad ident")
	}
	k, err = CapaKey("parse PE header\x00x")
	if err != nil || k.String() != "capa:parse PE header%00x" {
		t.Fatalf("CapaKey: %v %q", err, k)
	}
	if _, err := CapaKey(" x"); err == nil {
		t.Error("CapaKey accepted leading space")
	}
	k, err = FeatureKey("pe.imports", NormalizeFeatureValue("pe.imports", " KERNEL32.DLL!VirtualAlloc "))
	if err != nil || k.String() != "feature:pe.imports=kernel32.dll!VirtualAlloc" {
		t.Fatalf("FeatureKey: %v %q", err, k)
	}
	if _, err := FeatureKey("pe", "x"); err == nil {
		t.Error("FeatureKey accepted single-segment path")
	}

	sk := StringKey("http://evil.example/")
	want := sha1.Sum([]byte("http://evil.example/")) //nolint:gosec // grammar digest
	if sk.String() != "string:"+hex.EncodeToString(want[:]) {
		t.Errorf("StringKey = %q", sk)
	}
	rk, err := RegionKey("overlay", []byte{1, 2, 3})
	w2 := sha256.Sum256([]byte{1, 2, 3})
	if err != nil || rk.String() != "region:overlay:"+hex.EncodeToString(w2[:]) {
		t.Errorf("RegionKey = %q %v", rk, err)
	}
	if _, err := RegionKey("Overlay", nil); err == nil {
		t.Error("RegionKey accepted uppercase kind")
	}
	for _, k := range []Key{sk, rk} {
		if back, err := ParseKey(k.String()); err != nil || !back.Equal(k) {
			t.Errorf("round trip %q: %v", k, err)
		}
	}
}

func TestValidateRejectsStrayFields(t *testing.T) {
	bad := []Key{
		{Kind: KindYaraRule, Ruleset: "p", Name: "a", Path: "x.y"},
		{Kind: KindCapaRule, Name: "a", Digest: []byte{}},
		{Kind: KindFeature, Path: "a.b", Name: "n"},
		{Kind: KindString, Digest: make([]byte, 20), Value: "v"},
		{Kind: KindRegion, Region: "sel", Digest: make([]byte, 32), Ruleset: "r"},
		{Kind: KindString, Digest: make([]byte, 32)},
		{Kind: Kind(9)},
	}
	for _, k := range bad {
		if err := k.Validate(); err == nil {
			t.Errorf("Validate(%#v) = nil", k)
		}
		if _, err := k.MarshalText(); err == nil {
			t.Errorf("MarshalText(%#v) = nil error", k)
		}
	}
}

func TestNormalizeFeatureValue(t *testing.T) {
	cases := []struct{ path, in, want string }{
		{"pe.imports", "KERNEL32.dll!VirtualAlloc", "kernel32.dll!VirtualAlloc"},
		{"pe.imports", "WS2_32.DLL", "ws2_32.dll"},
		{"pe.dll_name", " Evil.DLL\n", "evil.dll"},
		{"pe.timestamp", "1700000000", "2023-11"},
		{"pe.timestamp", "not-a-number", "not-a-number"},
		{"pe.imphash", "  F34D ", "F34D"},
	}
	for _, c := range cases {
		if got := NormalizeFeatureValue(c.path, c.in); got != c.want {
			t.Errorf("NormalizeFeatureValue(%q, %q) = %q, want %q", c.path, c.in, got, c.want)
		}
	}
}

func TestKindNumbersFrozen(t *testing.T) {
	frozen := []struct {
		k    Kind
		n    uint8
		name string
	}{
		{KindYaraRule, 0, "yara_rule"},
		{KindCapaRule, 1, "capa_rule"},
		{KindFeature, 2, "feature"},
		{KindString, 3, "string"},
		{KindRegion, 4, "region"},
	}
	if int(numKinds) != len(frozen) {
		t.Fatalf("a Kind was added (%d kinds): append it here, never renumber", numKinds)
	}
	for _, f := range frozen {
		if uint8(f.k) != f.n || f.k.String() != f.name {
			t.Errorf("kind %d/%q changed: persisted values are frozen", f.n, f.name)
		}
		if p, err := ParseKind(f.name); err != nil || p != f.k {
			t.Errorf("ParseKind(%q) = %v, %v", f.name, p, err)
		}
	}
	if _, err := ParseKind("yara"); err == nil {
		t.Error("ParseKind accepted unknown name")
	}
	if KindRegion+1 != numKinds || Kind(200).Valid() {
		t.Error("Kind validity wrong")
	}
}

func TestKeyGrammarVersion(t *testing.T) {
	if KeyGrammarVersion != 1 {
		t.Fatal("key grammar version changed: that is a migration")
	}
}
