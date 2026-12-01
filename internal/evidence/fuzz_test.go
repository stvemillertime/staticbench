package evidence

import (
	"strings"
	"testing"
)

func FuzzParseKey(f *testing.F) {
	for _, s := range []string{
		"yara:prod/APT_Loader_XorStub",
		"capa:encrypt data using RC4 PRGA",
		"capa:100%25",
		"feature:pe.imphash=f34d5f2d4577ed6d9ceec516c1f5a744",
		"feature:pe.x=a=b%00",
		"string:" + strings.Repeat("ab", 20),
		"region:sel:" + strings.Repeat("0f", 32),
		"capa:%c3", "feature:pe.x=%C3%A9", "",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		k, err := ParseKey(s)
		if err != nil {
			return
		}
		if got := k.String(); got != s {
			t.Fatalf("ParseKey(%q).String() = %q", s, got)
		}
		if err := k.Validate(); err != nil {
			t.Fatalf("parsed key fails Validate: %v", err)
		}
	})
}

// FuzzKeyRoundTrip: arbitrary fields -> constructor -> ParseKey(String())
// must equal the constructed key.
func FuzzKeyRoundTrip(f *testing.F) {
	f.Add(uint8(0), "prod", "Rule_1", []byte(nil))
	f.Add(uint8(1), "", "parse PE\x00 header%", []byte(nil))
	f.Add(uint8(2), "pe.imports", "kernel32.dll!VirtualAlloc=\xff", []byte(nil))
	f.Add(uint8(3), "", "http://x", []byte(nil))
	f.Add(uint8(4), "resource", "", []byte{1, 2, 3})
	f.Fuzz(func(t *testing.T, kind uint8, a, b string, data []byte) {
		var k Key
		var err error
		switch kind % 5 {
		case 0:
			k, err = YaraKey(a, b)
		case 1:
			k, err = CapaKey(b)
		case 2:
			k, err = FeatureKey(a, b)
		case 3:
			k = StringKey(b)
		case 4:
			k, err = RegionKey(a, data)
		}
		if err != nil {
			return
		}
		s := k.String()
		back, err := ParseKey(s)
		if err != nil {
			t.Fatalf("ParseKey(%q) of constructed %#v: %v", s, k, err)
		}
		if !back.Equal(k) {
			t.Fatalf("round trip %q: got %#v want %#v", s, back, k)
		}
	})
}
