package modschema

import (
	"bytes"
	"strings"
	"testing"
)

// TestBytesClassesCoverSchema: every bytes field of the vendored protos
// has a class, and every class names a bytes field.
func TestBytesClassesCoverSchema(t *testing.T) {
	s, err := ModuleSchema()
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	var walk func(m *Module, msg, path string, depth int)
	walk = func(m *Module, msg, path string, depth int) {
		if depth > 10 {
			return
		}
		for _, f := range m.Messages[msg] {
			p := path + "." + f.Name
			switch f.Type {
			case TypeMessage:
				walk(m, f.TypeName, p, depth+1)
			case TypeBytes:
				if rest, ok := strings.CutPrefix(p, "macho.file."); ok {
					p = "macho." + rest
				}
				seen[p] = true
				if ClassOf(p) == BytesNone {
					t.Errorf("%s is a bytes field with no class in bytesClasses", p)
				}
			}
		}
	}
	for _, m := range s.Modules {
		walk(m, m.Root, m.Name, 0)
	}
	for p := range bytesClasses {
		if !seen[p] {
			t.Errorf("bytesClasses has %s, which is not a bytes field", p)
		}
	}
	if ClassOf("macho.file.rpaths") != BytesText || ClassOf("pe.sections.characteristics") != BytesNone {
		t.Error("ClassOf folds macho.file.* and knows only bytes fields")
	}
}

func TestBytesValueRoundTrip(t *testing.T) {
	u16 := EncodeUTF16
	cases := []struct {
		path string
		raw  []byte
		want string
	}{
		{"dotnet.user_strings", u16("Form1"), "Form1"},
		{"dotnet.user_strings", u16("a\u202eexe.txt"), "a\u202eexe.txt"},
		{"dotnet.user_strings", u16("日本\U0001F600"), "日本\U0001F600"},
		{"pe.resources.type_string", []byte("S\x00J\x00\x00\x00!#"), "SJ\x00\u2321"},
		{"dotnet.assembly_refs.public_key_or_token", []byte{0xb7, 0x7a, 0x5c, 0x56, 0x19, 0x34, 0xe0, 0x89}, "b77a5c561934e089"},
		{"pe.sections.name", []byte(".text"), ".text"},
		{"macho.file.segments.segname", []byte("__TEXT"), "__TEXT"},
	}
	for _, c := range cases {
		got := BytesValue(c.path, c.raw)
		if got != c.want {
			t.Errorf("BytesValue(%s, %q) = %q, want %q", c.path, c.raw, got, c.want)
		}
		if back := RawBytes(c.path, got); !bytes.Equal(back, c.raw) {
			t.Errorf("RawBytes(%s, %q) = %q, want %q", c.path, got, back, c.raw)
		}
	}
	// A lone surrogate and an odd byte do not survive the decoding.
	if v := BytesValue("dotnet.user_strings", []byte{0x00, 0xd8, 'A', 0, 'z'}); v != "\uFFFDA" {
		t.Errorf("lossy decode = %q", v)
	}
	// The values an index made before features/5 still give their bytes.
	if b := RawBytes("dotnet.user_strings", "F\x00o\x00"); string(b) != "F\x00o\x00" {
		t.Errorf("legacy UTF-16 = %q", b)
	}
	if b := RawBytes("dotnet.assembly_refs.public_key_or_token", "\xb7z\\V"); string(b) != "\xb7z\\V" {
		t.Errorf("legacy blob = %q", b)
	}
}

// FuzzBytesValue: any bytes of any class read without a panic, and a
// value that decodes exactly gives its bytes back.
func FuzzBytesValue(f *testing.F) {
	f.Add("dotnet.user_strings", []byte("F\x00o\x00"))
	f.Add("dotnet.assembly_refs.public_key_or_token", []byte{0xb7, 0x7a})
	f.Add("pe.sections.name", []byte(".text\x00"))
	f.Fuzz(func(t *testing.T, path string, raw []byte) {
		v := BytesValue(path, raw)
		back := RawBytes(path, v)
		if ClassOf(path) == BytesBinary && !bytes.Equal(back, raw) {
			t.Fatalf("hex %q gave %x, want %x", v, back, raw)
		}
		if ClassOf(path) == BytesUTF16 && !LegacyUTF16(v) && DecodeUTF16(back) != v {
			t.Fatalf("utf-16 %q does not round trip", v)
		}
	})
}
