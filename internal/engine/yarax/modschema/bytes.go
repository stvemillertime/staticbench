package modschema

import (
	"encoding/hex"
	"slices"
	"strings"
	"unicode/utf16"
)

// BytesClass is how a module's `bytes` field is read. YARA-X types every
// name it does not decode as bytes, so the proto type cannot tell a
// section name from a UTF-16 resource name or a public key token: the
// class does, by path.
type BytesClass uint8

const (
	BytesNone   BytesClass = iota // not a bytes field
	BytesText                     // ASCII or UTF-8 text, kept as it is
	BytesUTF16                    // UTF-16LE text, decoded to UTF-8
	BytesBinary                   // not text: lowercase hex
)

// bytesClasses is every bytes field of the feature modules (folded
// Mach-O paths: macho.file.* is macho.*). TestBytesClassesCoverSchema
// fails when the vendored protos gain one without a class. Checked
// against yr dump 1.23.0 on real samples (Nov 21 2026)
// and YARA-X's module sources:
//   - dotnet.user_strings are #US heap entries with the flag byte cut
//     (parser.rs parse_user_strings): "F\x00o\x00r\x00m\x001\x00".
//   - dotnet.constants are the Constant table's ELEMENT_TYPE_STRING values
//     only (get_string_constants), which ECMA-335 stores as UTF-16LE: the
//     index held "1\x00.\x000\x00…" version strings.
//   - pe.resources.*_string are IMAGE_RESOURCE_DIR_STRING_U names without
//     their length word: UTF-16LE.
//   - dotnet.assembly_refs.public_key_or_token is an 8-byte token or a
//     public key; lnk.target_id_list.data is a shell item's raw class data;
//     the Rich blobs are the obfuscated and cleartext tables.
//   - pe.pdb_path (CodeView RSDS), section names and every Mach-O name are
//     single-byte text.
var bytesClasses = map[string]BytesClass{
	"dotnet.assembly_refs.public_key_or_token": BytesBinary,
	"dotnet.constants":                         BytesUTF16,
	"dotnet.user_strings":                      BytesUTF16,
	"lnk.target_id_list.data":                  BytesBinary,
	"macho.dylibs.name":                        BytesText,
	"macho.dynamic_linker":                     BytesText,
	"macho.linker_options":                     BytesText,
	"macho.rpaths":                             BytesText,
	"macho.segments.sections.sectname":         BytesText,
	"macho.segments.sections.segname":          BytesText,
	"macho.segments.segname":                   BytesText,
	"macho.symtab.entries":                     BytesText,
	"pe.pdb_path":                              BytesText,
	"pe.resources.language_string":             BytesUTF16,
	"pe.resources.name_string":                 BytesUTF16,
	"pe.resources.type_string":                 BytesUTF16,
	"pe.rich_signature.clear_data":             BytesBinary,
	"pe.rich_signature.raw_data":               BytesBinary,
	"pe.sections.full_name":                    BytesText,
	"pe.sections.name":                         BytesText,
}

// ClassOf is the class of the bytes field at a flattened feature path
// ("dotnet.user_strings"; macho.file.* reads as macho.*), BytesNone for
// any other path.
func ClassOf(path string) BytesClass {
	if rest, ok := strings.CutPrefix(path, "macho.file."); ok {
		path = "macho." + rest
	}
	return bytesClasses[path]
}

// BytesValue is a bytes field's value as text: UTF-16 decoded (an
// unpaired surrogate is U+FFFD, an odd last byte is dropped), binary as
// lowercase hex, text as it is. Hidden characters stay in the text; the
// views draw them as escapes.
func BytesValue(path string, raw []byte) string {
	switch ClassOf(path) {
	case BytesUTF16:
		return DecodeUTF16(raw)
	case BytesBinary:
		return hex.EncodeToString(raw)
	}
	return string(raw)
}

// RawBytes is the inverse of BytesValue: the bytes YARA-X compares a
// condition against. A value of the form an index made before
// features/5 (the raw bytes as a string: UTF-16 with its zero bytes, a
// blob that is not lowercase hex) is taken as the raw bytes, so a flag
// kept on an old key still makes a rule that matches.
func RawBytes(path, value string) []byte {
	switch ClassOf(path) {
	case BytesUTF16:
		if LegacyUTF16(value) {
			return []byte(value)
		}
		return EncodeUTF16(value)
	case BytesBinary:
		if b, err := hex.DecodeString(value); err == nil && strings.ToLower(value) == value {
			return b
		}
	}
	return []byte(value)
}

// LegacyUTF16 reports whether v looks like undecoded UTF-16LE text: an
// even length and a zero in every odd byte. Decoded text never holds
// U+0000 at every other character.
func LegacyUTF16(v string) bool {
	if len(v) < 2 || len(v)%2 != 0 {
		return false
	}
	for i := 1; i < len(v); i += 2 {
		if v[i] != 0 {
			return false
		}
	}
	return true
}

// DecodeUTF16 decodes UTF-16LE the way obj.UTF16 does, so a parser's
// decoded name and YARA-X's give the same key.
func DecodeUTF16(b []byte) string {
	u := make([]uint16, len(b)/2)
	for i := range u {
		u[i] = uint16(b[2*i]) | uint16(b[2*i+1])<<8
	}
	return string(utf16.Decode(u))
}

// EncodeUTF16 is s as UTF-16LE. Bytes of s that are not UTF-8 become
// U+FFFD.
func EncodeUTF16(s string) []byte {
	u := utf16.Encode([]rune(s))
	b := make([]byte, 2*len(u))
	for i, c := range u {
		b[2*i], b[2*i+1] = byte(c), byte(c>>8) //nolint:gosec // the low and high bytes
	}
	return b
}

// ReclassifiedPaths are the paths whose values features/5 reads
// differently from features/4 (UTF-16 and binary), sorted: index
// migration 0009 drops their old keys.
func ReclassifiedPaths() []string {
	var out []string
	for p, c := range bytesClasses {
		if c == BytesUTF16 || c == BytesBinary {
			out = append(out, p)
		}
	}
	slices.Sort(out)
	return out
}
