package evidence

import (
	"bytes"
	"crypto/sha1" //nolint:gosec // sha1 is the key grammar's string digest, not a security primitive
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"
)

// KeyGrammarVersion is stored in index.db as meta(key_grammar). Changing the
// grammar is a migration, not a refactor.
const KeyGrammarVersion = 1

// Limits from the v1 grammar.
const (
	MaxRulesetLen      = 64
	MaxIdentLen        = 128
	MaxCapaNameLen     = 512 // bytes, decoded
	MaxFeaturePathLen  = 255
	MaxFeatureValueLen = 4096 // bytes, decoded
	MaxRegionKindLen   = 32
)

// Key is a parsed evidence key. Only the fields for its Kind are set; the
// rest are zero (Digest is nil unless Kind is string or region).
type Key struct {
	Kind    Kind
	Ruleset string // yara
	Name    string // yara rule, capa rule (decoded)
	Path    string // feature
	Value   string // feature value (decoded; may hold arbitrary bytes)
	Region  string // region kind
	Digest  []byte // string: 20 bytes sha1; region: 32 bytes sha256
}

// ErrKey is wrapped by every key validation error.
var ErrKey = errors.New("evidence: invalid key")

func keyErr(format string, args ...any) error {
	return fmt.Errorf("%w: "+format, append([]any{ErrKey}, args...)...)
}

// String returns the canonical encoding. It does not validate; keys built by
// the constructors or ParseKey are always valid.
func (k Key) String() string {
	if !k.Kind.Valid() {
		return ""
	}
	var b strings.Builder
	b.WriteString(keyPrefix[k.Kind])
	switch k.Kind {
	case KindYaraRule:
		b.WriteString(k.Ruleset)
		b.WriteByte('/')
		b.WriteString(k.Name)
	case KindCapaRule:
		escapeText(&b, k.Name)
	case KindFeature:
		b.WriteString(k.Path)
		b.WriteByte('=')
		escapeText(&b, k.Value)
	case KindString:
		b.WriteString(hex.EncodeToString(k.Digest))
	case KindRegion:
		b.WriteString(k.Region)
		b.WriteByte(':')
		b.WriteString(hex.EncodeToString(k.Digest))
	}
	return b.String()
}

// Validate checks k against the v1 grammar.
func (k Key) Validate() error {
	if !k.Kind.Valid() {
		return keyErr("undefined kind %d", uint8(k.Kind))
	}
	extra := func(fields ...bool) error {
		for _, set := range fields {
			if set {
				return keyErr("%s key has fields set that its kind does not use", k.Kind)
			}
		}
		return nil
	}
	switch k.Kind {
	case KindYaraRule:
		if err := extra(k.Path != "", k.Value != "", k.Region != "", k.Digest != nil); err != nil {
			return err
		}
		if !validRuleset(k.Ruleset) {
			return keyErr("bad ruleset %q", k.Ruleset)
		}
		if !validIdent(k.Name) {
			return keyErr("bad YARA rule identifier %q", k.Name)
		}
	case KindCapaRule:
		if err := extra(k.Ruleset != "", k.Path != "", k.Value != "", k.Region != "", k.Digest != nil); err != nil {
			return err
		}
		if n := len(k.Name); n == 0 || n > MaxCapaNameLen {
			return keyErr("capa name length %d not in 1..%d", n, MaxCapaNameLen)
		}
		if strings.TrimSpace(k.Name) != k.Name {
			return keyErr("capa name has leading or trailing space")
		}
	case KindFeature:
		if err := extra(k.Ruleset != "", k.Name != "", k.Region != "", k.Digest != nil); err != nil {
			return err
		}
		if !validPath(k.Path) {
			return keyErr("bad feature path %q", k.Path)
		}
		if len(k.Value) > MaxFeatureValueLen {
			return keyErr("feature value length %d > %d", len(k.Value), MaxFeatureValueLen)
		}
	case KindString:
		if err := extra(k.Ruleset != "", k.Name != "", k.Path != "", k.Value != "", k.Region != ""); err != nil {
			return err
		}
		if len(k.Digest) != sha1.Size {
			return keyErr("string digest must be %d bytes", sha1.Size)
		}
	case KindRegion:
		if err := extra(k.Ruleset != "", k.Name != "", k.Path != "", k.Value != ""); err != nil {
			return err
		}
		if !validRegionKind(k.Region) {
			return keyErr("bad region kind %q", k.Region)
		}
		if len(k.Digest) != sha256.Size {
			return keyErr("region digest must be %d bytes", sha256.Size)
		}
	}
	return nil
}

// ParseKey parses a canonical key. It is strict: s parses only if
// ParseKey(s).String() == s, so lowercase %xx, needless escapes, raw control
// bytes, invalid UTF-8 and uppercase digest hex are all rejected.
func ParseKey(s string) (Key, error) {
	k, err := parseKey(s)
	if err != nil {
		return Key{}, err
	}
	if err := k.Validate(); err != nil {
		return Key{}, err
	}
	if k.String() != s {
		return Key{}, keyErr("non-canonical encoding %q", s)
	}
	return k, nil
}

func parseKey(s string) (Key, error) {
	scheme, rest, ok := strings.Cut(s, ":")
	if !ok {
		return Key{}, keyErr("missing scheme in %q", s)
	}
	switch scheme {
	case "yara":
		rs, name, ok := strings.Cut(rest, "/")
		if !ok {
			return Key{}, keyErr("yara key needs <ruleset>/<rule>")
		}
		return Key{Kind: KindYaraRule, Ruleset: rs, Name: name}, nil
	case "capa":
		name, err := unescapeText(rest)
		if err != nil {
			return Key{}, err
		}
		return Key{Kind: KindCapaRule, Name: name}, nil
	case "feature":
		path, val, ok := strings.Cut(rest, "=")
		if !ok {
			return Key{}, keyErr("feature key needs <path>=<value>")
		}
		v, err := unescapeText(val)
		if err != nil {
			return Key{}, err
		}
		return Key{Kind: KindFeature, Path: path, Value: v}, nil
	case "string":
		d, err := decodeDigest(rest, sha1.Size)
		if err != nil {
			return Key{}, err
		}
		return Key{Kind: KindString, Digest: d}, nil
	case "region":
		rk, dig, ok := strings.Cut(rest, ":")
		if !ok {
			return Key{}, keyErr("region key needs <kind>:<sha256>")
		}
		d, err := decodeDigest(dig, sha256.Size)
		if err != nil {
			return Key{}, err
		}
		return Key{Kind: KindRegion, Region: rk, Digest: d}, nil
	}
	return Key{}, keyErr("unknown scheme %q", scheme)
}

// MarshalText encodes the canonical form; UnmarshalText parses strictly.
func (k Key) MarshalText() ([]byte, error) {
	if err := k.Validate(); err != nil {
		return nil, err
	}
	return []byte(k.String()), nil
}

func (k *Key) UnmarshalText(b []byte) error {
	v, err := ParseKey(string(b))
	if err != nil {
		return err
	}
	*k = v
	return nil
}

// Equal reports whether a and b are the same key.
func (k Key) Equal(o Key) bool {
	return k.Kind == o.Kind && k.Ruleset == o.Ruleset && k.Name == o.Name &&
		k.Path == o.Path && k.Value == o.Value && k.Region == o.Region &&
		bytes.Equal(k.Digest, o.Digest)
}

// --- constructors ---

// YaraKey builds yara:<ruleset>/<rule>.
func YaraKey(ruleset, rule string) (Key, error) {
	k := Key{Kind: KindYaraRule, Ruleset: ruleset, Name: rule}
	return k, k.Validate()
}

// CapaKey builds capa:<rule name>. The name may contain any bytes; it is
// escaped on output.
func CapaKey(name string) (Key, error) {
	k := Key{Kind: KindCapaRule, Name: name}
	return k, k.Validate()
}

// FeatureKey builds feature:<path>=<value>. value must already be normalized
// (see NormalizeFeatureValue); it may be empty or hold arbitrary bytes.
func FeatureKey(path, value string) (Key, error) {
	k := Key{Kind: KindFeature, Path: path, Value: value}
	return k, k.Validate()
}

// StringKey builds string:<sha1 of the normalized value>.
func StringKey(normalized string) Key {
	d := sha1.Sum([]byte(normalized)) //nolint:gosec // grammar digest
	return Key{Kind: KindString, Digest: d[:]}
}

// String encodings, as named in string Evidence Meta["encoding"] and in the
// normalized value a string key hashes.
const (
	EncASCII   = "ascii"
	EncUTF16LE = "utf-16le"
	EncUTF8    = "utf-8"
)

// StringValueKey is the key of an extracted string: string:<sha1 of
// "<encoding>:<text>">. text is the decoded string exactly as extracted
// (no case folding or trimming, so a rule can match it byte for byte), and
// the encoding is part of the normalized value, so the same text as ASCII
// and as UTF-16LE gives two keys, one per rule string modifier. The key
// does not depend on the extractor: strx and FLOSS give the same key for
// the same string.
func StringValueKey(encoding, text string) Key {
	return StringKey(encoding + ":" + text)
}

// RegionKey builds region:<kind>:<sha256 of data>.
func RegionKey(kind string, data []byte) (Key, error) {
	d := sha256.Sum256(data)
	k := Key{Kind: KindRegion, Region: kind, Digest: d[:]}
	return k, k.Validate()
}

// --- lexical helpers ---

func isLower(c byte) bool { return c >= 'a' && c <= 'z' }
func isDigit(c byte) bool { return c >= '0' && c <= '9' }
func isAlpha(c byte) bool { return isLower(c) || (c >= 'A' && c <= 'Z') }
func isAlnum(c byte) bool { return isAlpha(c) || isDigit(c) }

func isLowerHex(s string, n int) bool {
	if len(s) != n {
		return false
	}
	for i := 0; i < len(s); i++ {
		if c := s[i]; !isDigit(c) && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func decodeDigest(s string, size int) ([]byte, error) {
	if !isLowerHex(s, size*2) {
		return nil, keyErr("digest must be %d lowercase hex digits", size*2)
	}
	d, _ := hex.DecodeString(s)
	return d, nil
}

// ruleset = (alnum / "_" / "-") *63(alnum / "_" / "-" / ".")
func validRuleset(s string) bool {
	if len(s) == 0 || len(s) > MaxRulesetLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		ok := isAlnum(c) || c == '_' || c == '-' || (i > 0 && c == '.')
		if !ok {
			return false
		}
	}
	return true
}

// ident = (alpha / "_") *127(alnum / "_")
func validIdent(s string) bool {
	if len(s) == 0 || len(s) > MaxIdentLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(isAlpha(c) || c == '_' || (i > 0 && isDigit(c))) {
			return false
		}
	}
	return true
}

// path = seg 1*("." seg); seg = (lower / "_") *(lower / digit / "_")
func validPath(s string) bool {
	if len(s) == 0 || len(s) > MaxFeaturePathLen {
		return false
	}
	segs := 0
	for seg := range strings.SplitSeq(s, ".") {
		segs++
		if len(seg) == 0 {
			return false
		}
		for i := 0; i < len(seg); i++ {
			c := seg[i]
			if !(isLower(c) || c == '_' || (i > 0 && isDigit(c))) {
				return false
			}
		}
	}
	return segs >= 2
}

// rkind = lower *31(lower / digit / "-")
func validRegionKind(s string) bool {
	if len(s) == 0 || len(s) > MaxRegionKindLen || !isLower(s[0]) {
		return false
	}
	for i := 1; i < len(s); i++ {
		if c := s[i]; !(isLower(c) || isDigit(c) || c == '-') {
			return false
		}
	}
	return true
}

const upperHex = "0123456789ABCDEF"

// escapeText writes s with "%", C0 controls, DEL and bytes of invalid UTF-8
// as %XX. Everything else, including valid non-ASCII UTF-8, is literal.
func escapeText(b *strings.Builder, s string) {
	for i := 0; i < len(s); {
		c := s[i]
		if c < utf8.RuneSelf {
			if c == '%' || c < 0x20 || c == 0x7f {
				b.WriteByte('%')
				b.WriteByte(upperHex[c>>4])
				b.WriteByte(upperHex[c&0xf])
			} else {
				b.WriteByte(c)
			}
			i++
			continue
		}
		r, n := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && n == 1 {
			b.WriteByte('%')
			b.WriteByte(upperHex[c>>4])
			b.WriteByte(upperHex[c&0xf])
			i++
			continue
		}
		b.WriteString(s[i : i+n])
		i += n
	}
}

// unescapeText decodes %XX (uppercase hex only). Canonical form is enforced
// by ParseKey re-encoding and comparing.
func unescapeText(s string) (string, error) {
	if strings.IndexByte(s, '%') < 0 {
		return s, nil
	}
	out := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c != '%' {
			out = append(out, c)
			continue
		}
		if i+2 >= len(s) {
			return "", keyErr("truncated %%-escape")
		}
		hi, ok1 := unhexUpper(s[i+1])
		lo, ok2 := unhexUpper(s[i+2])
		if !ok1 || !ok2 {
			return "", keyErr("bad %%-escape %q (uppercase hex required)", s[i:i+3])
		}
		out = append(out, hi<<4|lo)
		i += 2
	}
	return string(out), nil
}

func unhexUpper(c byte) (byte, bool) {
	switch {
	case isDigit(c):
		return c - '0', true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	}
	return 0, false
}

// RegionSel is the region kind of an analyst selection:
// region:sel:<sha256 of the selected bytes>.
// The detection cart computes it when a
// selection item enters the cart.
const RegionSel = "sel"

// SelectionKey is the region:sel key of selected bytes.
func SelectionKey(data []byte) Key {
	d := sha256.Sum256(data)
	return Key{Kind: KindRegion, Region: RegionSel, Digest: d[:]}
}

// IsSelectionKey reports whether s is a region:sel key.
func IsSelectionKey(s string) bool {
	return strings.HasPrefix(s, keyPrefix[KindRegion]+RegionSel+":")
}
