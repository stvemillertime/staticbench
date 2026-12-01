package wizard

import (
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"staticbench/internal/tomlsafe"
)

// FieldType is a metadata field's type.
type FieldType string

const (
	TypeString FieldType = "string" // quoted; min/max bound its length
	TypeInt    FieldType = "int"    // bare; min/max bound its value
	TypeDate   FieldType = "date"   // YYYY-MM-DD
	TypeSHA256 FieldType = "sha256" // 64 hex digits
	TypeEnum   FieldType = "enum"   // one of Values
	TypeList   FieldType = "list"   // comma-separated, written as one string
)

// Field is one metadata field.
type Field struct {
	Name     string    `toml:"-"`
	Type     FieldType `toml:"type"`
	Required bool      `toml:"required"`
	Min      *int      `toml:"min"`
	Max      *int      `toml:"max"`
	Values   []string  `toml:"values"`
	// Auto fields are maintained by the wizard (date, version, status,
	// cart_flags…) and are not edited by hand.
	Auto bool   `toml:"-"`
	Help string `toml:"help"`
}

// Schema is a rule set's metadata fields, in the order rules write them.
type Schema struct {
	Fields []Field
	// Source is where it came from: "default" or a schema.toml path.
	Source string
}

func ip(n int) *int { return &n }

// DefaultSchema is the required metadata table.
func DefaultSchema() Schema {
	return Schema{Source: "default", Fields: []Field{
		{Name: "author", Type: TypeString, Required: true, Min: ip(1), Max: ip(64), Help: "from config.toml [wizard] author"},
		{Name: "date", Type: TypeDate, Required: true, Auto: true, Help: "set on first save"},
		{Name: "modified", Type: TypeDate, Auto: true, Help: "set when a saved draft is saved again"},
		{Name: "version", Type: TypeInt, Required: true, Auto: true, Min: ip(1), Help: "incremented on every publish"},
		{Name: "description", Type: TypeString, Max: ip(200), Help: "optional · up to 200 characters"},
		{Name: "reference_sha256", Type: TypeSHA256, Help: "the first reference binary"},
		{Name: "case", Type: TypeString, Auto: true, Help: "the case the rule came from (none for a rule with no sample)"},
		{Name: "cart_flags", Type: TypeList, Required: true, Auto: true, Help: "the cart items the rule uses"},
		{Name: "status", Type: TypeEnum, Required: true, Auto: true, Values: []string{"draft", "published"}},
		{Name: "score", Type: TypeInt, Required: true, Min: ip(0), Max: ip(100), Help: "analyst confidence, 0–100"},
		{Name: "ttp", Type: TypeList, Help: "ATT&CK or MBC IDs, comma-separated"},
	}}
}

// autoFields are the default fields the wizard maintains itself, whatever
// a schema.toml says about them.
var autoFields = []string{"date", "modified", "version", "case", "cart_flags", "status"}

var fieldName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,63}$`)

// schemaFile is schema.toml:
//
//	# rulesets/drafts/schema.toml
//	[fields.description]
//	min = 20
//	[fields.reviewer]
//	type = "string"
//	required = true
//
// A field named like a default one changes only the keys it sets; a new
// field is added after the defaults (in name order), with type string
// unless it says otherwise.
type schemaFile struct {
	Fields map[string]map[string]any `toml:"fields"`
}

// ParseSchema reads a schema.toml over the default schema.
func ParseSchema(b []byte, source string) (Schema, error) {
	var f schemaFile
	md, err := tomlsafe.Decode(b, &f)
	if err != nil {
		return Schema{}, fmt.Errorf("%s: %w", source, err)
	}
	if und := md.Undecoded(); len(und) > 0 {
		return Schema{}, fmt.Errorf("%s: unknown key %q (only [fields.<name>] tables)", source, und[0].String())
	}
	s := DefaultSchema()
	s.Source = source
	names := make([]string, 0, len(f.Fields))
	for n := range f.Fields {
		names = append(names, n)
	}
	slices.Sort(names)
	for _, name := range names {
		if !fieldName.MatchString(name) {
			return Schema{}, fmt.Errorf("%s: %q is not a valid meta identifier", source, name)
		}
		i := slices.IndexFunc(s.Fields, func(f Field) bool { return f.Name == name })
		fld := Field{Name: name, Type: TypeString}
		if i >= 0 {
			fld = s.Fields[i]
		}
		for k, v := range f.Fields[name] {
			if err := setKey(&fld, k, v); err != nil {
				return Schema{}, fmt.Errorf("%s: fields.%s.%s: %w", source, name, k, err)
			}
		}
		if slices.Contains(autoFields, name) && i >= 0 {
			fld.Auto = true
		}
		if fld.Type == TypeEnum && len(fld.Values) == 0 {
			return Schema{}, fmt.Errorf("%s: fields.%s: an enum needs values", source, name)
		}
		if i >= 0 {
			s.Fields[i] = fld
		} else {
			s.Fields = append(s.Fields, fld)
		}
	}
	return s, nil
}

func setKey(f *Field, k string, v any) error {
	num := func() (*int, error) {
		n, ok := v.(int64)
		if !ok {
			return nil, fmt.Errorf("want an integer")
		}
		return ip(int(n)), nil
	}
	var err error
	switch k {
	case "type":
		s, ok := v.(string)
		t := oldType(FieldType(s))
		if !ok || !slices.Contains([]FieldType{TypeString, TypeInt, TypeDate, TypeSHA256, TypeEnum, TypeList}, t) {
			return fmt.Errorf("unknown type %v", v)
		}
		f.Type = t
	case "required":
		b, ok := v.(bool)
		if !ok {
			return fmt.Errorf("want true or false")
		}
		f.Required = b
	case "min":
		f.Min, err = num()
	case "max":
		f.Max, err = num()
	case "help":
		s, ok := v.(string)
		if !ok {
			return fmt.Errorf("want a string")
		}
		f.Help = s
	case "values":
		vs, ok := v.([]any)
		if !ok {
			return fmt.Errorf("want a list of strings")
		}
		f.Values = nil
		for _, x := range vs {
			s, ok := x.(string)
			if !ok {
				return fmt.Errorf("want a list of strings")
			}
			f.Values = append(f.Values, s)
		}
	default:
		return fmt.Errorf("unknown key (type, required, min, max, values, help)")
	}
	return err
}

// Field looks a field up.
func (s Schema) Field(name string) (Field, bool) {
	i := slices.IndexFunc(s.Fields, func(f Field) bool { return f.Name == name })
	if i < 0 {
		return Field{}, false
	}
	return s.Fields[i], true
}

// Meta is a rule's metadata under a schema: one value per field, as text.
type Meta struct {
	Fields []Field
	Values map[string]string
}

// Get is a field's value.
func (m Meta) Get(name string) string { return m.Values[name] }

// Set sets a field's value.
func (m *Meta) Set(name, v string) {
	if m.Values == nil {
		m.Values = map[string]string{}
	}
	m.Values[name] = v
}

// Note sets an auto field, adding it as an optional string when the
// schema does not have it (the A/B decision).
func (m *Meta) Note(name, v string) {
	if _, ok := (Schema{Fields: m.Fields}).Field(name); !ok {
		m.Fields = append(slices.Clip(m.Fields), Field{Name: name, Type: TypeString, Auto: true, Help: "kept by the wizard"})
	}
	m.Set(name, v)
}

// NewMeta pre-fills metadata from the config, the sample and the case
// (wizard step 7): author, date, version 1, the sample as reference, the case (the sample's sha256
// prefix: cases are keyed by sample), status draft and score 50.
func NewMeta(s Schema, author, today string, sm Sample) Meta {
	if len(s.Fields) == 0 {
		s = DefaultSchema()
	}
	m := Meta{Fields: s.Fields, Values: map[string]string{}}
	sha := sm.SHA256.String()
	ref, kase := sha, sha[:12]
	if sm.None { // a rule from an idea: no reference binary, no case
		ref, kase = "", ""
	}
	for k, v := range map[string]string{
		"author": author, "date": today, "version": "1",
		"reference_sha256": ref, "case": kase, "status": "draft", "score": "50",
	} {
		if _, ok := s.Field(k); ok {
			m.Values[k] = v
		}
	}
	return m
}

// literal is a field's value as YARA-X meta: strings quoted, ints bare.
// Empty optional fields are left out.
func (m Meta) literal(f Field) (string, bool) {
	v := strings.TrimSpace(m.Values[f.Name])
	if v == "" {
		return "", false
	}
	if f.Type == TypeInt {
		if _, err := strconv.ParseInt(v, 10, 64); err == nil {
			return v, true
		}
	}
	return MetaString(v), true
}

// MetaString is v as a YARA-X string literal. YARA-X knows only \\, \",
// \n, \r, \t and \xHH (checked against yr 1.23: `\u` is E029), so a
// byte that is not printable (control bytes, invalid UTF-8, format runes
// such as U+202E) is written as \xHH and printable text is kept.
func MetaString(v string) string {
	var b strings.Builder
	b.WriteByte('"')
	for i := 0; i < len(v); {
		r, n := utf8.DecodeRuneInString(v[i:])
		switch {
		case r == '"':
			b.WriteString(`\"`)
		case r == '\\':
			b.WriteString(`\\`)
		case r == '\n':
			b.WriteString(`\n`)
		case r == '\r':
			b.WriteString(`\r`)
		case r == '\t':
			b.WriteString(`\t`)
		case r == utf8.RuneError && n <= 1, !unicode.IsPrint(r):
			for _, c := range []byte(v[i : i+n]) {
				fmt.Fprintf(&b, `\x%02x`, c)
			}
		default:
			b.WriteString(v[i : i+n])
		}
		i += n
	}
	b.WriteByte('"')
	return b.String()
}

// Problem is a metadata value that does not satisfy the schema.
type Problem struct {
	Field string
	Text  string
}

var (
	reDate   = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}$`)
	reSHA256 = regexp.MustCompile(`^[0-9a-fA-F]{64}$`)
	reIdent  = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,127}$`)
)

// keywords are YARA-X words a rule cannot be named.
var keywords = []string{"all", "and", "any", "ascii", "at", "base64", "base64wide", "condition", "contains",
	"endswith", "entrypoint", "false", "filesize", "for", "fullword", "global", "icontains", "iendswith",
	"iequals", "import", "in", "include", "istartswith", "matches", "meta", "none", "nocase", "not", "of",
	"or", "private", "rule", "startswith", "strings", "them", "true", "wide", "with", "xor", "defined"}

// CheckName says what is wrong with a rule name, or "".
func CheckName(name string) string {
	switch {
	case name == "":
		return "the rule needs a name"
	case !reIdent.MatchString(name):
		return "a rule name is letters, digits and _, not starting with a digit, at most 128"
	case slices.Contains(keywords, name):
		return name + " is a YARA-X keyword"
	}
	return ""
}

// Validate checks the metadata (wizard step 7: "blocked until valid").
func (m Meta) Validate() []Problem {
	var ps []Problem
	for _, f := range m.Fields {
		v := strings.TrimSpace(m.Values[f.Name])
		bad := func(format string, a ...any) { ps = append(ps, Problem{f.Name, fmt.Sprintf(format, a...)}) }
		if v == "" {
			if f.Required {
				bad("required")
			}
			continue
		}
		switch f.Type {
		case TypeString:
			n := len([]rune(v))
			if f.Min != nil && n < *f.Min || f.Max != nil && n > *f.Max {
				bad("%d characters (%s)", n, bounds(f, "characters"))
			}
		case TypeInt:
			n, err := strconv.Atoi(v)
			if err != nil {
				bad("not a whole number")
			} else if f.Min != nil && n < *f.Min || f.Max != nil && n > *f.Max {
				bad("%d is out of range (%s)", n, bounds(f, ""))
			}
		case TypeDate:
			if _, err := time.Parse(time.DateOnly, v); err != nil || !reDate.MatchString(v) {
				bad("not a YYYY-MM-DD date")
			}
		case TypeSHA256:
			if !reSHA256.MatchString(v) {
				bad("not a sha256")
			}
		case TypeEnum:
			if !slices.Contains(f.Values, v) {
				bad("one of %s", strings.Join(f.Values, ", "))
			}
		case TypeList:
			for x := range strings.SplitSeq(v, ",") {
				if strings.TrimSpace(x) == "" {
					bad("an empty item in the list")
					break
				}
			}
		}
	}
	return ps
}

func bounds(f Field, unit string) string {
	switch {
	case f.Min != nil && f.Max != nil:
		return strings.TrimSpace(fmt.Sprintf("%d–%d %s", *f.Min, *f.Max, unit))
	case f.Min != nil:
		return strings.TrimSpace(fmt.Sprintf("at least %d %s", *f.Min, unit))
	case f.Max != nil:
		return strings.TrimSpace(fmt.Sprintf("at most %d %s", *f.Max, unit))
	}
	return ""
}
