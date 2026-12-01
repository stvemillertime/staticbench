// Package modschema is the YARA-X feature modules' schema, read from the
// vendored .proto files: pure Go, a leaf, so the detection cart and the
// views that draw it never reach the YARA-X engine or its C library
// (ADR 0003). yarax aliases it; the C API fork decodes
// module output with the same files (Protos).
package modschema

import (
	"embed"
	"fmt"
	"strings"
	"sync"
)

// The module schema: which fields of the YARA-X feature modules are
// arrays, maps, enums or scalars, read from the vendored .proto files
// (protos/, the same files the capi fork decodes with). The features
// adapter flattens module output into dotted paths with array indexes
// elided ("pe.sections.name"), so turning a feature key back into a YARA-X
// condition (the detection cart) needs to know where the arrays
// were: "for any s in pe.sections : (s.name == ...)".

// Protos are the module .proto files vendored from yara-x v1.25.0
// (lib/src/modules/protos, BSD-3-Clause), under protos/. Refresh them
// with the C library.
//
//go:embed protos/*.proto
var Protos embed.FS

// FieldType is the shape of a module field's value.
type FieldType uint8

const (
	TypeMessage FieldType = iota
	TypeString            // string
	TypeBytes             // bytes (a YARA-X string)
	TypeInt               // every integer type
	TypeFloat             // float, double
	TypeBool              // bool
	TypeEnum              // an enum: an integer, its names are constants
	TypeMap               // map<string, string> (pe.version_info)
)

// Field is one field of a module message.
type Field struct {
	Name     string
	Type     FieldType
	TypeName string // the message or enum name for TypeMessage and TypeEnum
	Repeated bool
}

// Enum is one enum: Inline enums put their value names in the module's
// namespace (pe.MACHINE_AMD64); others are reached through the enum's name
// (pe.Machine.MACHINE_AMD64).
type Enum struct {
	Name   string
	Inline bool
	Values map[string]bool
}

// Module is one module's schema.
type Module struct {
	Name     string
	Root     string // root message name
	Messages map[string][]Field
	Enums    map[string]*Enum
}

// Schema is every vendored module's schema.
type Schema struct {
	Modules map[string]*Module
}

var (
	schemaOnce sync.Once
	schema     *Schema
	schemaErr  error
)

// ModuleSchema parses the vendored protos once.
func ModuleSchema() (*Schema, error) {
	schemaOnce.Do(func() {
		schema, schemaErr = parseSchema()
	})
	return schema, schemaErr
}

func parseSchema() (*Schema, error) {
	s := &Schema{Modules: map[string]*Module{}}
	ents, err := Protos.ReadDir("protos")
	if err != nil {
		return nil, err
	}
	for _, e := range ents {
		if e.Name() == "yara.proto" {
			continue
		}
		b, err := Protos.ReadFile("protos/" + e.Name())
		if err != nil {
			return nil, err
		}
		m, err := parseProto(string(b))
		if err != nil {
			return nil, fmt.Errorf("yarax: %s: %w", e.Name(), err)
		}
		if m.Root != "" {
			s.Modules[m.Name] = m
		}
	}
	return s, nil
}

// Resolve walks a dotted feature path ("pe.sections.name") through the
// schema. The last step is the leaf. ok is false when the module or any
// field is unknown, or a non-leaf step is not a message.
func (s *Schema) Resolve(path string) (mod *Module, steps []Field, ok bool) {
	parts := strings.Split(path, ".")
	if s == nil || len(parts) < 2 {
		return nil, nil, false
	}
	mod = s.Modules[parts[0]]
	if mod == nil {
		return nil, nil, false
	}
	msg := mod.Root
	for i, name := range parts[1:] {
		f, found := mod.field(msg, name)
		if !found {
			return nil, nil, false
		}
		steps = append(steps, f)
		last := i == len(parts)-2
		if !last {
			if f.Type != TypeMessage {
				return nil, nil, false
			}
			msg = f.TypeName
		}
	}
	return mod, steps, true
}

func (m *Module) field(msg, name string) (Field, bool) {
	for _, f := range m.Messages[msg] {
		if f.Name == name {
			return f, true
		}
	}
	return Field{}, false
}

// --- a small proto2 reader: enough for YARA-X's module protos ---

type ptok struct {
	text string
	str  bool
}

func lexProto(src string) []ptok {
	var out []ptok
	for i := 0; i < len(src); {
		c := src[i]
		switch {
		case c == '/' && i+1 < len(src) && src[i+1] == '/':
			for i < len(src) && src[i] != '\n' {
				i++
			}
		case c == '/' && i+1 < len(src) && src[i+1] == '*':
			j := strings.Index(src[i+2:], "*/")
			if j < 0 {
				return out
			}
			i += j + 4
		case c == ' ' || c == '\t' || c == '\n' || c == '\r':
			i++
		case c == '"' || c == '\'':
			j := i + 1
			for j < len(src) && src[j] != c {
				if src[j] == '\\' {
					j++
				}
				j++
			}
			out = append(out, ptok{text: src[i+1 : min(j, len(src))], str: true})
			i = j + 1
		case isProtoWord(c):
			j := i
			for j < len(src) && (isProtoWord(src[j]) || src[j] == '.') {
				j++
			}
			out = append(out, ptok{text: src[i:j]})
			i = j
		default:
			out = append(out, ptok{text: string(c)})
			i++
		}
	}
	return out
}

func isProtoWord(c byte) bool {
	return c == '_' || c == '-' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
}

// skipStatement returns the index after the ';' that ends the statement
// starting at i, skipping balanced braces, brackets and parentheses.
func skipStatement(t []ptok, i int) int {
	depth := 0
	for ; i < len(t); i++ {
		if t[i].str {
			continue
		}
		switch t[i].text {
		case "{", "[", "(":
			depth++
		case "}", "]", ")":
			depth--
		case ";":
			if depth == 0 {
				return i + 1
			}
		}
	}
	return i
}

var scalarTypes = map[string]FieldType{
	"string": TypeString, "bytes": TypeBytes, "bool": TypeBool, "float": TypeFloat, "double": TypeFloat,
	"int32": TypeInt, "int64": TypeInt, "uint32": TypeInt, "uint64": TypeInt, "sint32": TypeInt, "sint64": TypeInt,
	"fixed32": TypeInt, "fixed64": TypeInt, "sfixed32": TypeInt, "sfixed64": TypeInt,
}

func parseProto(src string) (*Module, error) {
	t := lexProto(src)
	m := &Module{Messages: map[string][]Field{}, Enums: map[string]*Enum{}}
	var rawFields []struct {
		msg string
		f   Field
		typ string
	}
	for i := 0; i < len(t); {
		switch t[i].text {
		case "package":
			if i+1 < len(t) {
				m.Name = t[i+1].text
			}
			i = skipStatement(t, i)
		case "option":
			end := skipStatement(t, i)
			for j := i; j < end; j++ {
				if t[j].text == "root_message" && j+2 < end && t[j+2].str {
					m.Root = strings.TrimPrefix(t[j+2].text, m.Name+".")
				}
			}
			i = end
		case "message":
			if i+2 >= len(t) || t[i+2].text != "{" {
				return nil, fmt.Errorf("message without a body")
			}
			name := t[i+1].text
			m.Messages[name] = nil
			i += 3
			for i < len(t) && t[i].text != "}" {
				switch t[i].text {
				case "option", "reserved", "extensions":
					i = skipStatement(t, i)
				case "map":
					// map < K , V > name = N ;
					if i+7 >= len(t) {
						return nil, fmt.Errorf("%s: bad map field", name)
					}
					rawFields = append(rawFields, struct {
						msg string
						f   Field
						typ string
					}{name, Field{Name: t[i+6].text, Type: TypeMap}, "map"})
					i = skipStatement(t, i)
				case "required", "optional", "repeated":
					if i+2 >= len(t) {
						return nil, fmt.Errorf("%s: bad field", name)
					}
					rawFields = append(rawFields, struct {
						msg string
						f   Field
						typ string
					}{name, Field{Name: t[i+2].text, Repeated: t[i].text == "repeated"}, t[i+1].text})
					i = skipStatement(t, i)
				default:
					return nil, fmt.Errorf("%s: unexpected %q", name, t[i].text)
				}
			}
			i++
		case "enum":
			if i+2 >= len(t) || t[i+2].text != "{" {
				return nil, fmt.Errorf("enum without a body")
			}
			e := &Enum{Name: t[i+1].text, Values: map[string]bool{}}
			m.Enums[e.Name] = e
			i += 3
			for i < len(t) && t[i].text != "}" {
				end := skipStatement(t, i)
				if t[i].text == "option" {
					for j := i; j < end; j++ {
						if t[j].text == ".inline" || t[j].text == "inline" {
							e.Inline = j+2 < end && t[j+2].text == "true"
						}
					}
				} else {
					e.Values[t[i].text] = true
				}
				i = end
			}
			i++
		default:
			i = skipStatement(t, i)
		}
	}
	for _, rf := range rawFields {
		f := rf.f
		if f.Type != TypeMap {
			typ := strings.TrimPrefix(rf.typ, m.Name+".")
			if st, ok := scalarTypes[typ]; ok {
				f.Type = st
			} else if _, ok := m.Enums[typ]; ok {
				f.Type, f.TypeName = TypeEnum, typ
			} else if _, ok := m.Messages[typ]; ok {
				f.Type, f.TypeName = TypeMessage, typ
			} else {
				return nil, fmt.Errorf("%s.%s: unknown type %q", rf.msg, f.Name, rf.typ)
			}
		}
		m.Messages[rf.msg] = append(m.Messages[rf.msg], f)
	}
	return m, nil
}
