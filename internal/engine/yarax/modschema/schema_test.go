package modschema

import "testing"

func TestModuleSchema(t *testing.T) {
	s, err := ModuleSchema()
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		path     string
		repeated []bool
		leaf     FieldType
	}{
		{"pe.number_of_sections", []bool{false}, TypeInt},
		{"pe.sections.name", []bool{true, false}, TypeBytes},
		{"pe.machine", []bool{false}, TypeEnum},
		{"pe.version_info", []bool{false}, TypeMap},
		{"pe.signatures.certificates.issuer", []bool{true, true, false}, TypeString},
		{"dotnet.guids", []bool{true}, TypeString},
		{"elf.type", []bool{false}, TypeEnum},
		{"macho.dylibs.name", []bool{true, false}, TypeBytes},
	}
	for _, c := range cases {
		_, steps, ok := s.Resolve(c.path)
		if !ok {
			t.Errorf("%s: not resolved", c.path)
			continue
		}
		if len(steps) != len(c.repeated) {
			t.Errorf("%s: %d steps", c.path, len(steps))
			continue
		}
		for i, f := range steps {
			if f.Repeated != c.repeated[i] {
				t.Errorf("%s: step %s repeated=%v", c.path, f.Name, f.Repeated)
			}
		}
		if got := steps[len(steps)-1].Type; got != c.leaf {
			t.Errorf("%s: leaf type %d, want %d", c.path, got, c.leaf)
		}
	}
	for _, p := range []string{"pe.nope", "sb.pe.foo", "pe.sections.name.x", "pe"} {
		if _, _, ok := s.Resolve(p); ok {
			t.Errorf("%s resolved", p)
		}
	}
	if e := s.Modules["pe"].Enums["Machine"]; e == nil || !e.Inline || !e.Values["MACHINE_AMD64"] {
		t.Errorf("pe.Machine enum: %+v", e)
	}
}
