package evlist

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"staticbench/internal/bus"
	"staticbench/internal/engine/yarax/modschema"
	"staticbench/internal/evidence"
	"staticbench/internal/session"
	"staticbench/internal/tui/views"
)

// schemaPaths is every leaf path of mod's schema, its module dropped
// ("assembly_refs.name"), arrays elided as the features adapter writes
// them.
func schemaPaths(m *modschema.Module) []string {
	var out []string
	var walk func(msg, prefix string, seen []string)
	walk = func(msg, prefix string, seen []string) {
		if slices.Contains(seen, msg) {
			return // a message that holds itself
		}
		seen = append(seen, msg)
		for _, f := range m.Messages[msg] {
			p := f.Name
			if prefix != "" {
				p = prefix + "." + f.Name
			}
			if f.Type == modschema.TypeMessage {
				walk(f.TypeName, p, seen)
				continue
			}
			out = append(out, p)
		}
	}
	walk(m.Root, "", nil)
	return out
}

// TestAbbrevPathUnique: no two paths of one module's schema shorten
// alike, so a row whose path is shortened still says which it is
// ("ass…name" was dotnet.assembly.name and
// dotnet.assembly_refs.name both).
func TestAbbrevPathUnique(t *testing.T) {
	s, err := modschema.ModuleSchema()
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for name, m := range s.Modules {
		seen := map[string]string{}
		for _, p := range schemaPaths(m) {
			n++
			for _, a := range []string{abbrevPath(p), "all:" + abbrevAll(p)} {
				if o, ok := seen[a]; ok && o != p {
					t.Errorf("%s: %s and %s both shorten to %s", name, o, p, a)
				}
				seen[a] = p
			}
		}
	}
	if n < 500 {
		t.Fatalf("only %d paths in the schema: the walk is wrong", n)
	}
}

func TestAbbrevPath(t *testing.T) {
	for in, want := range map[string]string{
		"assembly_refs.name":                            "asm_refs.name",
		"assembly.name":                                 "asm.name",
		"classes.methods.parameters.name":               "cls.mth.par.name",
		"signatures.countersignatures.chain.thumbprint": "sig.csig.chain.thumbprint",
		"number_of_delayed_imported_functions":          "n_delayed_imported_functions",
		"imphash":                                       "imphash",
		"linker_version.major":                          "link_ver.major",
	} {
		if got := abbrevPath(in); got != want {
			t.Errorf("abbrevPath(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestFitPath(t *testing.T) {
	for _, c := range []struct {
		path  string
		vw    int
		w     int
		short bool
		want  string
	}{
		{"assembly_refs.name", 8, 40, false, "assembly_refs.name"},
		{"assembly_refs.name", 8, 23, false, "asm_refs.name"},
		{"assembly_refs.name", 8, 14, false, "…efs.name"},
		{"imphash", 32, 14, false, "imphash"},
		// A row of its group has no room: short words, with room or not.
		{"signatures.issuer", 8, 40, true, "sig.issuer"},
		{"assembly_refs.name", 8, 14, true, "…efs.name"},
		{"imphash", 32, 60, true, "imphash"},
	} {
		if got := fitPath(c.path, c.vw, c.w, c.short); got != c.want {
			t.Errorf("fitPath(%q, %d, %d, %v) = %q, want %q", c.path, c.vw, c.w, c.short, got, c.want)
		}
	}
}

// TestFeatureGroups: the FEATURES section, once its "+N more" is opened,
// lists a row per path with its count, its values under it when it is
// opened (Fold, as Space and a click do), a path of one value as its own
// row; the folded section still lists the first rows flat; a jump to a
// value opens its path; and hovering a row says its whole path.
func TestFeatureGroups(t *testing.T) {
	st := session.NewStore(buf, 1<<20)
	var fs []evidence.Evidence
	for i := range 20 {
		fs = append(fs, feature("dotnet.classes.methods.name", fmt.Sprintf("M%02d", i)))
	}
	fs = append(fs, feature("dotnet.assembly.name", "Stub"), feature("dotnet.assembly_refs.name", "mscorlib"), feature("dotnet.assembly_refs.name", "System"))
	st.Apply(bus.EvidenceBatch{Buffer: buf, Engine: "features", Evidence: fs, Done: true})
	v := New(func() *session.Store { return st }, Options{})
	text := func() string { return strings.Join(render(v, 26, 16), "\n") }
	if f := text(); !strings.Contains(f, "+11 more") || strings.Contains(f, " 20 ▸") {
		t.Fatalf("folded section:\n%s", f)
	}
	find := func(sub string) int {
		for i, l := range render(v, 26, 16) {
			if strings.Contains(l, sub) {
				return i
			}
		}
		t.Fatalf("no %q in\n%s", sub, text())
		return -1
	}
	v.Fold(&views.Point{X: 2, Y: find("+11 more")})
	f := text()
	for _, want := range []string{" assembly.name Stub", " assembly_refs.name    2 ▸", " cls.mth.name         20 ▸"} {
		if !strings.Contains(f, want) {
			t.Errorf("no %q in\n%s", want, f)
		}
	}
	if strings.Contains(f, "M00") {
		t.Errorf("a closed path lists its values:\n%s", f)
	}
	v.Fold(&views.Point{X: 2, Y: find("assembly_refs.name")})
	f = text()
	if !strings.Contains(f, "assembly_refs.name    2 ▾") || !strings.Contains(f, "   mscorlib") || !strings.Contains(f, "   System") {
		t.Errorf("opened path:\n%s", f)
	}
	if title, _, ok := v.TipAt(views.Point{X: 3, Y: find("assembly_refs.name")}); !ok || title != "dotnet.assembly_refs.name" {
		t.Errorf("tip %q %v", title, ok)
	}
	if title, _, ok := v.TipAt(views.Point{X: 3, Y: find("assembly.name")}); !ok || title != "dotnet.assembly.name" {
		t.Errorf("tip %q %v", title, ok)
	}
	// Space on a value closes its path, the cursor on the path's row.
	v.MoveTo(views.Point{X: 3, Y: find("mscorlib")})
	if k, ok := v.CursorKey(); !ok || k != fs[21].Key {
		t.Fatalf("cursor %q", k)
	}
	v.Fold(nil)
	if f := text(); strings.Contains(f, "mscorlib") || v.CursorObject() != views.ObjFold {
		t.Errorf("after folding from a value:\n%s", f)
	}
	// A jump to a value opens its path.
	if !v.SelectKey(fs[7].Key) {
		t.Fatal("SelectKey")
	}
	if f := text(); !strings.Contains(f, "   M07") {
		t.Errorf("jump target not listed:\n%s", f)
	}
}

// TestShortWordsByGroup: whole or short is chosen for a group of paths.
// signatures.issuer has room at 26
// cells and signatures.certificates.issuer has none: both are written
// with sig, and a group whose rows all have room is left whole. A wide
// panel writes every path whole.
func TestShortWordsByGroup(t *testing.T) {
	st := session.NewStore(buf, 1<<20)
	fs := []evidence.Evidence{
		feature("pe.signatures.issuer", "CA"),
		feature("pe.signatures.certificates.issuer", "CA"),
		feature("pe.signatures.certificates.issuer", "Root"),
		feature("pe.signatures.signer_info.chain.issuer", "CA"),
		feature("pe.signatures.signer_info.chain.issuer", "Root"),
		feature("pe.sections.name", ".text"),
	}
	st.Apply(bus.EvidenceBatch{Buffer: buf, Engine: "features", Evidence: fs, Done: true})
	v := New(func() *session.Store { return st }, Options{})
	f := strings.Join(render(v, 26, 16), "\n")
	for _, want := range []string{" sig.issuer CA", " sig.cert.issuer CA", "sgn_info.chain.issuer CA", " sections.name .text"} {
		if !strings.Contains(f, want) {
			t.Errorf("no %q in\n%s", want, f)
		}
	}
	if strings.Contains(f, "signatures") {
		t.Errorf("a row of the group is whole beside short ones:\n%s", f)
	}
	f = strings.Join(render(v, 60, 16), "\n")
	for _, want := range []string{" signatures.issuer CA", " signatures.certificates.issuer", " signatures.signer_info.chain.issuer"} {
		if !strings.Contains(f, want) {
			t.Errorf("wide: no %q in\n%s", want, f)
		}
	}
}
