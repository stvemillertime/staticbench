package parsers

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"testing"

	yara_x "github.com/VirusTotal/yara-x/go"

	"staticbench/internal/buffer"
	"staticbench/internal/derive"
	"staticbench/internal/engine/yarax"
	"staticbench/internal/engine/yarax/modschema"
	"staticbench/internal/parsers/obj"
	"staticbench/testdata/gen"
)

func TestDispatch(t *testing.T) {
	for _, v := range gen.Wellformed() {
		f, err := Parse(v.Data)
		if err != nil || f.Format != v.Format {
			t.Errorf("%s: %v, format %v", v.Name, err, f)
		}
	}
	for _, d := range [][]byte{nil, gen.Random(4096, 1), []byte("MZ"), []byte("PK\x03\x04rest")} {
		if _, err := Parse(d); !errors.Is(err, ErrUnsupported) {
			t.Errorf("%q: %v", d[:min(len(d), 4)], err)
		}
	}
}

// TestDocumentDispatch: Document runs the parser Sniff names for every
// document fixture, Parse leaves them alone (it is the object-file
// parse the code model is built from), Any takes either, and every
// recipe a parser puts on a row is one derive would run.
func TestDocumentDispatch(t *testing.T) {
	for _, v := range gen.Documents() {
		if _, err := Parse(v.Data); !errors.Is(err, ErrUnsupported) {
			t.Errorf("%s: Parse: %v", v.Name, err)
		}
		f, err := Document(v.Data)
		if err != nil || f.Format != v.Format || !f.Document() || len(f.Parts) == 0 || f.Title == "" {
			t.Errorf("%s: %v, %+v", v.Name, err, f)
			continue
		}
		if err := f.Validate(int64(len(v.Data))); err != nil {
			t.Errorf("%s: %v", v.Name, err)
		}
		if g, err := Any(v.Data); err != nil || g.Format != v.Format {
			t.Errorf("%s: Any: %v", v.Name, err)
		}
		var walk func(ps []obj.Part)
		walk = func(ps []obj.Part) {
			for _, p := range ps {
				if p.Recipe != "" {
					if _, err := derive.Parse(p.Recipe); err != nil {
						t.Errorf("%s: part %q: recipe %q: %v", v.Name, p.Label, p.Recipe, err)
					}
				}
				walk(p.Children)
			}
		}
		walk(f.Parts)
	}
	for _, v := range gen.Wellformed() {
		if _, err := Document(v.Data); !errors.Is(err, ErrUnsupported) {
			t.Errorf("%s: Document on an object file: %v", v.Name, err)
		}
		if f, err := Any(v.Data); err != nil || f.Document() {
			t.Errorf("%s: Any: %v", v.Name, err)
		}
	}
	for name, d := range map[string][]byte{"empty": nil, "dex": gen.DEX("Lsb/A;")} {
		if _, err := Document(d); !errors.Is(err, ErrUnsupported) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// Any malformed document is rejected or survived, never a panic,
	// and what comes back is in bounds.
	for _, v := range gen.MalformedDocuments() {
		if f, _ := Document(v.Data); f != nil {
			if err := f.Validate(int64(len(v.Data))); err != nil {
				t.Errorf("%s: %v", v.Name, err)
			}
		}
	}
}

// TestFaultOnTruncatedMapping truncates a mapped file under the parser:
// reading past the new end faults, and Parse must return the fault as an
// error instead of crashing.
func TestFaultOnTruncatedMapping(t *testing.T) {
	p := filepath.Join(t.TempDir(), "s.bin")
	if err := os.WriteFile(p, gen.SizedPE(1<<20, 3), 0o600); err != nil {
		t.Fatal(err)
	}
	data, closeFn, err := buffer.Map(p)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = closeFn() }()
	if err := os.Truncate(p, 0x200); err != nil {
		t.Fatal(err)
	}
	_, err = Parse(data)
	var fe *buffer.FaultError
	if !errors.As(err, &fe) {
		t.Fatalf("got %v, want a *buffer.FaultError", err)
	}
}

// TestMirrorsMatchYARAX runs yr dump on every wellformed fixture and checks
// both directions for every mirrored path: each sb.* value is one YARA-X
// reports at the mirror path, and each non-empty YARA-X value there is one
// the parser emits. This is the value-format contract the features adapter's
// cross-check relies on.
func TestMirrorsMatchYARAX(t *testing.T) {
	if _, err := exec.LookPath("yr"); err != nil {
		t.Skip("yr not on PATH")
	}
	d, err := yarax.NewDump("")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	protected := map[string]bool{}
	for _, v := range gen.Protected() {
		protected[v.Name] = true
	}
	for _, v := range append(gen.Wellformed(), gen.Protected()...) {
		t.Run(v.Name, func(t *testing.T) {
			path := filepath.Join(dir, v.Name)
			if err := os.WriteFile(path, v.Data, 0o600); err != nil {
				t.Fatal(err)
			}
			outs, err := d.Outputs(context.Background(), yarax.Input{Path: path})
			if err != nil {
				t.Fatal(err)
			}
			yr := map[string]map[string]bool{}
			for _, o := range outs {
				flatten(o.Module, o.Tree, yr)
			}
			derivePEImports(outs, yr)
			deriveVersionInfo(outs, yr)
			f, err := Parse(v.Data)
			if err != nil && !(protected[v.Name] && f != nil) { // a protected fixture has anomalies
				t.Fatal(err)
			}
			verifyImphash(t, f, v.Data, yr)
			ours := map[string]map[string]bool{}
			for _, ft := range f.Features {
				if ft.Mirror == "" {
					continue
				}
				if ours[ft.Mirror] == nil {
					ours[ft.Mirror] = map[string]bool{}
				}
				ours[ft.Mirror][ft.Value] = true
				if !yr[ft.Mirror][ft.Value] {
					t.Errorf("%s=%q: YARA-X has %s=%v", ft.Path, ft.Value, ft.Mirror, keys(yr[ft.Mirror]))
				}
			}
			for m, vals := range ours {
				for y := range yr[m] {
					if y != "" && !vals[y] {
						t.Errorf("YARA-X %s=%q not emitted (have %v)", m, y, keys(vals))
					}
				}
			}
			if len(ours) == 0 {
				t.Error("no mirrored features")
			}
		})
	}
}

// flatten turns a Tree into path -> values, eliding array indexes, as the
// features adapter will.
func flatten(path string, v any, out map[string]map[string]bool) {
	add := func(s string) {
		if out[path] == nil {
			out[path] = map[string]bool{}
		}
		out[path][s] = true
	}
	switch x := v.(type) {
	case yarax.Tree:
		for k, e := range x {
			flatten(path+"."+k, e, out)
		}
	case []any:
		for _, e := range x {
			flatten(path, e, out)
		}
	case []byte:
		// A bytes field reads as the features adapter reads it (UTF-16
		// decoded, a blob as hex), which is what a mirror states.
		add(modschema.BytesValue(path, x))
	case string:
		add(x)
	case int64:
		add(strconv.FormatInt(x, 10))
	case bool:
		add(strconv.FormatBool(x))
	case float64:
		add(strconv.FormatFloat(x, 'g', -1, 64))
	default:
		add(fmt.Sprint(x))
	}
}

// derivePEImports builds the PLAN's derived pe.imports ("dll!func" or
// "dll!ord<N>") from pe.import_details.
func derivePEImports(outs []yarax.Output, out map[string]map[string]bool) {
	for _, o := range outs {
		if o.Module != "pe" {
			continue
		}
		dets, _ := o.Tree["import_details"].([]any)
		for _, d := range dets {
			dt, _ := d.(yarax.Tree)
			lib, _ := dt["library_name"].(string)
			fns, _ := dt["functions"].([]any)
			for _, fn := range fns {
				ft, _ := fn.(yarax.Tree)
				name, ok := ft["name"].(string)
				if !ok {
					ord, _ := ft["ordinal"].(int64)
					name = "ord" + strconv.FormatInt(ord, 10)
				}
				if out["pe.imports"] == nil {
					out["pe.imports"] = map[string]bool{}
				}
				out["pe.imports"][lib+"!"+name] = true
			}
		}
	}
}

// deriveVersionInfo gives pe.version_info (a map) the form the features
// adapter gives it: one "<key>=<value>" per entry, a value of "" too.
func deriveVersionInfo(outs []yarax.Output, out map[string]map[string]bool) {
	for _, o := range outs {
		vi, _ := o.Tree["version_info"].(yarax.Tree)
		if o.Module != "pe" || len(vi) == 0 {
			continue
		}
		vals := map[string]bool{}
		for k, v := range vi {
			s, _ := v.(string)
			vals[k+"="+s] = true
		}
		out["pe.version_info"] = vals
	}
}

// verifyImphash adds each sb.pe.imphash value to the YARA-X side only if
// pe.imphash() == value matches the file, since the hash is a function and
// not module output.
func verifyImphash(t *testing.T, f *obj.File, data []byte, yr map[string]map[string]bool) {
	t.Helper()
	for _, ft := range f.Features {
		if ft.Mirror != "pe.imphash" {
			continue
		}
		rules, err := yara_x.Compile(`import "pe" rule h { condition: pe.imphash() == "` + ft.Value + `" }`)
		if err != nil {
			t.Fatal(err)
		}
		res, err := rules.Scan(data)
		if err != nil {
			t.Fatal(err)
		}
		if len(res.MatchingRules()) == 1 {
			yr["pe.imphash"] = map[string]bool{ft.Value: true}
		}
	}
}

func keys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	if len(out) > 8 {
		out = append(out[:8], "...")
	}
	return slices.Clip(out)
}

// TestCLRBarsNoUTF8: a .NET assembly's .text holds its metadata, UTF-8,
// so StringBars bars no UTF-8 there; a native PE's code is barred.
func TestCLRBarsNoUTF8(t *testing.T) {
	asm, _ := gen.Assembly(gen.DotNetAssembly())
	if f, err := Parse(asm); err != nil || !f.CLR || f.StringBars().NoUTF8 != nil {
		t.Errorf("assembly: CLR %v, bars %+v, err %v", f.CLR, f.StringBars(), err)
	}
	if f, err := Parse(gen.PE()); err != nil || f.CLR || len(f.StringBars().NoUTF8) == 0 {
		t.Errorf("native PE: CLR %v, bars %+v, err %v", f.CLR, f.StringBars(), err)
	}
}
