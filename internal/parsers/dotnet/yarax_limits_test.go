package dotnet_test

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"testing"

	"staticbench/internal/engine/yarax"
	"staticbench/internal/parsers/dotnet"
	"staticbench/testdata/gen"
)

// TestYARAXClassesMatchYR: the classes and each one's methods, in order,
// are the ones yr dump lists, for the fixtures made for the rules of
// YARA-X 1.25.0's reader that TestMirrorsMatchYARAX's fixtures do not
// reach: method lists out of order, a table past 15,000 rows, a type's
// text at 16 KiB, 1,000 parameters, and the 32 MiB of signatures a file
// gets. Checked against yr 1.25.0; want is what it must show, so that a
// fixture that stops reaching its rule fails.
func TestYARAXClassesMatchYR(t *testing.T) {
	if _, err := exec.LookPath("yr"); err != nil {
		t.Skip("yr not on PATH")
	}
	d, err := yarax.NewDump("")
	if err != nil {
		t.Fatal(err)
	}
	type class struct {
		full    string
		methods []string
	}
	for _, tc := range []struct {
		name string
		spec gen.AssemblySpec
		want func(t *testing.T, yr map[string][]string)
	}{
		{"list-reset", gen.DotNetListReset(), func(t *testing.T, yr map[string][]string) {
			if !slices.Equal(yr["Sb.Gen.Before"], []string{"B1", "B2"}) || len(yr["Sb.Gen.Empty"]) != 0 || !slices.Equal(yr["Sb.Gen.After"], []string{"A1"}) {
				t.Errorf("yr: Before %v, Empty %v, After %v", yr["Sb.Gen.Before"], yr["Sb.Gen.Empty"], yr["Sb.Gen.After"])
			}
		}},
		{"many-rows", gen.DotNetManyRows(), func(t *testing.T, yr map[string][]string) {
			if !slices.Contains(yr["Sb.Gen.Program"], "Main") {
				t.Errorf("yr: Program %v", yr["Sb.Gen.Program"])
			}
		}},
		{"type-text", gen.DotNetTypeText(), func(t *testing.T, yr map[string][]string) {
			if !slices.Equal(yr["Sb.Gen.Limits"], []string{"Fits", "ArrayFits", "Params999"}) {
				t.Errorf("yr: Limits %v", yr["Sb.Gen.Limits"])
			}
		}},
		{"sig-budget", gen.DotNetSigBudget(), func(t *testing.T, yr map[string][]string) {
			if n := len(yr["Sb.Gen.Many"]); n < 400 || n > 599 || slices.Contains(yr["Sb.Gen.Many"], "Last") {
				t.Errorf("yr: %d of Many's methods, Last listed %v", n, slices.Contains(yr["Sb.Gen.Many"], "Last"))
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data, _ := gen.Assembly(tc.spec)
			path := filepath.Join(t.TempDir(), tc.name)
			if err := os.WriteFile(path, data, 0o600); err != nil {
				t.Fatal(err)
			}
			outs, err := d.Outputs(context.Background(), yarax.Input{Path: path})
			if err != nil {
				t.Fatal(err)
			}
			var yr []class
			byName := map[string][]string{}
			for _, o := range outs {
				if o.Module != "dotnet" {
					continue
				}
				classes, _ := o.Tree["classes"].([]any)
				for _, c := range classes {
					ct, _ := c.(yarax.Tree)
					k := class{}
					k.full, _ = ct["fullname"].(string)
					methods, _ := ct["methods"].([]any)
					for _, m := range methods {
						mt, _ := m.(yarax.Tree)
						name, _ := mt["name"].(string)
						k.methods = append(k.methods, name)
					}
					yr = append(yr, k)
					byName[k.full] = k.methods
				}
			}
			tc.want(t, byName)

			_, a := model(t, data)
			v, _ := a.MD.YARAX()
			var ours []class
			for _, c := range dotnet.YARAXFacts(v).Classes {
				k := class{full: c.FullName}
				for _, m := range c.Methods {
					k.methods = append(k.methods, m.Name.S)
				}
				ours = append(ours, k)
			}
			if len(ours) != len(yr) {
				t.Fatalf("%d classes, yr has %d", len(ours), len(yr))
			}
			for i := range yr {
				if ours[i].full != yr[i].full || !slices.Equal(ours[i].methods, yr[i].methods) {
					t.Errorf("class %d: %q with %d methods %.8q, yr has %q with %d %.8q", i, ours[i].full, len(ours[i].methods), ours[i].methods, yr[i].full, len(yr[i].methods), yr[i].methods)
				}
			}
		})
	}
}
