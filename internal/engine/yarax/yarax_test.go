package yarax

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"testing"

	yara_x "github.com/VirusTotal/yara-x/go"

	"staticbench/testdata/gen"
)

// fixtures are synthetic files from testdata/gen; nothing here reads or runs
// a real sample.
func fixtures() map[string][]byte {
	return map[string][]byte{
		"pe64":  gen.PE(gen.Imports("KERNEL32.dll", "VirtualAlloc", "ExitProcess"), gen.Overlay(64)),
		"pe32":  gen.PE(gen.PE32, gen.DLL),
		"elf":   gen.ELF(),
		"macho": gen.MachO(),
		"blob":  gen.Random(4096, 7),
		"empty": {},
	}
}

func writeFixtures(t *testing.T) map[string]string {
	t.Helper()
	dir := t.TempDir()
	paths := map[string]string{}
	for name, b := range fixtures() {
		p := filepath.Join(dir, name+".bin")
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
		paths[name] = p
	}
	return paths
}

// TestBindingScans checks the pinned Go binding links and scans.
func TestBindingScans(t *testing.T) {
	rules, err := yara_x.Compile(`rule mz { strings: $mz = "MZ" condition: $mz at 0 }`)
	if err != nil {
		t.Fatal(err)
	}
	res, err := rules.Scan(fixtures()["pe64"])
	if err != nil {
		t.Fatal(err)
	}
	if n := len(res.MatchingRules()); n != 1 {
		t.Fatalf("matching rules = %d, want 1", n)
	}
}

// TestFeatureModulesCompiled checks that every feature module, dex and lnk
// included, is compiled into the linked C library.
// The import lines are test-only; prod rules never carry them.
func TestFeatureModulesCompiled(t *testing.T) {
	c, err := yara_x.NewCompiler()
	if err != nil {
		t.Fatal(err)
	}
	if err := c.AddSource(driverSource()); err != nil {
		t.Fatalf("module driver: %v", err)
	}
	for mod, expr := range map[string]string{
		"dex": "dex.is_dex", "lnk": "lnk.is_lnk", "pe": "pe.is_pe", "dotnet": "dotnet.is_dotnet",
	} {
		if _, err := yara_x.Compile("import \"" + mod + "\"\nrule t { condition: " + expr + " }"); err != nil {
			t.Errorf("%s: %v", mod, err)
		}
	}
}

func newDumpOrSkip(t *testing.T) *Dump {
	t.Helper()
	if _, err := exec.LookPath("yr"); err != nil {
		t.Skip("yr not on PATH")
	}
	d, err := NewDump("")
	if err != nil {
		t.Fatal(err) // wrong version is a failure, not a skip
	}
	return d
}

func TestDumpOutputs(t *testing.T) {
	d := newDumpOrSkip(t)
	paths := writeFixtures(t)
	ctx := context.Background()

	cases := []struct {
		fixture, module, field string
		want                   any
	}{
		{"pe64", "pe", "is_pe", true},
		{"pe64", "pe", "machine", "MACHINE_AMD64"},
		{"pe64", "pe", "number_of_imported_functions", int64(2)},
		{"pe32", "pe", "machine", "MACHINE_I386"},
		{"elf", "elf", "machine", "EM_X86_64"},
		{"macho", "macho", "filetype", int64(2)},
	}
	for _, c := range cases {
		outs, err := d.Outputs(ctx, Input{Path: paths[c.fixture]})
		if err != nil {
			t.Fatalf("%s: %v", c.fixture, err)
		}
		tree := find(outs, c.module)
		if tree == nil {
			t.Fatalf("%s: no %s output in %v", c.fixture, c.module, modules(outs))
		}
		if got := tree[c.field]; !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s %s.%s = %#v, want %#v", c.fixture, c.module, c.field, got, c.want)
		}
	}

	// pe's timestamp is wrapped as {"encoding":"timestamp"} and must unwrap.
	outs, _ := d.Outputs(ctx, Input{Path: paths["pe64"]})
	if ts, ok := find(outs, "pe")["timestamp"].(int64); !ok {
		t.Errorf("pe.timestamp = %#v, want int64", find(outs, "pe")["timestamp"])
	} else if ts != 0 {
		t.Errorf("pe.timestamp = %d, want 0", ts)
	}

	for _, name := range []string{"blob", "empty"} {
		if _, err := d.Outputs(ctx, Input{Path: paths[name]}); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestDumpMalformed(t *testing.T) {
	d := newDumpOrSkip(t)
	dir := t.TempDir()
	for i, v := range gen.Malformed() {
		p := filepath.Join(dir, fmt.Sprintf("m%03d.bin", i))
		if err := os.WriteFile(p, v.Data, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := d.Outputs(context.Background(), Input{Path: p}); err != nil {
			t.Errorf("malformed %d %s: %v", i, v.Name, err)
		}
	}
}

func TestParseDumpJSON(t *testing.T) {
	in := `{
	  "pe": {
	    "is_pe": true,
	    "machine": "MACHINE_AMD64",
	    "timestamp": { "encoding": "timestamp", "value": 1700000000 },
	    "rich": { "encoding": "base64", "value": "AAEC"},
	    "big": 18446744073709551615,
	    "sections": [ { "name": ".text", "raw_data_size": 512 } ],
	    "version_info": { "CompanyName": "x" }
	  },
	  "elf": { "type": "ET_EXEC" },
	  "macho": {}
	}`
	outs, err := ParseDumpJSON([]byte(in))
	if err != nil {
		t.Fatal(err)
	}
	if got := modules(outs); !reflect.DeepEqual(got, []string{"elf", "pe"}) {
		t.Fatalf("modules = %v", got)
	}
	want := Tree{
		"is_pe":        true,
		"machine":      "MACHINE_AMD64",
		"timestamp":    int64(1700000000),
		"rich":         []byte{0, 1, 2},
		"big":          float64(18446744073709551615),
		"sections":     []any{Tree{"name": ".text", "raw_data_size": int64(512)}},
		"version_info": Tree{"CompanyName": "x"},
	}
	if !reflect.DeepEqual(outs[1].Tree, want) {
		t.Errorf("pe tree\n got %#v\nwant %#v", outs[1].Tree, want)
	}
	for _, bad := range []string{``, `[]`, `{"pe": 1}`, `{"pe": {"x": null}}`} {
		if _, err := ParseDumpJSON([]byte(bad)); err == nil {
			t.Errorf("ParseDumpJSON(%q) = nil error", bad)
		}
	}
}

func find(outs []Output, module string) Tree {
	for _, o := range outs {
		if o.Module == module {
			return o.Tree
		}
	}
	return nil
}

func modules(outs []Output) []string {
	s := make([]string, len(outs))
	for i, o := range outs {
		s[i] = o.Module
	}
	return s
}

func BenchmarkDumpOutputsPE(b *testing.B) {
	if _, err := exec.LookPath("yr"); err != nil {
		b.Skip("yr not on PATH")
	}
	d, err := NewDump("")
	if err != nil {
		b.Fatal(err)
	}
	p := filepath.Join(b.TempDir(), "pe.bin")
	buf := gen.PE(gen.Imports("KERNEL32.dll", "VirtualAlloc"), gen.Overlay(2<<20))
	if err := os.WriteFile(p, buf, 0o600); err != nil {
		b.Fatal(err)
	}
	b.SetBytes(int64(len(buf)))
	for b.Loop() {
		if _, err := d.Outputs(context.Background(), Input{Path: p}); err != nil {
			b.Fatal(err)
		}
	}
}
