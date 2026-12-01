package lnk_test

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"staticbench/internal/engine/yarax"
	"staticbench/internal/engine/yarax/modschema"
	"staticbench/internal/parsers/lnk"
	"staticbench/testdata/gen"
)

// mirrorFixtures are shortcuts that reach each mirrored path, the odd
// readings included: ANSI strings, a count over 260, a network link with
// an ANSI header, an unknown show command.
func mirrorFixtures() map[string][]byte {
	drop, _ := gen.LNKDropper()
	return map[string][]byte{
		"full":    gen.LNKFull(),
		"dropper": drop,
		"ansi": gen.LNKFrom(gen.LNKSpec{Name: "caf\xe9", Arguments: "-x \x01", WorkingDir: `C:\Temp`,
			Info: &gen.LNKInfo{DriveType: 2, Serial: 7, Label: "USB", LocalBasePath: `E:\a.exe`}}),
		"over260": gen.LNKFrom(gen.LNKSpec{Unicode: true, Name: strings.Repeat("n", 300), CountOver: 300, ShowCommand: 5}),
		"network": gen.LNKFrom(gen.LNKSpec{Unicode: true,
			IDList: [][]byte{gen.LNKNetwork(`\\fileserver\share`), gen.LNKFileEntry("run.bat", "RUN.BAT", false, 10, gen.LNKTime)},
			Info:   &gen.LNKInfo{NetName: `\\FILESERVER\SHARE`, DeviceName: "Z:", Suffix: "run.bat"}}),
		"legacy": gen.LNK("sb link", gen.LNKTime),
		"noterminal": gen.LNKFrom(gen.LNKSpec{Unicode: true, Arguments: "/c x", NoTerminal: true,
			Blocks: [][]byte{gen.LNKEnvironment(`%windir%\system32\cmd.exe`, false)}, Overlay: gen.PDF()}),
	}
}

// yrValues flattens a module Tree as the features adapter reads it:
// bytes leaves by their class, empty values dropped.
func yrValues(path string, v any, out map[string]map[string]bool) {
	add := func(s string) {
		if s == "" {
			return
		}
		if out[path] == nil {
			out[path] = map[string]bool{}
		}
		out[path][s] = true
	}
	switch x := v.(type) {
	case yarax.Tree:
		for k, e := range x {
			yrValues(path+"."+k, e, out)
		}
	case []any:
		for _, e := range x {
			yrValues(path, e, out)
		}
	case []byte:
		add(modschema.BytesValue(path, x))
	case string:
		add(x)
	case int64:
		add(strconv.FormatInt(x, 10))
	case bool:
		add(strconv.FormatBool(x))
	}
}

// TestMirrorsMatchYARAX: on every fixture, each mirrored sb.lnk value is
// one yr dump reports at its lnk.* path, and each value yr reports at a
// path the parser mirrors is one the parser emits. A non-UTF-8 ANSI
// string is where the two read differently: YARA-X decodes it as lossy
// UTF-8, the parser keeps its bytes under its sb.lnk path alone.
func TestMirrorsMatchYARAX(t *testing.T) {
	if _, err := exec.LookPath("yr"); err != nil {
		t.Skip("yr not on PATH")
	}
	d, err := yarax.NewDump("")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	// Paths the parser does not mirror: the flag, and the overlay's
	// offset (a layout path the features adapter drops).
	skip := map[string]bool{"lnk.is_lnk": true, "lnk.overlay_offset": true}
	for name, data := range mirrorFixtures() {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(dir, name+".lnk")
			if err := os.WriteFile(path, data, 0o600); err != nil {
				t.Fatal(err)
			}
			outs, err := d.Outputs(context.Background(), yarax.Input{Path: path})
			if err != nil {
				t.Fatal(err)
			}
			yr := map[string]map[string]bool{}
			for _, o := range outs {
				if o.Module == "lnk" {
					yrValues("lnk", o.Tree, yr)
				}
			}
			f, _ := lnk.Parse(data)
			if f == nil {
				t.Fatal("not parsed")
			}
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
					t.Errorf("%s=%q: YARA-X has %q", ft.Path, ft.Value, keys(yr[ft.Mirror]))
				}
			}
			for m, vals := range yr {
				if skip[m] {
					continue
				}
				for v := range vals {
					if !ours[m][v] && !(name == "ansi" && m == "lnk.name") {
						t.Errorf("YARA-X %s=%q not mirrored (have %q)", m, v, keys(ours[m]))
					}
				}
			}
			if len(ours) < 5 || len(yr) < 5 {
				t.Errorf("%d mirrored paths, %d YARA-X paths", len(ours), len(yr))
			}
			if name == "ansi" {
				if !yr["lnk.name"]["caf\uFFFD"] || ours["lnk.name"] != nil {
					t.Errorf("YARA-X's lossy name %q, mirrored %q", keys(yr["lnk.name"]), keys(ours["lnk.name"]))
				}
			}
		})
	}
}

func keys(m map[string]bool) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}
