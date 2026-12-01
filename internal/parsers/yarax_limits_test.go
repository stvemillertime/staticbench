package parsers

import (
	"bytes"
	"context"
	"encoding/binary"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"staticbench/internal/engine/yarax"
	"staticbench/testdata/gen"
)

// TestPDBPathLimitMatchesYR: YARA-X 1.25.0's pe.pdb_path is the first
// 1,024 bytes of a longer path (MAX_PDB_PATH_LENGTH), so the parser's
// sb.pe.pdb_path, the whole path, mirrors it only up to that length.
// Checked against yr 1.25.0.
func TestPDBPathLimitMatchesYR(t *testing.T) {
	if _, err := exec.LookPath("yr"); err != nil {
		t.Skip("yr not on PATH")
	}
	d, err := yarax.NewDump("")
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range []int{1024, 1025} {
		pdb := `C:\sbgen\` + strings.Repeat("p", n-len(`C:\sbgen\`))
		data := gen.PE(gen.PE64, gen.PDB(pdb))
		path := filepath.Join(t.TempDir(), "pdb")
		if err := os.WriteFile(path, data, 0o600); err != nil {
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
		if want := pdb[:1024]; !yr["pe.pdb_path"][want] {
			t.Errorf("%d bytes: yr has %d paths, not the first 1,024 bytes", n, len(yr["pe.pdb_path"]))
		}
		f, err := Parse(data)
		if err != nil {
			t.Fatal(err)
		}
		found := false
		for _, ft := range f.Features {
			if ft.Path != "sb.pe.pdb_path" {
				continue
			}
			found = true
			if ft.Value != pdb {
				t.Errorf("%d bytes: the parser's path is %d bytes", n, len(ft.Value))
			}
			if mirrored := ft.Mirror != ""; mirrored != yr["pe.pdb_path"][ft.Value] {
				t.Errorf("%d bytes: mirror %q, and yr has the value: %v", n, ft.Mirror, yr["pe.pdb_path"][ft.Value])
			}
		}
		if !found {
			t.Errorf("%d bytes: no sb.pe.pdb_path", n)
		}
	}
}

// TestVersionInfoOnceMatchesYR: of two RT_VERSION resources whose data is
// at one offset YARA-X 1.25.0 reads the first only, so a block named
// again after another does not give its values the last word (1.23.0 read
// it again). Three resources, the third pointed at the first's data.
// Checked against yr 1.25.0.
func TestVersionInfoOnceMatchesYR(t *testing.T) {
	if _, err := exec.LookPath("yr"); err != nil {
		t.Skip("yr not on PATH")
	}
	d, err := yarax.NewDump("")
	if err != nil {
		t.Fatal(err)
	}
	// sizes are the offsets of the data entries' Size fields, in order.
	sizes := func(data []byte) (at []int64, n []uint32) {
		f, err := Parse(data)
		if err != nil {
			t.Fatal(err)
		}
		for _, ft := range f.Features {
			if ft.Path == "sb.pe.resources.length" && len(ft.Spans) > 0 {
				at = append(at, ft.Spans[0].Offset)
				n = append(n, binary.LittleEndian.Uint32(data[ft.Spans[0].Offset:]))
			}
		}
		return at, n
	}
	block := func(value string) []byte {
		data := gen.PE(gen.PE64, gen.VersionInfo("CompanyName", value))
		_, n := sizes(data)
		key := []byte("V\x00S\x00_\x00V\x00E\x00R\x00S\x00I\x00O\x00N\x00")
		i := bytes.Index(data, key)
		if len(n) != 1 || i < 6 {
			t.Fatalf("no version block (%d resources)", len(n))
		}
		return data[i-6 : i-6+int(n[0])]
	}
	data := gen.PE(gen.PE64, gen.Resource(16, 1, 1033, block("first")), gen.Resource(16, 2, 1033, block("second")), gen.Resource(16, 3, 1033, block("third")))
	at, _ := sizes(data)
	if len(at) != 3 {
		t.Fatalf("%d resources", len(at))
	}
	slices.Sort(at)
	copy(data[at[2]-4:at[2]], data[at[0]-4:at[0]]) // the third's RVA is the first's

	path := filepath.Join(t.TempDir(), "version")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	outs, err := d.Outputs(context.Background(), yarax.Input{Path: path})
	if err != nil {
		t.Fatal(err)
	}
	yr := map[string]map[string]bool{}
	deriveVersionInfo(outs, yr)
	if !yr["pe.version_info"]["CompanyName=second"] || len(yr["pe.version_info"]) != 1 {
		t.Errorf("yr: %v", keys(yr["pe.version_info"]))
	}
	f, err := Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	var ours []string
	for _, ft := range f.Features {
		if ft.Mirror == "pe.version_info" {
			ours = append(ours, ft.Value)
		}
	}
	if !slices.Equal(ours, keys(yr["pe.version_info"])) {
		t.Errorf("mirrored %v, yr has %v", ours, keys(yr["pe.version_info"]))
	}
}
