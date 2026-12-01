package lnk_test

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"strconv"
	"strings"
	"testing"

	"staticbench/internal/derive/carve"
	"staticbench/internal/parsers/internal/parsetest"
	"staticbench/internal/parsers/lnk"
	"staticbench/internal/parsers/obj"
	"staticbench/testdata/gen"
)

func parse(t *testing.T, data []byte) *obj.File {
	t.Helper()
	f, err := lnk.Parse(data)
	if f == nil {
		t.Fatalf("no file: %v", err)
	}
	parsetest.Check(t, "lnk", f, data)
	return f
}

func codes(f *obj.File) []string {
	var out []string
	for _, a := range f.Anomalies {
		out = append(out, a.Code)
	}
	return out
}

func find(ps []obj.Part, prefix string) *obj.Part {
	for i := range ps {
		if strings.HasPrefix(ps[i].Label, prefix) {
			return &ps[i]
		}
		if c := find(ps[i].Children, prefix); c != nil {
			return c
		}
	}
	return nil
}

// Every structure of a well-formed shortcut is read: the header, the
// shell items, the LinkInfo, the strings and each ExtraData block, with
// nothing odd about it.
func TestFull(t *testing.T) {
	data := gen.LNKFull()
	f, err := lnk.Parse(data)
	if err != nil {
		t.Fatalf("%v (%q)", err, codes(f))
	}
	parsetest.Check(t, "full", f, data)
	if f.Format != "lnk" || !f.Document() || f.Title == "" {
		t.Fatalf("format %q title %q", f.Format, f.Title)
	}
	mac := "02:5b:00:11:22:33"
	for path, want := range map[string][]string{
		"sb.lnk.name":                           {"sbgen notepad shortcut"},
		"sb.lnk.cmd_line_args":                  {`C:\Users\Public\sbgen.txt`},
		"sb.lnk.icon_location":                  {`%SystemRoot%\notepad.exe`},
		"sb.lnk.working_dir":                    {`C:\Windows`},
		"sb.lnk.relative_path":                  {`..\..\Windows\notepad.exe`},
		"sb.lnk.local_base_path":                {`C:\Windows\notepad.exe`},
		"sb.lnk.volume_label":                   {"sbgen-vol"},
		"sb.lnk.drive_type":                     {"FIXED"},
		"sb.lnk.drive_serial_number":            {strconv.Itoa(0x1234abcd)},
		"sb.lnk.creation_time":                  {strconv.Itoa(gen.LNKTime)},
		"sb.lnk.show_command":                   {"NORMAL"},
		"sb.lnk.hotkey":                         {"Ctrl+Alt+F"},
		"sb.lnk.target_path":                    {`C:\Windows\notepad.exe`},
		"sb.lnk.target_id_list.item_type":       {"ROOT_FOLDER", "VOLUME", "FILE_ENTRY"},
		"sb.lnk.target_id_list.root_folder_id":  {gen.LNKMyComputer},
		"sb.lnk.target_id_list.folder":          {"My Computer"},
		"sb.lnk.target_id_list.volume_name":     {`C:\`},
		"sb.lnk.target_id_list.file_entry_name": {"WINDOWS", "NOTEPAD.EXE"},
		"sb.lnk.target_id_list.name":            {"Windows", "notepad.exe"},
		"sb.lnk.tracker_data.machine_id":        {gen.LNKMachine},
		"sb.lnk.tracker_data.droid_volume_id":   {gen.LNKVolumeID},
		"sb.lnk.tracker.mac":                    {mac},
		"sb.lnk.environment_target":             {`%windir%\notepad.exe`},
		"sb.lnk.icon_environment":               {`%SystemRoot%\notepad.exe`},
		"sb.lnk.darwin_id":                      {"sbgen-darwin-id"},
		"sb.lnk.shim_layer":                     {"sbgen_layer"},
		"sb.lnk.codepage":                       {"1252"},
		"sb.lnk.special_folder":                 {"WINDOWS"},
		"sb.lnk.known_folder":                   {"Windows"},
		"sb.lnk.console.face_name":              {"Consolas"},
		"sb.lnk.properties":                     {"System.ItemNameDisplay=notepad.exe"},
		"sb.lnk.vista_id_list.folder":           {"My Computer"},
		"sb.lnk.overlay_size":                   {"0"},
		"sb.lnk.target_id_list.kind":            {"root folder", "volume", "directory", "file"},
		"sb.lnk.extra_blocks":                   {"environment", "console", "console code page", "tracker", "special folder", "known folder", "property store", "shim", "icon environment", "darwin", "Vista ID list"},
	} {
		got := parsetest.Feature(f, path)
		if !slices.Equal(got, want) {
			t.Errorf("%s = %q, want %q", path, got, want)
		}
	}
	// A mirrored value is located: the arguments at their UTF-16 bytes.
	sp := parsetest.Spans(f, "sb.lnk.cmd_line_args", `C:\Users\Public\sbgen.txt`)
	if len(sp) != 1 || !bytes.Equal(data[sp[0].Offset:sp[0].End()], utf16(`C:\Users\Public\sbgen.txt`)) {
		t.Errorf("arguments span %+v", sp)
	}
	for _, ft := range f.Features {
		if ft.Path == "sb.lnk.cmd_line_args" && ft.Mirror != "lnk.cmd_line_args" {
			t.Errorf("arguments mirror %q", ft.Mirror)
		}
	}
	for _, label := range []string{"header", "target ID list (4 items)", "link info", "strings (5)", "extra data (11 blocks)", "terminal block"} {
		if find(f.Parts, label) == nil {
			t.Errorf("no %q row", label)
		}
	}
	if find(f.Parts, "overlay") != nil || len(f.Regions) != 0 {
		t.Errorf("an overlay where there is none: %+v", f.Regions)
	}
	if fe := find(f.Parts, "file"); fe == nil || !strings.Contains(fe.Detail, "notepad.exe") || !strings.Contains(fe.Detail, "MFT entry 4660, sequence 1") ||
		!strings.Contains(fe.Detail, "modified 2023-11-14 22:13:20") {
		t.Errorf("file entry row %+v", fe)
	}
	if tr := find(f.Parts, "tracker"); tr == nil || !strings.Contains(tr.Detail, "MAC "+mac) || !strings.Contains(tr.Detail, "2023-11-14 22:13:20") {
		t.Errorf("tracker row %+v", tr)
	}
}

func utf16(s string) []byte {
	var b []byte
	for _, r := range s {
		b = append(b, byte(r), 0)
	}
	return b
}

// A dropper's shortcut: its padded command line is read and counted,
// the decoy icon and the environment-only cmd.exe are anomalies, and
// the payload after the terminal block is the overlay, where the carver
// finds the PE.
func TestDropper(t *testing.T) {
	data, peAt := gen.LNKDropper()
	f := parse(t, data)
	got := codes(f)
	for _, c := range []string{"padded-arguments", "long-arguments", "decoy-icon", "environment-target-only", "overlay-data"} {
		if !slices.Contains(got, c) {
			t.Errorf("no %s anomaly in %q", c, got)
		}
	}
	if v := parsetest.Feature(f, "sb.lnk.padding"); !slices.Equal(v, []string{"300"}) {
		t.Errorf("padding %q", v)
	}
	args := find(f.Parts, "arguments")
	if args == nil || !strings.HasPrefix(args.Detail, "300 leading padding characters (0x1c ×300) · "+gen.LNKArgsPayload) {
		t.Fatalf("arguments row %+v", args)
	}
	ov := find(f.Parts, "overlay")
	if ov == nil || len(f.Regions) != 1 || f.Regions[0].Kind != "overlay" || f.Regions[0].Range != ov.Range || f.Regions[0].End() != int64(len(data)) {
		t.Fatalf("overlay row %+v, regions %+v", ov, f.Regions)
	}
	if !strings.Contains(ov.Detail, "starts as pdf") {
		t.Errorf("overlay %q", ov.Detail)
	}
	if v := parsetest.Feature(f, "sb.lnk.overlay_size"); !slices.Equal(v, []string{strconv.FormatInt(ov.Length, 10)}) {
		t.Errorf("overlay_size %q", v)
	}
	res := carve.Scan(context.Background(), data, f)
	var region, pe bool
	for _, o := range res.Objects {
		region = region || o.Region == "overlay" && o.Offset == ov.Offset
		pe = pe || o.Offset == int64(peAt) && o.Format.Format == "pe"
	}
	if !region || !pe {
		t.Errorf("carver: overlay %v, PE at %#x %v: %+v", region, peAt, pe, res.Objects)
	}
	if v := parsetest.Feature(f, "sb.lnk.environment_target"); !slices.Equal(v, []string{`%windir%\system32\cmd.exe`}) {
		t.Errorf("environment target %q", v)
	}
}

// A long command line gets rows of its text, located at their bytes.
func TestArgumentRows(t *testing.T) {
	cmd := strings.Repeat("A", 100) + strings.Repeat("B", 100) + "C"
	data := gen.LNKFrom(gen.LNKSpec{Unicode: true, Arguments: "  " + cmd})
	f := parse(t, data)
	args := find(f.Parts, "arguments")
	if args == nil || len(args.Children) != 3 {
		t.Fatalf("arguments %+v", args)
	}
	var all []byte
	for _, c := range args.Children {
		all = append(all, data[c.Offset:c.End()]...)
	}
	if !bytes.Equal(all, utf16(cmd)) || args.Children[0].Label != cmd[:96] {
		t.Errorf("rows %+v", args.Children)
	}
	// Two spaces are not padding worth an anomaly.
	if slices.Contains(codes(f), "padded-arguments") {
		t.Errorf("anomalies %q", codes(f))
	}
}

// An ANSI string is its bytes: a code page the file does not name is
// not guessed, and a value that is not UTF-8 has no mirror.
func TestANSI(t *testing.T) {
	data := gen.LNKFrom(gen.LNKSpec{Name: "caf\xe9 \xcf\xf0\xe8", Arguments: "-a"})
	f := parse(t, data)
	if v := parsetest.Feature(f, "sb.lnk.name"); !slices.Equal(v, []string{"caf\xe9 \xcf\xf0\xe8"}) {
		t.Errorf("name %q", v)
	}
	for _, ft := range f.Features {
		switch ft.Path {
		case "sb.lnk.name":
			if ft.Mirror != "" {
				t.Errorf("a non-UTF-8 name mirrors %s", ft.Mirror)
			}
		case "sb.lnk.cmd_line_args":
			if ft.Mirror != "lnk.cmd_line_args" {
				t.Errorf("an ASCII argument has no mirror")
			}
		}
	}
	if n := find(f.Parts, "name"); n == nil || !strings.Contains(n.Detail, "ANSI, code page unknown") {
		t.Errorf("name row %+v", n)
	}
}

// A count over 260 is cut there, as Windows and YARA-X read it, and
// said.
func TestCountOver260(t *testing.T) {
	data := gen.LNKFrom(gen.LNKSpec{Unicode: true, Name: strings.Repeat("n", 300), CountOver: 300})
	f := parse(t, data)
	if !slices.Contains(codes(f), "string-over-260") {
		t.Errorf("anomalies %q", codes(f))
	}
	if v := parsetest.Feature(f, "sb.lnk.name"); len(v) != 1 || len(v[0]) != 260 {
		t.Errorf("name %d chars", len(v[0]))
	}
}

// A network target's LinkInfo and shell item.
func TestNetwork(t *testing.T) {
	data := gen.LNKFrom(gen.LNKSpec{Unicode: true,
		IDList: [][]byte{gen.LNKNetwork(`\\fileserver\share`), gen.LNKFileEntry("run.bat", "RUN.BAT", false, 10, gen.LNKTime)},
		Info:   &gen.LNKInfo{NetName: `\\FILESERVER\SHARE`, DeviceName: "Z:", Suffix: "run.bat"}})
	f := parse(t, data)
	for path, want := range map[string]string{
		"sb.lnk.network.net_name":                `\\FILESERVER\SHARE`,
		"sb.lnk.network.device_name":             "Z:",
		"sb.lnk.common_path_suffix":              "run.bat",
		"sb.lnk.target_id_list.network_location": `\\fileserver\share`,
	} {
		if v := parsetest.Feature(f, path); !slices.Equal(v, []string{want}) {
			t.Errorf("%s = %q", path, v)
		}
	}
	if v := parsetest.Feature(f, "sb.lnk.target_path"); !slices.Contains(v, `\\FILESERVER\SHARE\run.bat`) || !slices.Contains(v, `\\fileserver\share\run.bat`) {
		t.Errorf("target paths %q", v)
	}
}

// A file that is not a shell link is refused; every truncation of one is
// survived with its locations in bounds.
func TestMalformed(t *testing.T) {
	if f, err := lnk.Parse([]byte("not a link")); f != nil || !errors.Is(err, obj.ErrMalformed) {
		t.Errorf("%v %v", f, err)
	}
	full := gen.LNKFull()
	drop, _ := gen.LNKDropper()
	for _, d := range [][]byte{full, drop} {
		for n := 20; n < len(d); n++ {
			f, err := lnk.Parse(d[:n])
			if f == nil {
				if err == nil {
					t.Fatalf("%d: no file, no error", n)
				}
				continue
			}
			parsetest.Check(t, "trunc", f, d[:n])
		}
	}
	n := 0
	for _, v := range gen.MalformedDocuments() {
		if v.Format != "lnk" {
			continue
		}
		n++
		f, err := lnk.Parse(v.Data)
		if !errors.Is(err, obj.ErrMalformed) {
			t.Errorf("%s: accepted", v.Name)
		}
		if f != nil {
			parsetest.Check(t, v.Name, f, v.Data)
		}
	}
	if n == 0 {
		t.Fatal("no malformed lnk fixtures")
	}
}

func FuzzParseLNK(f *testing.F) {
	parsetest.SeedDocuments(f)
	drop, _ := gen.LNKDropper()
	f.Add(drop)
	f.Add(gen.LNKFrom(gen.LNKSpec{Name: "caf\xe9", Info: &gen.LNKInfo{NetName: `\\a\b`, DeviceName: "Z:", Suffix: "x"}}))
	f.Fuzz(func(t *testing.T, data []byte) { parsetest.Fuzz(t, lnk.Parse, data) })
}

// The real dropper this was built for (166e777c…) has no terminal
// block: its payload starts right after the environment block. The
// payload is still the overlay, and the overlay size is staticbench's
// alone, as YARA-X reports none.
func TestNoTerminal(t *testing.T) {
	pdf := gen.PDF()
	data := gen.LNKFrom(gen.LNKSpec{Unicode: true, Arguments: "/c x", NoTerminal: true,
		Blocks: [][]byte{gen.LNKEnvironment(`%windir%\system32\cmd.exe`, false)}, Overlay: pdf})
	f := parse(t, data)
	at := int64(len(data) - len(pdf))
	if len(f.Regions) != 1 || f.Regions[0].Offset != at || !slices.Contains(codes(f), "no-terminal-block") {
		t.Fatalf("regions %+v, anomalies %q", f.Regions, codes(f))
	}
	for _, ft := range f.Features {
		if ft.Path == "sb.lnk.overlay_size" && (ft.Mirror != "" || ft.Value != strconv.Itoa(len(pdf))) {
			t.Errorf("overlay size %+v", ft)
		}
	}
}
