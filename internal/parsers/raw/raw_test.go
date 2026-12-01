package raw

import (
	"slices"
	"strings"
	"testing"

	"staticbench/internal/parsers/internal/parsetest"
	"staticbench/internal/parsers/obj"
	"staticbench/testdata/gen"
)

// The hash functions against the constants every shellcode analyst
// knows (Metasploit's block_api table and the classic ROR-13 values):
// the table is computed, so these pin the computation.
func TestHashes(t *testing.T) {
	for name, want := range map[string]uint32{"LoadLibraryA": 0xec0e4e8e, "GetProcAddress": 0x7c0dfcaa, "ExitProcess": 0x73e2d87e, "WinExec": 0x0e8afe98} {
		if got := Ror13(name); got != want {
			t.Errorf("Ror13(%s) = %#08x, want %#08x", name, got, want)
		}
	}
	for name, want := range map[string]uint32{"kernel32.dll!LoadLibraryA": 0x0726774c, "kernel32.dll!ExitProcess": 0x56a2b5f0,
		"ws2_32.dll!WSAStartup": 0x006b8029, "wininet.dll!InternetOpenA": 0xa779563a, "kernel32.dll!VirtualAlloc": 0xe553a458} {
		mod, fn, _ := strings.Cut(name, "!")
		if got := ModuleRor13(mod, fn); got != want {
			t.Errorf("ModuleRor13(%s) = %#08x, want %#08x", name, got, want)
		}
		if hashes[want] != "ror13-module:"+name {
			t.Errorf("%#08x is %q in the table", want, hashes[want])
		}
	}
}

func TestShellcode(t *testing.T) {
	in := gen.Shellcode()
	f, err := Parse(in.Data)
	if err != nil {
		t.Fatal(err)
	}
	parsetest.Check(t, "shellcode", f, in.Data)
	want := map[string][]string{
		"sb.raw.getpc": {"call-pop"},
		"sb.raw.api_hashes": {"ror13-module:kernel32.dll!ExitProcess", "ror13-module:kernel32.dll!LoadLibraryA", "ror13-module:kernel32.dll!VirtualAlloc",
			"ror13-module:ws2_32.dll!WSAStartup", "ror13:ExitProcess", "ror13:GetProcAddress", "ror13:LoadLibraryA"},
		"sb.raw.embedded": {"pe x86"},
	}
	for path, w := range want {
		got := parsetest.Feature(f, path)
		slices.Sort(got)
		if !slices.Equal(got, w) {
			t.Errorf("%s = %q, want %q", path, got, w)
		}
	}
	at := func(path, value string) int64 {
		sp := parsetest.Spans(f, path, value)
		if len(sp) != 1 {
			t.Fatalf("%s=%s: spans %+v", path, value, sp)
		}
		return sp[0].Offset
	}
	if got := at("sb.raw.getpc", "call-pop"); got != in.GetPC {
		t.Errorf("GetPC at %#x, want %#x", got, in.GetPC)
	}
	if got := at("sb.raw.api_hashes", "ror13-module:kernel32.dll!LoadLibraryA"); got != in.Hashes[0] {
		t.Errorf("first hash at %#x, want %#x", got, in.Hashes[0])
	}
	if got := at("sb.raw.api_hashes", "ror13:LoadLibraryA"); got != in.Table {
		t.Errorf("table at %#x, want %#x", got, in.Table)
	}
	if got := at("sb.raw.embedded", "pe x86"); got != in.PE {
		t.Errorf("PE at %#x, want %#x", got, in.PE)
	}
	// The entropy map covers the buffer without gaps and names the
	// random run and the text.
	var m *obj.Part
	for i := range f.Parts {
		if strings.HasPrefix(f.Parts[i].Label, "entropy map") {
			m = &f.Parts[i]
		}
	}
	if m == nil {
		t.Fatalf("parts: %+v", f.Parts)
	}
	var classes []string
	next := int64(0)
	for _, r := range m.Children {
		if r.Offset != next {
			t.Fatalf("gap before %+v", r)
		}
		next = r.End()
		classes = append(classes, strings.Fields(r.Label)[1])
	}
	if next != int64(len(in.Data)) || !slices.Contains(classes, "packed") || !slices.Contains(classes, "text") {
		t.Errorf("entropy map ends at %#x of %#x with %q", next, len(in.Data), classes)
	}
}

// Random bytes, text and zeros state no shellcode facts; one known hash
// alone in random data is not a hit.
func TestQuiet(t *testing.T) {
	lone := gen.Random(1<<16, 5)
	copy(lone[5000:], []byte{0x8e, 0x4e, 0x0e, 0xec})
	lone[4999], lone[4998] = 0, 0
	for name, data := range map[string][]byte{"random": gen.Random(1<<20, 9), "zeros": make([]byte, 4096),
		"text": []byte(strings.Repeat("plain text. ", 500)), "lone-hash": lone, "one-byte": {0xe8}, "empty": nil} {
		f, err := Parse(data)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		parsetest.Check(t, name, f, data)
		for _, ft := range f.Features {
			if ft.Path != "sb.raw.profile" {
				t.Errorf("%s: %s=%s", name, ft.Path, ft.Value)
			}
		}
	}
	for data, want := range map[string]string{strings.Repeat("plain text. ", 500): "text", string(make([]byte, 4096)): "fill", string(gen.Random(1<<16, 2)): "packed"} {
		f, _ := Parse([]byte(data))
		if got := parsetest.Feature(f, "sb.raw.profile"); !slices.Equal(got, []string{want}) {
			t.Errorf("profile %q, want %q", got, want)
		}
	}
}

func TestCap(t *testing.T) {
	data := make([]byte, MaxScan+4096)
	copy(data[MaxScan+100:], []byte{0xe8, 0, 0, 0, 0, 0x58})
	f, err := Parse(data)
	if err != nil || !slices.Contains(f.Capped, "sb.raw") || len(parsetest.Feature(f, "sb.raw.getpc")) != 0 {
		t.Errorf("capped %q, err %v", f.Capped, err)
	}
	parsetest.Check(t, "cap", f, data)
}

func FuzzParseRaw(f *testing.F) {
	parsetest.SeedDocuments(f)
	f.Fuzz(func(t *testing.T, data []byte) { parsetest.Fuzz(t, Parse, data) })
}
