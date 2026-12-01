package gen

import "encoding/json"

// FLOSS4 describes a FLOSS 4 `-j` result document (floss/results.py,
// 4.0.0a2): the fake floss prints it in place of a real run. Only what
// the tests set is filled in; every other field is FLOSS's default.
type FLOSS4 struct {
	Version   string // metadata.version; "" is 4.0.0a2
	ImageBase uint64
	Language  string // metadata.language: "go", "rust", "dotnet" or ""
	Function  uint64 // the function every stack and tight string is in
	PC        uint64 // their program counter
	Decoder   uint64 // the decoding routine of every decoded string
	DecodedAt uint64
	Static    []FLOSS4Static
	Stack     []string // ASCII stack strings
	Tight     []string // ASCII tight strings
	Decoded   []string // ASCII decoded strings (HEAP)
	// Deob false is FLOSS skipping deobfuscation (a .NET file, say).
	Deob bool
}

// FLOSS4Static is one of FLOSS 4's static strings, with its tags,
// section and structure.
type FLOSS4Static struct {
	String    string
	Offset    int64
	Encoding  string // "ASCII", "UTF-16LE" or "UTF-8"; "" is ASCII
	Tags      []string
	Section   string
	Structure string
}

// FLOSS4JSON is f as FLOSS 4 writes it with -j.
func FLOSS4JSON(f FLOSS4) []byte {
	ver := f.Version
	if ver == "" {
		ver = "4.0.0a2"
	}
	enc := func(e string) string {
		if e == "" {
			return "ASCII"
		}
		return e
	}
	obj := map[string]any{}
	static := []any{}
	layout := []any{}
	for _, s := range f.Static {
		tags := s.Tags
		if tags == nil {
			tags = []string{}
		}
		static = append(static, map[string]any{"string": s.String, "offset": s.Offset, "encoding": enc(s.Encoding),
			"tags": tags, "section": s.Section, "structure": s.Structure})
		layout = append(layout, map[string]any{"name": s.Section, "offset": s.Offset, "length": len(s.String),
			"strings":  []any{map[string]any{"string": s.String, "offset": s.Offset, "size": len(s.String), "encoding": enc(s.Encoding), "tags": tags, "structure": s.Structure}},
			"children": []any{}})
	}
	stack := func(ss []string) []any {
		out := []any{}
		for _, s := range ss {
			out = append(out, map[string]any{"function": f.Function, "string": s, "encoding": "ASCII", "program_counter": f.PC,
				"stack_pointer": 1244960, "original_stack_pointer": 1245000, "offset": 16, "frame_offset": 40})
		}
		return out
	}
	decoded := []any{}
	for _, s := range f.Decoded {
		decoded = append(decoded, map[string]any{"address": 4096, "address_type": "HEAP", "string": s, "encoding": "ASCII",
			"decoded_at": f.DecodedAt, "decoding_routine": f.Decoder})
	}
	obj["metadata"] = map[string]any{"file_path": "sample.exe", "version": ver, "imagebase": f.ImageBase, "min_length": 5,
		"language": f.Language, "language_version": "", "language_selected": "",
		"runtime": map[string]any{"start_date": "2026-11-23T10:00:00Z", "total": 1.5, "vivisect": 0.4, "find_features": 0.1,
			"static_strings": 0.01, "layout": 0.02, "tags": 0.03, "language_strings": 0, "stack_strings": 0.2, "decoded_strings": 0.5, "tight_strings": 0.1}}
	obj["analysis"] = map[string]any{"enable_static_strings": true, "enable_stack_strings": f.Deob, "enable_tight_strings": f.Deob,
		"enable_decoded_strings": f.Deob, "enable_language_strings": true, "enable_layout": true, "enable_tags": true,
		"functions": map[string]any{"discovered": 4, "library": 1, "analyzed_stack_strings": 3, "analyzed_tight_strings": 1, "analyzed_decoded_strings": 2,
			"decoding_function_scores": map[string]any{itoa(f.Decoder): map[string]any{"score": 0.9, "xrefs_to": 2}}}}
	obj["strings"] = map[string]any{"stack_strings": stack(f.Stack), "tight_strings": stack(f.Tight), "decoded_strings": decoded,
		"static_strings": static, "language_strings": []any{}, "language_strings_missed": []any{}}
	obj["layout"] = map[string]any{"name": "file", "offset": 0, "length": 0, "strings": []any{}, "children": layout}
	b, err := json.Marshal(obj)
	if err != nil {
		panic(err) // maps of plain values
	}
	return b
}

func itoa(v uint64) string {
	if v == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	for v > 0 {
		i--
		b[i] = byte('0' + v%10)
		v /= 10
	}
	return string(b[i:])
}
