package derive

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"staticbench/internal/derive/transform"
	"staticbench/internal/evidence"
	"staticbench/testdata/gen"
)

func TestParseCanonical(t *testing.T) {
	for in, want := range map[string]string{
		"slice(0x10,0x400)":                                    "slice(0x10,0x400)",
		" slice( 16 , 32 )|BASE64 |zlib ":                      "slice(16,32) | base64 | zlib",
		"slice(0x10) | rc4(key=@0x8f00+16) | zlib":             "slice(0x10) | rc4(key=@0x8f00+16) | zlib",
		"rc4(@36608+0x10)":                                     "rc4(@0x8f00+16)",
		`xor("k\"ey\x00\n")`:                                   `xor("k\"ey\x00\n")`,
		"xor(0xDEADBEEF, rolling = none)":                      "xor(0xdeadbeef,rolling=none)",
		"xor(key=0x5)":                                         "xor(key=0x05)",
		"aes(mode=GCM, iv=0x000102, key=\"0123456789abcdef\")": `aes(mode=gcm,iv=0x000102,key="0123456789abcdef")`,
		"add(1,16)":                                            "add(1,16)",
		`base64(alphabet="a|b,c)d")`:                           `base64(alphabet="a|b,c)d")`,
		"zlib()":                                               "zlib",
		"take(n=0x20)":                                         "take(n=0x20)",
	} {
		r, err := Parse(in)
		if err != nil {
			// The alphabet case parses; whether it is 64 characters is the
			// transform's check, at run time.
			t.Errorf("Parse(%q): %v", in, err)
			continue
		}
		if got := r.String(); got != want {
			t.Errorf("Parse(%q) = %q, want %q", in, got, want)
		}
		again, err := Parse(r.String())
		if err != nil || again.String() != r.String() {
			t.Errorf("canonical %q does not parse back to itself: %v", r.String(), err)
		}
	}
}

func TestParseErrors(t *testing.T) {
	for in, want := range map[string]struct {
		pos int
		msg string
	}{
		"":                                   {0, "expected a transform name"},
		"zlib |":                             {6, "expected a transform name"},
		"zlib | | gzip":                      {7, "expected a transform name"},
		"frob":                               {0, `no transform "frob"`},
		"zlib | frob(1)":                     {7, `no transform "frob"`},
		"zlib(1)":                            {5, "takes no parameters"},
		"rc4":                                {0, "rc4 needs key: rc4(key)"},
		"rc4()":                              {0, "rc4 needs key"},
		"rc4(key=)":                          {8, "key has no value"},
		"rc4(key=41)":                        {8, "write bytes as 0x"},
		"rc4(key=0xzz)":                      {8, "is not hex"},
		"rc4(key=@10)":                       {8, "is not @offset+len"},
		"rc4(key=@10+0)":                     {8, "is not @offset+len"},
		"rc4(0x41,0x42)":                     {9, "too many values"},
		"rc4(key=0x41,key=0x42)":             {13, "key is given twice"},
		"rc4(0x41,key=0x42)":                 {9, "key is given twice"},
		"rc4(kee=0x41)":                      {4, `rc4 has no parameter "kee"`},
		"rc4(0x41":                           {8, "rc4( is not closed"},
		"rc4(0x41 0x42)":                     {4, "is not hex"},
		`rc4("abc)`:                          {4, "the text is not closed"},
		`rc4("")`:                            {4, "is empty"},
		`rc4("\q")`:                          {5, "unknown escape"},
		`rc4("\x4")`:                         {5, `\x needs two hex digits`},
		"add(x)":                             {4, "is not a number"},
		"add(-1)":                            {4, "is not a number"},
		`add("1")`:                           {4, "value is not text"},
		"aes(0x00,mode=xts)":                 {14, "mode is cbc, ecb, ctr, gcm"},
		"zlib gzip":                          {5, "expected | or the end"},
		"zlib) | gzip":                       {4, "expected | or the end"},
		strings.Repeat("zlib|", 64) + "zlib": {320, "more than 64 steps"},
	} {
		_, err := Parse(in)
		se, ok := IsSyntax(err)
		if !ok || !errors.Is(err, ErrRecipe) {
			t.Errorf("Parse(%q): err = %v", in, err)
			continue
		}
		if se.Pos != want.pos || !strings.Contains(se.Msg, want.msg) {
			t.Errorf("Parse(%q): %q at %d, want %q at %d", in, se.Msg, se.Pos, want.msg, want.pos)
		}
	}
	if _, err := Parse(strings.Repeat(" ", maxRecipe+1)); !errors.Is(err, ErrRecipe) {
		t.Errorf("an over-long recipe: %v", err)
	}
}

// TestEveryTransformParses: each built-in is reachable from the grammar
// by its name and its parameters' names.
func TestEveryTransformParses(t *testing.T) {
	sample := func(p transform.Param) string {
		switch p.Kind {
		case transform.Int:
			return "8"
		case transform.Word:
			return p.Values[len(p.Values)-1]
		}
		return `"k"`
	}
	for _, s := range transform.All() {
		var named, pos []string
		for _, p := range s.Params {
			named = append(named, p.Name+"="+sample(p))
			pos = append(pos, sample(p))
		}
		for _, text := range []string{s.Name + "(" + strings.Join(named, ", ") + ")", s.Name + "(" + strings.Join(pos, ",") + ")"} {
			r, err := Parse(text)
			if err != nil || len(r.Steps) != 1 || r.Steps[0].Spec != s {
				t.Errorf("Parse(%q): %v", text, err)
			}
		}
	}
}

func TestTraceAndRefs(t *testing.T) {
	// key at 0, then "hello" XORed with it at 8.
	parent := []byte("\x01\x02\x03\x04....")
	for i, c := range []byte("hello") {
		parent = append(parent, c^parent[i%4])
	}
	before := bytes.Clone(parent)
	r, err := Parse("slice(8,5) | xor(key=@0+4) | reverse")
	if err != nil {
		t.Fatal(err)
	}
	res := r.Trace(context.Background(), parent, 16)
	if len(res) != 3 || res[2].Err != nil || string(res[1].Head) != "hello" || res[1].Out != nil || res[1].Size != 5 || string(res[2].Out) != "olleh" {
		t.Fatalf("trace: %+v", res)
	}
	r.Walk(context.Background(), parent, func(i int, out []byte, _ error) bool {
		if &out[0] != &parent[8] || cap(out) != 5 {
			t.Error("the leading slice does not alias the parent with a clipped capacity")
		}
		return false
	})
	if !bytes.Equal(parent, before) {
		t.Error("the parent was changed")
	}
	if off, n, err := r.Lead(int64(len(parent))); err != nil || off != 8 || n != 5 {
		t.Errorf("Lead: %d %d %v", off, n, err)
	}
	if r.SliceOnly() || r.Tail() != "xor(key=@0x0+4) | reverse" {
		t.Errorf("SliceOnly %v, Tail %q", r.SliceOnly(), r.Tail())
	}
	if got := Join(8, 5, r.Tail()); got != "slice(0x8,0x5) | xor(key=@0x0+4) | reverse" {
		t.Errorf("Join: %q", got)
	}
	if Join(8, 5, "  ") != SliceRecipe(8, 5) {
		t.Error("Join with no tail is not the slice")
	}

	// The trace stops at the failing step and names it.
	r, _ = Parse("slice(8,5) | zlib | reverse")
	res = r.Trace(context.Background(), parent, 16)
	var se *StepError
	if len(res) != 2 || !errors.As(res[1].Err, &se) || se.Step != 1 || se.Name != "zlib" || !errors.Is(res[1].Err, transform.ErrInput) {
		t.Errorf("failing step: %+v", res)
	}
	if _, err := r.Apply(context.Background(), parent); !errors.As(err, &se) || !strings.HasPrefix(err.Error(), "step 2 (zlib): ") {
		t.Errorf("Apply: %v", err)
	}
	// A reference outside the parent fails that step with ErrRange.
	r, _ = Parse("slice(8,5) | xor(key=@12+4)")
	if _, err := r.Apply(context.Background(), parent); !errors.Is(err, ErrRange) {
		t.Errorf("a key past the end: %v", err)
	}
	// Lead: a recipe needs its slice, inside the parent, with bytes in it.
	for _, text := range []string{"zlib", "slice(8,6)", "slice(13)", "slice(14)"} {
		r, err := Parse(text)
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := r.Lead(int64(len(parent))); !errors.Is(err, ErrRecipe) && !errors.Is(err, ErrRange) {
			t.Errorf("Lead(%q): %v", text, err)
		}
	}
	if r, _ := Parse("slice(8)"); !r.SliceOnly() {
		t.Error("slice(8) is a slice alone")
	}
}

// TestRunStage is the derive half of the transforms: slice |
// base64 | rc4(key=@…) | zlib on a generated fixture yields the embedded
// PE. (The TUI test adds the auto-scan match.)
func TestRunStage(t *testing.T) {
	st := gen.Staged()
	outer, inner := st.Outer, st.Inner
	parent := evidence.NewBuffer(sha256.Sum256(outer), outer, nil)
	before := bytes.Clone(outer)
	// The plan's shape: the slice picks the stage, then the steps trim its
	// header and decode it.
	recipe := Join(st.Off, st.Len, st.Steps)
	d, err := Run(context.Background(), parent, recipe)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(d.Data, inner) || d.ID != sha256.Sum256(inner) || d.Format.Format != "pe" || d.Size != int64(len(inner)) {
		t.Errorf("derived: %s, %d bytes, %s", d.ID, d.Size, d.Format.Format)
	}
	want := evidence.Span{BufferID: parent.ID, Offset: st.Off, Length: st.Len}
	if *d.Parent != want || d.Lineage.Recipe != recipe {
		t.Errorf("lineage: %+v %q", d.Parent, d.Lineage.Recipe)
	}
	if !bytes.Equal(outer, before) {
		t.Error("the parent was changed")
	}
	// A transformed buffer has no byte-for-byte source: any span maps to
	// the whole source span.
	if sp, ok := SourceSpan(d, 0x40, 8); !ok || sp != want {
		t.Errorf("SourceSpan: %+v", sp)
	}
	// Run is repeatable: the sidecar's recipe makes the same buffer.
	again, err := Run(context.Background(), parent, d.Lineage.Recipe)
	if err != nil || again.ID != d.ID {
		t.Errorf("again: %v", err)
	}
	// A slice alone still aliases, whatever way its numbers are written.
	s, err := Run(context.Background(), parent, "slice(16, 32)")
	if err != nil || &s.Data[0] != &outer[16] || s.Lineage.Recipe != "slice(16,32)" {
		t.Errorf("slice alone: %v", err)
	}
	if sp, _ := SourceSpan(s, 4, 2); sp.Offset != 20 || sp.Length != 2 {
		t.Errorf("a slice maps byte for byte: %+v", sp)
	}
	// Failures: the wrong key, a recipe with no output, no slice.
	if _, err := Run(context.Background(), parent, Join(st.Off+16, st.Len-16, "base64 | rc4(key=0x00) | zlib")); !errors.Is(err, transform.ErrInput) {
		t.Errorf("wrong key: %v", err)
	}
	if _, err := Run(context.Background(), parent, Join(st.Off, st.Len, "take(0)")); !errors.Is(err, ErrEmpty) {
		t.Errorf("no output: %v", err)
	}
	if _, err := Run(context.Background(), parent, "base64"); !errors.Is(err, ErrRecipe) {
		t.Errorf("no slice: %v", err)
	}
	if _, err := Run(context.Background(), parent, "slice(0,"); !errors.Is(err, ErrRecipe) {
		t.Errorf("syntax: %v", err)
	}
}

func TestScore(t *testing.T) {
	if e, p := Score(nil); e != 0 || p != 0 {
		t.Errorf("empty: %v %v", e, p)
	}
	if e, p := Score([]byte("aaaa\n")); e < 0.7 || e > 0.73 || p != 1 {
		t.Errorf("text: %v %v", e, p)
	}
	all := make([]byte, 256)
	for i := range all {
		all[i] = byte(i)
	}
	if e, p := Score(all); e != 8 || p < 0.38 || p > 0.39 {
		t.Errorf("every byte: %v %v", e, p)
	}
}

func TestSaved(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "recipes")
	s := &Saved{ID: "qakbot-config", Recipe: " base64|rc4( key = @0x8f00+16 )| zlib", Description: "config blob", AutoScan: true}
	path, err := Save(dir, s)
	if err != nil {
		t.Fatal(err)
	}
	if s.Recipe != "base64 | rc4(key=@0x8f00+16) | zlib" || filepath.Base(path) != "qakbot-config.toml" {
		t.Errorf("saved: %+v at %s", s, path)
	}
	if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("mode: %v %v", fi, err)
	}
	quiet := &Saved{ID: "quiet", Recipe: "slice(0x10,0x20) | xor(key=0x41)", AutoScan: false}
	if _, err := Save(dir, quiet); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{
		"bad-syntax.toml": `recipe = "rc4("`,
		"bad-key.toml":    "recipe = \"zlib\"\nautoscn = true",
		"bad name.toml":   `recipe = "zlib"`,
		"notes.txt":       "not a recipe",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	set := LoadDir(dir)
	if set.Len() != 2 || len(set.Problems) != 3 {
		t.Fatalf("loaded %d, problems %q", set.Len(), set.Problems)
	}
	got, ok := set.Get("qakbot-config")
	if !ok || got.Recipe != s.Recipe || got.Description != "config blob" || !got.AutoScan || got.Path != path {
		t.Errorf("round trip: %+v", got)
	}
	if q, _ := set.Get("quiet"); q == nil || q.AutoScan || !q.Fixed() || q.For(1, 2) != "slice(0x10,0x20) | xor(key=0x41)" {
		t.Errorf("quiet: %+v", q)
	}
	if got.Fixed() || got.For(0x100, 0x40) != "slice(0x100,0x40) | base64 | rc4(key=@0x8f00+16) | zlib" {
		t.Errorf("For: %q", got.For(0x100, 0x40))
	}
	if list := set.List(); len(list) != 2 || list[0].ID != "qakbot-config" || list[1].ID != "quiet" {
		t.Errorf("list: %v", list)
	}
	// Validation.
	for _, bad := range []*Saved{{ID: "a b", Recipe: "zlib"}, {ID: "x.toml", Recipe: "zlib"}, {ID: "x", Recipe: "nope"}, {ID: "x", Recipe: "zlib", Description: "a\nb"}} {
		if _, err := Save(dir, bad); err == nil {
			t.Errorf("saved %+v", bad)
		}
	}
	if set := LoadDir(filepath.Join(dir, "missing")); set.Len() != 0 || len(set.Problems) != 0 {
		t.Errorf("a missing directory: %+v", set)
	}
}

// FuzzParseRecipe: the parser returns a recipe or a SyntaxError inside
// the text, a parsed recipe's canonical text parses back to itself, and
// running it over a small parent never panics.
func FuzzParseRecipe(f *testing.F) {
	for _, s := range []string{"slice(0x10,0x400) | base64 | rc4(key=@0x8f00+16) | zlib", `xor("k\x00")`, "aes(0x00,mode=gcm)", "add(1,16)|swap(4)", "slice(0,4)|lznt1|xpress|aplib|lz4", "rc4(", `"`, "@1+2"} {
		f.Add(s)
	}
	parent := bytes.Repeat([]byte("staticbench "), 64)
	f.Fuzz(func(t *testing.T, text string) {
		r, err := Parse(text)
		if err != nil {
			se, ok := IsSyntax(err)
			if !ok || se.Pos < 0 || se.Pos > len(text) {
				t.Fatalf("Parse(%q): %v", text, err)
			}
			return
		}
		canon := r.String()
		again, err := Parse(canon)
		if err != nil || again.String() != canon {
			t.Fatalf("canonical %q of %q: %v", canon, text, err)
		}
		old := transform.MaxOutput
		transform.MaxOutput = 1 << 20
		defer func() { transform.MaxOutput = old }()
		_ = r.Trace(context.Background(), parent, 64)
	})
}
