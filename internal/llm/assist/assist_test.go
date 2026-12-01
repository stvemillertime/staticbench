package assist_test

import (
	"context"
	"crypto/sha256"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"staticbench/internal/evidence"
	"staticbench/internal/llm"
	"staticbench/internal/llm/assist"
	"staticbench/internal/plugin"
)

func sample(data []byte) *llm.Sample {
	return llm.NewSample(evidence.NewBuffer(evidence.BufferID(sha256.Sum256(data)), data, nil), nil)
}

func joined(c llm.Check) string { return strings.Join(c.Lines, "\n") }

// TestRuleChecked: a drafted rule is compiled against the prelude and
// tested on the targets; one that does not compile is what is sent back.
func TestRuleChecked(t *testing.T) {
	data := []byte("MZ....gate.example/cfg....")
	other := []byte("nothing here")
	smp := sample(data)
	v := &assist.Verifier{Targets: []assist.Target{{Name: "this sample", Data: data}, {Name: "other.bin", Data: other}}}
	good := llm.DraftRule{Name: "Gate", Text: "rule Gate {\n  strings:\n    $g = \"gate.example\"\n  condition:\n    $g and not is_elf\n}\n"}
	bad := llm.DraftRule{Name: "Broken", Text: "rule Broken {\n  condition:\n    $nope\n}\n"}
	res := v.Verify(context.Background(), smp, &llm.Answer{DraftedRules: []llm.DraftRule{good, bad}})
	if len(res.Checks) != 2 {
		t.Fatalf("checks %+v", res.Checks)
	}
	g := joined(res.Checks[0])
	if !res.Checks[0].OK || !strings.Contains(g, "compiles against the prelude") || !strings.Contains(g, "this sample: matches (1 hits of $g)") || !strings.Contains(g, "other.bin: no match") {
		t.Errorf("good rule:\n%s", g)
	}
	if res.Checks[1].OK || !strings.Contains(joined(res.Checks[1]), "does not compile: line 3") {
		t.Errorf("bad rule:\n%s", joined(res.Checks[1]))
	}
	if !strings.Contains(res.Fix, "rule Broken does not compile") || strings.Contains(res.Fix, "Gate") {
		t.Errorf("fix %q", res.Fix)
	}
	// No targets: compiled, not tested.
	v.Targets = nil
	res = v.Verify(context.Background(), smp, &llm.Answer{DraftedRules: []llm.DraftRule{good}})
	if !strings.Contains(joined(res.Checks[0]), "not tested: no sample is open") {
		t.Errorf("no targets: %s", joined(res.Checks[0]))
	}
}

// TestRecipeChecked: a proposed recipe is run in memory over its span;
// one that does not parse is sent back.
func TestRecipeChecked(t *testing.T) {
	plain := []byte("hello, world")
	data := append([]byte("hdr:"), plain...)
	for i := 4; i < len(data); i++ {
		data[i] ^= 0x5a
	}
	smp := sample(data)
	id := smp.Buf.ID.String()
	a := &llm.Answer{ProposedRecipes: []llm.Recipe{
		{Buffer: id, Offset: 4, Length: int64(len(plain)), Steps: "xor(key=0x5a)"},
		{Buffer: id, Offset: 4, Length: 4, Steps: "nosuchstep(("},
		{Buffer: strings.Repeat("0", 64), Offset: 0, Length: 1, Steps: "base64"},
	}}
	res := (&assist.Verifier{}).Verify(context.Background(), smp, a)
	if !res.Checks[0].OK || !strings.Contains(joined(res.Checks[0]), `starts "hello, world"`) || !strings.Contains(joined(res.Checks[0]), "makes 12 bytes") {
		t.Errorf("recipe 1: %s", joined(res.Checks[0]))
	}
	if res.Checks[1].OK || !strings.Contains(res.Fix, "proposed_recipes[1]") {
		t.Errorf("recipe 2: %s; fix %q", joined(res.Checks[1]), res.Fix)
	}
	if !strings.Contains(joined(res.Checks[2]), "over another buffer") || strings.Contains(res.Fix, "proposed_recipes[2]") {
		t.Errorf("recipe 3: %s", joined(res.Checks[2]))
	}
}

func scaffoldDraft(t *testing.T, name string) llm.PluginDraft {
	t.Helper()
	files, err := plugin.ScaffoldFiles(name, plugin.Engine, plugin.Exec)
	if err != nil {
		t.Fatal(err)
	}
	d := llm.PluginDraft{Name: name, Kind: "engine"}
	for _, f := range []string{"plugin.toml", "main.go", "go.mod"} {
		d.Files = append(d.Files, llm.DraftFile{Path: f, Content: string(files[f])})
	}
	return d
}

// TestPluginDraft: a draft is written under _drafts and nowhere else,
// read back, never listed as a plugin until installed, and installed off.
func TestPluginDraft(t *testing.T) {
	home := t.TempDir()
	plugins := filepath.Join(home, "plugins")
	drafts := filepath.Join(plugins, "_drafts")
	v := &assist.Verifier{Drafts: drafts}
	d := scaffoldDraft(t, "fmtx")
	d.Files = append(d.Files, llm.DraftFile{Path: "internal/parse/parse.go", Content: "package parse\n"})
	res := v.Verify(context.Background(), sample([]byte("x")), &llm.Answer{DraftedPlugins: []llm.PluginDraft{d}})
	c := res.Checks[0]
	if !c.OK || res.Fix != "" || c.Dir != filepath.Join(drafts, "fmtx") {
		t.Fatalf("check %+v fix %q", c, res.Fix)
	}
	if !strings.Contains(joined(c), "not built, not installed, off") || !strings.Contains(joined(c), "go build -o fmtx") {
		t.Errorf("lines:\n%s", joined(c))
	}
	if st, err := os.Stat(filepath.Join(c.Dir, "internal/parse/parse.go")); err != nil || st.Mode().Perm() != 0o600 {
		t.Errorf("nested file: %v %v", st, err)
	}
	if got := plugin.List(plugins); len(got) != 0 {
		t.Errorf("a draft is listed as a plugin: %+v", got)
	}
	ds := assist.Drafts(drafts)
	if len(ds) != 1 || ds[0].Name != "fmtx" || ds[0].Kind != "engine" || ds[0].Files != 4 || ds[0].Err != nil {
		t.Errorf("drafts %+v", ds)
	}

	// Written again, it replaces the earlier draft.
	d.Files = d.Files[:3]
	if _, err := assist.WriteDraft(drafts, d); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(drafts, "fmtx/internal")); err == nil {
		t.Error("the earlier draft's file is still there")
	}

	// A path out of the folder is refused before anything is written.
	esc := d
	esc.Name = "esc"
	esc.Files = append([]llm.DraftFile{}, d.Files...)
	esc.Files = append(esc.Files, llm.DraftFile{Path: "../../evil", Content: "x"})
	if _, err := assist.WriteDraft(drafts, esc); err == nil {
		t.Error("an escaping path was written")
	}
	if _, err := os.Stat(filepath.Join(drafts, "esc")); err == nil {
		t.Error("the refused draft has a folder")
	}

	// A broken manifest and Go file are sent back.
	broken := scaffoldDraft(t, "brk")
	broken.Files[0].Content = "name = \"other\"\n"
	broken.Files[1].Content = "package main\nfunc {"
	res = v.Verify(context.Background(), sample([]byte("x")), &llm.Answer{DraftedPlugins: []llm.PluginDraft{broken}})
	if res.Checks[0].OK || !strings.Contains(res.Fix, "plugin brk: plugin.toml") || !strings.Contains(res.Fix, "main.go:2") {
		t.Errorf("broken: %+v fix %q", res.Checks[0], res.Fix)
	}

	// Install moves it into plugins/, where it is listed (and off: the
	// switch is ui.toml's); a second install is refused.
	dst, err := assist.Install(drafts, plugins, "fmtx")
	if err != nil || dst != filepath.Join(plugins, "fmtx") {
		t.Fatalf("install: %v %s", err, dst)
	}
	if got := plugin.List(plugins); len(got) != 1 || got[0].Name != "fmtx" {
		t.Errorf("after install: %+v", got)
	}
	if _, err := assist.WriteDraft(drafts, d); err != nil {
		t.Fatal(err)
	}
	if _, err := assist.Install(drafts, plugins, "fmtx"); err == nil || !strings.Contains(err.Error(), "installed already") {
		t.Errorf("second install: %v", err)
	}
	if _, err := assist.Install(drafts, plugins, "nope"); err == nil {
		t.Error("install of no draft")
	}
}
