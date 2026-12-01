package adapters

import (
	"encoding/binary"
	"strings"
	"testing"

	"staticbench/internal/evidence"
	"staticbench/internal/similarity"
	"staticbench/testdata/gen"
)

// simSymbols is a symbol list long enough to have a telfhash.
var simSymbols = gen.Symbols("connect", "socket", "send", "recv", "fork", "execve", "getpid", "kill", "sleep", "printf", "gethostbyname")

// TestSimilarityFeatures: each similarity hash comes out of the features
// adapter as feature Evidence, keyed "feature:<path>=<value>" with the
// pseudo-module as its source and the span it was computed from, with or
// without YARA-X's modules; ssdeep only when it is turned on.
func TestSimilarityFeatures(t *testing.T) {
	const goID = "aaaaaaaaaaaaaaaaaaaa/bbbbbbbbbbbbbbbbbbbb/cccccccccccccccccccc/dddddddddddddddddddd"
	text := append(gen.GoBuildIDText(goID), gen.Code(512, 2)...)
	blob := gen.Variants(4096, 1, 9)[0]
	mvid := [16]byte{0xde, 0xad, 0xbe, 0xef, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12}
	const typelib = "3F2504E0-4F89-11D3-9A0C-0305E82C3301"
	dotnet, _ := gen.DotNet(gen.DotNetSpec{MVID: mvid, Typelib: typelib})
	cases := []struct {
		name string
		data []byte
		// prefix -> the source the evidence must name; "" value: any.
		want map[string]string
		not  []string
	}{
		{"pe", gen.Sign(gen.IconPE(4, gen.Section(".text", text), gen.Section(".sbdata", blob), gen.Rich(gen.RichTool{ID: 0x105, Build: 30729, Count: 3})), gen.Random(300, 1), 9),
			map[string]string{
				"feature:sb.pe.sections.sha256=": "sb.pe", "feature:sb.pe.sections.tlsh=T1": "sb.pe", "feature:sb.pe.authentihash=": "sb.pe",
				"feature:sb.pe.icon.dhash=": "sb.pe", "feature:sb.go.build_id=" + goID: "sb.go", "feature:sb.pe.rich.hash=": "sb.pe",
			}, []string{"feature:sb.file.ssdeep=", "feature:sb.elf.telfhash=", "feature:sb.dotnet.mvid="}},
		{"elf", gen.ELF(gen.ELF64, simSymbols, gen.Section(".sbdata", blob), gen.Section(".note.go.buildid", gen.GoBuildIDNote(goID, binary.LittleEndian))),
			map[string]string{
				"feature:sb.elf.sections.sha256=": "sb.elf", "feature:sb.elf.sections.tlsh=T1": "sb.elf",
				"feature:sb.elf.telfhash=t1": "sb.elf", "feature:sb.go.build_id=" + goID: "sb.go",
			}, []string{"feature:sb.pe.authentihash=", "feature:sb.file.ssdeep="}},
		{"macho", gen.MachO(gen.ARM64, gen.Section(".sbdata", blob)),
			map[string]string{"feature:sb.macho.sections.sha256=": "sb.macho", "feature:sb.macho.sections.tlsh=T1": "sb.macho"}, nil},
		{"dotnet", dotnet,
			map[string]string{"feature:sb.dotnet.mvid=efbeadde-0201-0403-0506-0708090a0b0c": "sb.dotnet", "feature:sb.pe.authentihash=": "sb.pe"}, nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			buf := memBuf(c.data)
			res := runAll(t, NewFeatures(nil), buf, "")
			checkFeatures(t, buf, res.Evidence)
			for prefix, src := range c.want {
				var hit *evidence.Evidence
				for i, e := range res.Evidence {
					if strings.HasPrefix(e.Key, prefix) {
						hit = &res.Evidence[i]
						break
					}
				}
				switch {
				case hit == nil:
					t.Errorf("no evidence with key %s…", prefix)
				case hit.Kind != evidence.KindFeature || hit.Source != src:
					t.Errorf("%s: kind %v, source %q (want feature, %q)", hit.Key, hit.Kind, hit.Source, src)
				case len(hit.Spans) == 0 && !strings.HasPrefix(prefix, "feature:sb.pe.authentihash=") || len(hit.Spans) == 0 && c.name == "pe":
					t.Errorf("%s has no span to jump to", hit.Key)
				}
			}
			for _, prefix := range c.not {
				for _, e := range res.Evidence {
					if strings.HasPrefix(e.Key, prefix) {
						t.Errorf("unexpected %s", e.Key)
					}
				}
			}
		})
	}

	// The typelib GUID is YARA-X's dotnet.typelib: with the module's
	// output the native value joins that key and gives it its span;
	// without it the key is the same one, from sb.dotnet.
	t.Run("typelib", func(t *testing.T) {
		const key = "feature:dotnet.typelib=" + typelib
		buf := memBuf(dotnet)
		e, ok := byKey(runAll(t, NewFeatures(nil), buf, "").Evidence)[key]
		if !ok || e.Source != "sb.dotnet" || len(e.Spans) != 1 {
			t.Fatalf("native only: %+v (found %v)", e, ok)
		}
		if got := string(dotnet[e.Spans[0].Offset : e.Spans[0].Offset+e.Spans[0].Length]); got != typelib {
			t.Errorf("the span holds %q", got)
		}
		d := dump(t)
		got := byKey(runAll(t, NewFeatures(d), buf, writeTemp(t, "dotnet.dll", dotnet)).Evidence)
		e, ok = got[key]
		if !ok || e.Source != "dotnet" || len(e.Spans) != 1 || e.Meta["sb"] != "sb.dotnet.typelib" {
			t.Errorf("with YARA-X: %+v (found %v)", e, ok)
		}
		for k, e := range got {
			if e.Meta["yara-x"] == "differs" && strings.Contains(k, "typelib") {
				t.Errorf("YARA-X reads another typelib: %s", k)
			}
		}
		// The MVID is the first of YARA-X's dotnet.guids.
		if _, ok := got["feature:dotnet.guids=efbeadde-0201-0403-0506-0708090a0b0c"]; !ok {
			t.Error("YARA-X's dotnet.guids does not hold the MVID sb.dotnet.mvid states")
		}
	})

	// ssdeep is off by default; turning it on changes Config(), so
	// cached results and the index's runs are recomputed.
	t.Run("ssdeep", func(t *testing.T) {
		on := NewFeatures(nil, FeatureOptions{Similarity: similarity.Options{SSDeep: true}})
		off := NewFeatures(nil)
		if off.Config() != FeaturesConfig || on.Config() == off.Config() {
			t.Errorf("Config: off %q, on %q", off.Config(), on.Config())
		}
		for _, v := range []gen.Variant{{Name: "pe", Data: cases[0].data}, {Name: "pdf", Data: gen.PDF()}, {Name: "raw", Data: blob}} {
			buf := memBuf(v.Data)
			key := "feature:sb.file.ssdeep=" + similarity.SSDeep(v.Data)
			if e, ok := byKey(runAll(t, on, buf, "").Evidence)[key]; !ok || e.Source != "sb.file" {
				t.Errorf("%s: %s missing with ssdeep on", v.Name, key)
			}
			if _, ok := byKey(runAll(t, off, buf, "").Evidence)[key]; ok {
				t.Errorf("%s: ssdeep emitted while off", v.Name)
			}
		}
	})
}
