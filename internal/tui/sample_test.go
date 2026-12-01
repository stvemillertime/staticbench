package tui

import (
	"context"
	"crypto/sha256"
	"staticbench/internal/profile"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"

	"staticbench/internal/bus"
	"staticbench/internal/config"
	"staticbench/internal/engine"
	"staticbench/internal/engine/adapters"
	"staticbench/internal/evidence"
	"staticbench/internal/format"
	"staticbench/internal/parsers"
	"staticbench/internal/theme"
	"staticbench/internal/tui/views/structure"
	"staticbench/testdata/gen"
)

// fixtureStrings are planted in the golden sample's .rdata.
var (
	fixtureASCII = []string{"krnl32.dll", "GetProcAddress", `Global\{4F1C-77A2}`, "cmd.exe /c %s", "http://203.0.113.7/gate.php"}
	fixtureWide  = []string{`SOFTWARE\Microsoft\Wpad\%s`, "stager.dll"}
)

// fixtureSample is a small deterministic PE with planted strings.
func fixtureSample() []byte {
	blob := gen.Strings(fixtureASCII, fixtureWide)
	return gen.PE(gen.PE64, gen.DLL, gen.Seed(7),
		gen.Section(".rdata", blob.Data),
		gen.Imports("kernel32.dll", "VirtualAlloc", "LoadLibraryA"))
}

// newSampleApp opens data in an App at w×h with the mono theme and feeds
// it what the open path would: the native strings slot's evidence and the
// structure tree.
func newSampleApp(t testing.TB, data []byte, w, h int, c *clock) *App {
	t.Helper()
	return newFixtureApp(t, data, w, h, c, false)
}

// newEvidenceApp is newSampleApp plus every other kind of evidence: the
// native features adapter (features and regions), a synthetic YARA-X rule
// matching "krnl32.dll" twice and "GetProcAddress", a condition-only
// rule, a stale rule, capa's "not enabled" gap, and prevalence for every
// indexed key (deterministic, from the key).
func newEvidenceApp(t testing.TB, data []byte, w, h int, c *clock) *App {
	t.Helper()
	return newFixtureApp(t, data, w, h, c, true)
}

func newFixtureApp(t testing.TB, data []byte, w, h int, c *clock, full bool) *App {
	t.Helper()
	return newFixtureAppWith(t, data, w, h, c, full, nil)
}

// newFixtureAppWith is newFixtureApp with eng in place of the default
// engines (a Lookup that is never called).
// fixtureKeys is the [keys] the fixture apps are built with (keys_test.go
// sets it for a test); nil everywhere else.
var fixtureKeys []config.KeyEntry

// fixtureSettings, when set, is the Settings the fixture apps are built
// with (ask_test.go: a home and a fake agent); nil everywhere else.
var fixtureSettings *SettingsOptions

func newFixtureAppWith(t testing.TB, data []byte, w, h int, c *clock, full bool, eng *Engines) *App {
	t.Helper()
	if c == nil {
		c = &clock{t: time.Unix(1_000_000, 0)}
	}
	buf := evidence.NewBuffer(sha256.Sum256(data), data, nil)
	buf.Format = format.Sniff(data)
	opts := Options{WizardView: unfoldedWizard, Theme: theme.MonoTheme(), Now: c.now, Buffer: buf, Path: "/samples/fixture.dll", Profiles: fixtureProfiles(), Keys: fixtureKeys}
	if fixtureSettings != nil {
		opts.Settings = *fixtureSettings
	}
	if full {
		opts.Engines = &Engines{Lookup: noLookup{}} // badges on; prevalence is fed below
		if eng != nil {
			opts.Engines = eng
		}
	}
	a, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	a.Update(tea.WindowSizeMsg{Width: w, Height: h})
	if full {
		feedEngine(t, a, buf, adapters.NewFeatures(nil))
		feedYara(a, buf)
		a.Update(bus.EvidenceBatch{Buffer: buf.ID, Engine: adapters.SlotCapa, Done: true,
			Gap: &evidence.Gap{Engine: adapters.SlotCapa, Reason: evidence.GapNotEnabled}})
	}
	feedEngine(t, a, buf, adapters.NewStrx())
	if full {
		feedPrevalence(a)
	}
	f, err := parsers.Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	root, err := structure.Build(f, data, adapters.FoldPath)
	if err != nil {
		t.Fatal(err)
	}
	a.Update(structureMsg{ID: buf.ID, Root: root, File: f})
	a.Render()
	return a
}

// fixtureProfiles replaces the default profile with one that has no sort
// keys, so the panel keeps each kind's base order (rules by name, features
// by path, strings in file order): the M1 tests older than profiles step
// through the fixture in that order. The default "most diagnostic first"
// sort is tested on its own (profiles_test.go).
func fixtureProfiles() *Profiles {
	def, _ := profile.NewSet().Get(profile.DefaultID)
	unsorted := *def
	unsorted.Sort = nil
	return &Profiles{Set: profile.NewSet(&unsorted)}
}

// noLookup is a Lookup that is never called: tests feed prevalence.
type noLookup struct{}

func (noLookup) Prevalence(context.Context, []string) (map[string]evidence.Prevalence, error) {
	return nil, nil
}

// feedEngine runs an adapter on buf in this goroutine and applies its
// batches as the pipeline would publish them.
func feedEngine(t testing.TB, a *App, buf *evidence.Buffer, e engine.Engine) {
	t.Helper()
	info := e.Info()
	seq := 0
	err := e.Run(context.Background(), buf, engine.Hints{Format: buf.Format}, func(b engine.Batch) error {
		a.Update(bus.EvidenceBatch{Buffer: buf.ID, Engine: info.Slot, Impl: info.Name, Version: info.Version,
			Seq: seq, Evidence: b.Evidence, Gap: b.Gap})
		seq++
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	a.Update(bus.EvidenceBatch{Buffer: buf.ID, Engine: info.Slot, Impl: info.Name, Version: info.Version, Seq: seq, Done: true})
}

// spansOf finds every occurrence of s in data.
func spansOf(buf *evidence.Buffer, s, label string) []evidence.Span {
	var out []evidence.Span
	for i := 0; i+len(s) <= len(buf.Data); i++ {
		if string(buf.Data[i:i+len(s)]) == s {
			out = append(out, evidence.Span{BufferID: buf.ID, Offset: int64(i), Length: int64(len(s)), Label: label})
		}
	}
	return out
}

// feedYara applies synthetic YARA-X rule evidence: SB_Loader ($s1
// krnl32.dll, $s2 GetProcAddress), SB_Stale (edited since its reindex)
// and SB_Condition (file-level, no patterns).
func feedYara(a *App, buf *evidence.Buffer) {
	rule := func(name string) evidence.Evidence {
		k, _ := evidence.YaraKey("prod", name)
		return evidence.New(k, "prod", name)
	}
	loader := rule("SB_Loader")
	loader.Meta = map[string]string{"author": "sb"}
	loader.Children = []evidence.Evidence{
		{Kind: evidence.KindYaraRule, Value: "$s1", Spans: spansOf(buf, "krnl32.dll", "$s1")},
		{Kind: evidence.KindYaraRule, Value: "$s2", Spans: spansOf(buf, "GetProcAddress", "$s2")},
	}
	stale := rule("SB_Stale")
	stale.Children = []evidence.Evidence{{Kind: evidence.KindYaraRule, Value: "$a", Spans: spansOf(buf, "cmd.exe", "$a")}}
	cond := rule("SB_Condition")
	a.Update(bus.EvidenceBatch{Buffer: buf.ID, Engine: adapters.SlotYara, Impl: "yara-x", Version: "test",
		Evidence: []evidence.Evidence{loader, stale, cond}})
	a.Update(bus.EvidenceBatch{Buffer: buf.ID, Engine: adapters.SlotYara, Seq: 1, Done: true})
}

// feedPrevalence resolves every indexed key with counts derived from the
// key, so frames are deterministic: SB_Loader 5m 0g, SB_Stale stale,
// the rest from a hash.
func feedPrevalence(a *App) {
	st := a.Evidence()
	var keys []string
	res := map[string]evidence.Prevalence{}
	for _, e := range st.All() {
		if !isIndexed(e.Kind) {
			continue
		}
		keys = append(keys, e.Key)
		h := sha256.Sum256([]byte(e.Key))
		p := evidence.Prevalence{MalFiles: int(h[0] % 40), GoodFiles: int(h[2]%5) * int(h[3]%3),
			MalTotal: 50000, GoodTotal: 50000, Gen: 3}
		switch e.Value {
		case "SB_Loader":
			p.MalFiles, p.GoodFiles = 5, 0
		case "SB_Stale":
			p.MalFiles, p.GoodFiles, p.Stale = 12, 0, true
		case "SB_Condition":
			continue // not in the index: zero prevalence
		}
		res[e.Key] = p
	}
	a.Update(bus.PrevalenceBatch{Keys: keys, Results: res})
}

func isIndexed(k evidence.Kind) bool {
	return k == evidence.KindYaraRule || k == evidence.KindCapaRule || k == evidence.KindFeature
}

// memBuffer wraps data as an open buffer with its real sha256.
func memBuffer(data []byte) (*evidence.Buffer, func()) {
	b := evidence.NewBuffer(sha256.Sum256(data), data, nil)
	b.Format = format.Sniff(data)
	return b, func() { _ = b.Close() }
}

// stringBatch is a strings-slot batch holding one ASCII string at offset 0.
func stringBatch(id evidence.BufferID, s string) bus.EvidenceBatch {
	e := evidence.New(evidence.StringValueKey(evidence.EncASCII, s), "strx", s)
	e.Meta = map[string]string{"type": "static", "encoding": evidence.EncASCII}
	e.Spans = []evidence.Span{{BufferID: id, Offset: 0, Length: int64(len(s)), Label: "ascii"}}
	return bus.EvidenceBatch{Buffer: id, Engine: adapters.SlotStrings, Evidence: []evidence.Evidence{e}}
}
