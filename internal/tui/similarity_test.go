package tui

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"

	"staticbench/internal/analyze"
	"staticbench/internal/config"
	"staticbench/internal/corpus"
	"staticbench/internal/engine"
	"staticbench/internal/engine/adapters"
	"staticbench/internal/engine/yarax"
	"staticbench/internal/evidence"
	"staticbench/internal/index"
	"staticbench/internal/rulesets"
	"staticbench/internal/similarity"
	"staticbench/internal/theme"
	"staticbench/testdata/gen"
)

// simWorld is a home with two ingested and analyzed corpora, made for
// the similarity hashes: a group of malware builds that share an icon,
// a section and a Go build ID and drift apart in one section; two copies
// of the open sample's image under other signatures; two ELF builds with
// one symbol list; two .NET builds of one project; unrelated files; and
// a goodware file that is a near copy of the open sample.
type simWorld struct {
	paths config.Paths
	db    *index.DB
	store *corpus.Store
	rs    *engine.RuleSets
	mo    yarax.ModuleOutput
	fo    adapters.FeatureOptions

	open      []byte // the sample the tests open: not in either corpus
	variants  [][]byte
	drift     []evidence.BufferID // the group's builds, nearest the open sample first
	resigned  []evidence.BufferID
	goodNear  evidence.BufferID
	elf       [2][]byte
	dotnet    [2][]byte
	unrelated int
}

const simGoID = "sbgensbgensbgensbgen/similaritysimilarity/doneWhendoneWhendoneW/m3bm3bm3bm3bm3bm3bm3"

func simBuild(blob []byte, opts ...gen.Option) []byte {
	shared := gen.Variants(2048, 1, 77)[0]
	text := append(gen.GoBuildIDText(simGoID), gen.Code(512, 3)...)
	return gen.IconPE(7, append([]gen.Option{gen.Section(".text", text), gen.Section(".shared", shared), gen.Section(".sbdata", blob),
		gen.Rich(gen.RichTool{ID: 0x105, Build: 30729, Count: 4}, gen.RichTool{ID: 0x104, Build: 30729, Count: 9})}, opts...)...)
}

func newSimWorld(t *testing.T, ssdeep bool) *simWorld {
	t.Helper()
	empty := filepath.Join(t.TempDir(), "gitconfig")
	if err := os.WriteFile(empty, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GIT_CONFIG_GLOBAL", empty)
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	t.Setenv(config.EnvHome, t.TempDir())
	paths, err := config.Load()
	if err != nil {
		t.Fatal(err)
	}
	if err := paths.Ensure(); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	w := &simWorld{paths: paths, fo: adapters.FeatureOptions{Similarity: similarity.Options{SSDeep: ssdeep}}}
	w.db, err = index.Open(ctx, paths.Index)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = w.db.Close() })

	// The group: eight builds whose .sbdata drifts further from the
	// first with each one. The open sample is the first build, signed.
	base := gen.Variants(24<<10, 1, 41)[0]
	w.variants = [][]byte{base}
	for _, runs := range []int{10, 60, 150, 330, 650, 900, 1200} {
		w.variants = append(w.variants, gen.Mutate(base, runs, uint64(runs)))
	}
	plain := simBuild(w.variants[0])
	w.open = gen.Sign(plain, gen.Random(900, 3), 0x3333)
	src := t.TempDir()
	n := 0
	put := func(dir string, data []byte) evidence.BufferID {
		n++
		if err := os.MkdirAll(filepath.Join(src, dir), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(src, dir, fmt.Sprintf("f%03d", n)), data, 0o600); err != nil {
			t.Fatal(err)
		}
		return sha256.Sum256(data)
	}
	for _, v := range w.variants[1:] {
		w.drift = append(w.drift, put("mal", simBuild(v)))
	}
	// The open sample's image under two other signatures.
	w.resigned = []evidence.BufferID{put("mal", gen.Sign(plain, gen.Random(700, 1), 0x1111)), put("mal", gen.Sign(plain, gen.Random(1500, 2), 0x2222))}
	syms := gen.Symbols("connect", "socket", "send", "recv", "fork", "execve", "getpid", "kill", "sleep", "printf", "gethostbyname")
	w.elf = [2][]byte{gen.ELF(gen.ELF64, syms, gen.Section(".rodata", gen.Random(700, 5))), gen.ELF(gen.ELF32, syms, gen.Section(".rodata", gen.Random(900, 6)))}
	mvid := [16]byte{0xde, 0xad, 0xbe, 0xef, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12}
	d0, _ := gen.DotNet(gen.DotNetSpec{MVID: mvid, Typelib: "3F2504E0-4F89-11D3-9A0C-0305E82C3301"})
	mvid[0] = 0x11
	d1, _ := gen.DotNet(gen.DotNetSpec{MVID: mvid, Typelib: "3F2504E0-4F89-11D3-9A0C-0305E82C3301", Padding: 3})
	w.dotnet = [2][]byte{d0, d1}
	for _, b := range [][]byte{w.elf[0], w.elf[1], d0, d1} {
		put("mal", b)
	}
	for i := range 6 {
		put("mal", gen.PE(gen.PE64, gen.Section(".rdata", gen.Variants(20<<10, 1, uint64(500+i))[0])))
		w.unrelated++
	}
	// Goodware: a near copy of the open sample (another icon, the same
	// drifting section two steps on), and unrelated files.
	w.goodNear = put("good", gen.IconPE(7, gen.Section(".text", gen.Code(512, 3)), gen.Section(".shared", gen.Variants(2048, 1, 77)[0]),
		gen.Section(".sbdata", w.variants[2]), gen.Imports("kernel32.dll", "Sleep")))
	for i := range 6 {
		put("good", gen.PE(gen.PE64, gen.Section(".rdata", gen.Variants(20<<10, 1, uint64(900+i))[0])))
		w.unrelated++
	}
	for _, c := range []struct {
		name string
		pol  index.Polarity
		dir  string
	}{{"malware", index.Mal, "mal"}, {"goodware", index.Good, "good"}} {
		if _, err := corpus.Add(ctx, w.db, paths, c.name, c.pol, filepath.Join(src, c.dir), time.Now()); err != nil {
			t.Fatal(err)
		}
		if _, err := corpus.Ingest(ctx, w.db, paths, c.name, corpus.Options{}); err != nil {
			t.Fatal(err)
		}
	}
	prod := filepath.Join(paths.Rulesets, rulesets.ProdName)
	if _, err := rulesets.EnsureProd(ctx, prod); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(prod, "t.yar"), []byte("rule SB_Icon { condition: is_pe and pe.number_of_resources > 0 }\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	w.rs = engine.NewRuleSets(paths.Rulesets, paths.Compiled, 0, 0)
	t.Cleanup(w.rs.Close)
	if _, err := exec.LookPath("yr"); err == nil {
		d, err := yarax.NewDump("")
		if err != nil {
			t.Fatal(err)
		}
		w.mo = d
	}
	// The ingest pipeline's analyze pass: the same features engine the
	// TUI runs, posting what it emits.
	specs, err := analyze.Engines(nil, w.rs, w.mo, w.fo)
	if err != nil {
		t.Fatal(err)
	}
	st, err := analyze.Run(ctx, w.db, paths, analyze.Options{Engines: specs, RuleSets: w.rs})
	if err != nil || !st.Finished || st.Missing != 0 {
		t.Fatalf("analyze: %+v %v", st, err)
	}
	w.store, err = corpus.OpenStore(paths.Store)
	if err != nil {
		t.Fatal(err)
	}
	return w
}

// app opens data in the TUI over the world's index, store and engines.
func (w *simWorld) app(t *testing.T, name string, data []byte) *recipeHarness {
	t.Helper()
	router, err := adapters.DefaultWith(w.fo, w.rs, w.mo, nil)
	if err != nil {
		t.Fatal(err)
	}
	eng := &Engines{Router: router, Cache: engine.NewResultCache(w.paths.Cache), Lookup: w.db, SamplePath: w.store.Path}
	h := &recipeHarness{t: t}
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := OpenSample(context.Background(), p, Options{Theme: theme.MonoTheme(), Engines: eng})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	h.a = s.App
	h.a.Update(tea.WindowSizeMsg{Width: 160, Height: 48})
	h.ch = make(chan tea.Msg, 4096)
	s.Bus.Attach(chanSender(h.ch))
	h.settle()
	return h
}

// runQueued runs a command and then the index queries it queued, which
// the App hands the runtime at the end of an Update.
func runQueued(a *App, id CommandID, args Args) {
	drain(a, a.Run(id, args))
	_, c := a.Update(struct{}{})
	drain(a, c)
}

// featureWith is the tab's one feature entry whose key starts with
// prefix.
func featureWith(t *testing.T, a *App, prefix string) *evidence.Evidence {
	t.Helper()
	var hit *evidence.Evidence
	for _, e := range a.ev.Kind(evidence.KindFeature) {
		if strings.HasPrefix(e.Key, prefix) {
			if hit != nil {
				t.Fatalf("two features start with %s: %s and %s", prefix, hit.Key, e.Key)
			}
			hit = &e.Evidence
		}
	}
	if hit == nil {
		t.Fatalf("no feature evidence starts with %s", prefix)
	}
	return hit
}

// TestSimilarityDoneWhen:
// each hash is feature Evidence with prevalence
// and a pivot;
// goodware shown. The corpora were ingested and analyzed by the real
// pipeline, so every count below is what the ingest hashes posted.
func TestSimilarityDoneWhen(t *testing.T) {
	w := newSimWorld(t, false)
	ctx := context.Background()
	h := w.app(t, "open.exe", w.open)
	a := h.a
	if !a.Settled() {
		t.Fatal("not settled")
	}

	// --- each hash is feature Evidence with prevalence and a pivot ---
	type want struct {
		prefix    string
		mal, good int
		spanLabel string
	}
	nfam := len(w.drift)
	for _, c := range []want{
		// The open sample's image under two other signatures.
		{"feature:sb.pe.authentihash=", 2, 0, "certificate table"},
		// The icon: every build of the group, the re-signed copies and
		// the goodware look-alike.
		{"feature:sb.pe.icon.dhash=", nfam + 2, 1, "icon ICON/2/1033"},
		// The Go build ID and the Rich header: the group and the copies.
		{"feature:sb.go.build_id=" + simGoID, nfam + 2, 0, "Go build ID"},
		{"feature:sb.pe.rich.hash=", nfam + 2, 0, "Rich header"},
	} {
		e := featureWith(t, a, c.prefix)
		ent, _ := a.ev.Key(e.Key)
		if !ent.Resolved || ent.Prevalence == nil || ent.Prevalence.MalFiles != c.mal || ent.Prevalence.GoodFiles != c.good {
			t.Errorf("%s: prevalence %+v, want %d mal / %d good", e.Key, ent.Prevalence, c.mal, c.good)
		}
		if len(e.Spans) == 0 || e.Spans[0].Label != c.spanLabel {
			t.Errorf("%s: spans %+v, want one labelled %q", e.Key, e.Spans, c.spanLabel)
		}
		// The pivot: the corpus samples sharing the key.
		runQueued(a, "pivot.open", Args{Key: e.Key})
		a.Render()
		r := a.pivotResult(a.sampleTab)
		if r.Err != nil || r.Loading || len(r.Res.Rows) != c.mal+c.good {
			t.Errorf("pivot on %s: %d rows (%v), want %d", e.Key, len(r.Res.Rows), r.Err, c.mal+c.good)
		}
	}
	// The authentihash's pivot is exactly the two re-signed copies, and
	// jump-to lands on the certificate table.
	ah := featureWith(t, a, "feature:sb.pe.authentihash=")
	runQueued(a, "pivot.open", Args{Key: ah.Key})
	var got []evidence.BufferID
	for _, r := range a.pivotResult(a.sampleTab).Res.Rows {
		got = append(got, r.SHA256)
	}
	wantIDs := slices.Clone(w.resigned)
	sortIDs := func(s []evidence.BufferID) {
		slices.SortFunc(s, func(x, y evidence.BufferID) int { return strings.Compare(x.String(), y.String()) })
	}
	sortIDs(got)
	sortIDs(wantIDs)
	if !slices.Equal(got, wantIDs) {
		t.Errorf("authentihash pivot: %v, want the two re-signed copies %v", got, wantIDs)
	}
	le := binary.LittleEndian
	certAt := int64(le.Uint32(w.open[int(le.Uint32(w.open[0x3c:]))+24+112+8*4:]))
	drain(a, a.Run("jump.to", Args{Key: ah.Key}))
	if off := int64(a.hexView.Cursor()); off != certAt {
		t.Errorf("jump-to on the authentihash: cursor %#x, want the certificate table at %#x", off, certAt)
	}

	// Section hashes: the shared section's sha256 is on the group, the
	// copies and the goodware look-alike; the drifting section's TLSH is
	// the open sample's own (and its two copies').
	var sharedSec, driftTLSH *evidence.Evidence
	for _, e := range a.ev.Kind(evidence.KindFeature) {
		for _, s := range e.Spans {
			switch {
			case strings.HasPrefix(e.Key, "feature:sb.pe.sections.sha256=") && s.Label == ".shared":
				sharedSec = &e.Evidence
			case strings.HasPrefix(e.Key, "feature:sb.pe.sections.tlsh=") && s.Label == ".sbdata":
				driftTLSH = &e.Evidence
			}
		}
	}
	if sharedSec == nil || driftTLSH == nil {
		t.Fatalf("no section hash for .shared (%v) or .sbdata (%v)", sharedSec != nil, driftTLSH != nil)
	}
	for _, c := range []struct {
		e         *evidence.Evidence
		mal, good int
	}{{sharedSec, nfam + 2, 1}, {driftTLSH, 2, 0}} {
		p, err := w.db.Prevalence(ctx, []string{c.e.Key})
		if err != nil || p[c.e.Key].MalFiles != c.mal || p[c.e.Key].GoodFiles != c.good {
			t.Errorf("%s: %+v, want %d mal / %d good", c.e.Key, p[c.e.Key], c.mal, c.good)
		}
		if ent, _ := a.ev.Key(c.e.Key); !ent.Resolved || ent.Prevalence == nil || ent.Prevalence.MalFiles != c.mal {
			t.Errorf("%s: the Evidence panel's prevalence is %+v", c.e.Key, ent.Prevalence)
		}
	}

	// The hashes of the other formats, in the index the pipeline filled:
	// one telfhash on both ELF builds, one typelib on both .NET builds
	// and an MVID on each.
	elfM := feats(t, w, w.elf[0])
	for key, n := range map[string]int{
		elfM["feature:sb.elf.telfhash="]:                              2,
		"feature:dotnet.typelib=3F2504E0-4F89-11D3-9A0C-0305E82C3301": 2,
		"feature:sb.dotnet.mvid=efbeadde-0201-0403-0506-0708090a0b0c": 1,
		"feature:sb.dotnet.mvid=efbead11-0201-0403-0506-0708090a0b0c": 1,
	} {
		p, err := w.db.Prevalence(ctx, []string{key})
		if err != nil || p[key].MalFiles != n {
			t.Errorf("%s: %d malware files in the index, want %d (%v)", key, p[key].MalFiles, n, err)
		}
		res, err := w.db.Pivot(ctx, key, index.PivotOptions{})
		if err != nil || len(res.Rows) != n {
			t.Errorf("pivot on %s: %d rows, want %d (%v)", key, len(res.Rows), n, err)
		}
	}
	// ssdeep is off: nothing in the index or the tab has one.
	for _, e := range a.ev.Kind(evidence.KindFeature) {
		if strings.HasPrefix(e.Key, "feature:sb.file.ssdeep=") {
			t.Errorf("ssdeep is off, and the tab has %s", e.Key)
		}
	}

}

// feats is data's feature keys by the prefix before the value, from the
// features engine the world's pipeline ran.
func feats(t *testing.T, w *simWorld, data []byte) map[string]string {
	t.Helper()
	buf := &evidence.Buffer{ID: sha256.Sum256(data), Data: data, Size: int64(len(data))}
	res, err := engine.Run(context.Background(), adapters.NewFeatures(nil, w.fo), nil, buf, engine.Hints{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for _, e := range res.Evidence {
		if i := strings.IndexByte(e.Key, '='); i > 0 {
			out[e.Key[:i+1]] = e.Key
		}
	}
	return out
}
