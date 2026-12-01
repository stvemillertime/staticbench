package tui

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"

	"staticbench/internal/buffer"
	"staticbench/internal/bus"
	"staticbench/internal/engine"
	"staticbench/internal/engine/adapters"
	"staticbench/internal/engine/yarax"
	"staticbench/internal/evidence"
	"staticbench/internal/index"
	"staticbench/internal/session"
	"staticbench/internal/theme"
	"staticbench/testdata/gen"
)

// testEngines builds the real M1 engine pool in a temporary home whose prod
// set holds rules. YARA-X module output comes from yr dump when yr is on
// PATH, else the features adapter runs the native parsers alone.
func testEngines(t *testing.T, rules string) *Engines {
	t.Helper()
	return testEnginesWith(t, rules, nil)
}

// testEnginesWith is testEngines with fl (a FLOSS adapter on the fake
// floss) in the strings slot; nil routes every buffer to strx.
func testEnginesWith(t *testing.T, rules string, fl *adapters.FLOSS) *Engines {
	t.Helper()
	empty := filepath.Join(t.TempDir(), "gitconfig")
	if err := os.WriteFile(empty, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GIT_CONFIG_GLOBAL", empty)
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	home := t.TempDir()
	if err := os.MkdirAll(filepath.Join(home, "rulesets", "prod"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, "rulesets", "prod", "t.yar"), []byte(rules), 0o600); err != nil {
		t.Fatal(err)
	}
	rs := engine.NewRuleSets(filepath.Join(home, "rulesets"), filepath.Join(home, "cache", "rules"), 0, 0)
	t.Cleanup(rs.Close)
	var mo yarax.ModuleOutput
	if _, err := exec.LookPath("yr"); err == nil {
		d, err := yarax.NewDump("")
		if err != nil {
			t.Fatal(err)
		}
		mo = d
	}
	r, err := adapters.Default(rs, mo, fl)
	if err != nil {
		t.Fatal(err)
	}
	db, err := index.Open(context.Background(), filepath.Join(home, "index.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return &Engines{Router: r, Cache: engine.NewResultCache(filepath.Join(home, "cache")), Lookup: db}
}

// pump delivers bus messages to the App until done reports true.
func pump(t *testing.T, a *App, ch <-chan tea.Msg, done func() bool) {
	t.Helper()
	deadline := time.After(20 * time.Second)
	for !done() {
		select {
		case m := <-ch:
			a.Update(m)
		case <-deadline:
			t.Fatal("engines did not finish")
		}
	}
}

// TestOpenSampleEngines drives the real open path with engines: the
// sample's group runs YARA-X and features, the store fills from
// EvidenceBatch messages, prevalence lands from the resolver, capa shows
// "not enabled", and a reopen replays from the result cache.
func TestOpenSampleEngines(t *testing.T) {
	eng := testEngines(t, `rule SB_Fixture { strings: $a = "GetProcAddress" condition: is_pe and $a }`)
	data := fixtureSample()
	p := filepath.Join(t.TempDir(), "s.dll")
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, reopen := range []bool{false, true} {
		s, err := OpenSample(context.Background(), p, Options{Theme: theme.MonoTheme(), Engines: eng})
		if err != nil {
			t.Fatal(err)
		}
		ch := make(chan tea.Msg, 1024)
		s.Bus.Attach(chanSender(ch))
		st := s.App.Evidence()
		if st == nil || st.Buffer() != s.Buffer.ID {
			t.Fatal("no evidence store for the open sample")
		}
		pump(t, s.App, ch, func() bool {
			for _, slot := range []string{adapters.SlotYara, adapters.SlotFeatures, adapters.SlotCapa} {
				if es, ok := st.Status(slot); !ok || !es.Done {
					return false
				}
			}
			return resolvedAll(st)
		})
		y, ok := st.Key("yara:prod/SB_Fixture")
		if !ok || len(y.Children) != 1 || len(y.Children[0].Spans) == 0 {
			t.Fatalf("yara evidence = %+v", y)
		}
		if hits := st.At(y.Children[0].Spans[0].Offset); len(hits) == 0 {
			t.Error("pattern span not in the offset index")
		}
		if m, ok := st.Key("feature:pe.machine=MACHINE_AMD64"); !ok || len(m.Spans) == 0 {
			t.Errorf("pe.machine = %+v", m)
		}
		if len(st.Kind(evidence.KindRegion)) == 0 {
			t.Error("no regions")
		}
		capa, _ := st.Status(adapters.SlotCapa)
		if len(capa.Gaps) != 1 || capa.Gaps[0].String() != "capa: not enabled" {
			t.Errorf("capa status = %+v", capa)
		}
		for _, slot := range []string{adapters.SlotYara, adapters.SlotFeatures} {
			es, _ := st.Status(slot)
			if es.Err != nil || es.Cached != reopen {
				t.Errorf("reopen %v: %s status = %+v", reopen, slot, es)
			}
		}
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

func resolvedAll(st *session.Store) bool {
	for _, k := range []evidence.Kind{evidence.KindYaraRule, evidence.KindFeature} {
		for _, e := range st.Kind(k) {
			if !e.Resolved {
				return false
			}
		}
	}
	return true
}

// TestAnalyzeSwitchCancels: starting a new analysis cancels the previous
// sample's group, and a provisional sample waits for its sha256.
func TestAnalyzeSwitchCancels(t *testing.T) {
	eng := testEngines(t, `rule SB_X { condition: false }`)
	data := fixtureSample()
	buf, closeBuf := memBuffer(data)
	defer closeBuf()
	a, err := New(Options{WizardView: unfoldedWizard, Theme: theme.MonoTheme(), Buffer: buf, Provisional: true})
	if err != nil {
		t.Fatal(err)
	}
	b := bus.New(context.Background())
	a.eng = startEngines(context.Background(), eng, b, nil)
	defer func() { b.Close(); a.eng.stop(a.samples) }()
	a.analyze(a.sampleTab)
	if a.Evidence() != nil {
		t.Fatal("provisional sample analyzed before its sha256")
	}
	id := buf.ID
	a.Update(bus.DigestsMsg{DigestResult: buffer.DigestResult{ID: id, Digests: buffer.Digests{SHA256: id}}})
	first := a.group
	if first == nil || a.Evidence() == nil {
		t.Fatal("digests did not start the analysis")
	}
	a.analyze(a.sampleTab)
	if first.Context().Err() == nil {
		t.Error("previous group not cancelled on switch")
	}
	if a.group == first {
		t.Error("no new group")
	}
}

// TestOpenDefersEngines: on open only the strings slot starts; the active
// tab's first strings batch publishes firstPaintMsg, which arrives after
// the Update (and so the frame) that applied them, and only then do
// YARA-X, features and capa start, in every tab, followed by the
// whenPainted queue in order. Work queued after the paint runs at once.
func TestOpenDefersEngines(t *testing.T) {
	eng := testEngines(t, `rule SB_Fixture { strings: $a = "GetProcAddress" condition: is_pe and $a }`)
	dir := t.TempDir()
	var paths []string
	for i, data := range [][]byte{fixtureSample(), gen.PE(gen.PE32, gen.Seed(9))} {
		p := filepath.Join(dir, fmt.Sprintf("s%d.exe", i))
		if err := os.WriteFile(p, data, 0o600); err != nil {
			t.Fatal(err)
		}
		paths = append(paths, p)
	}
	s, err := OpenSamples(context.Background(), paths, Options{Theme: theme.MonoTheme(), Engines: eng})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	a := s.App
	var order []string
	a.whenPainted(func() { order = append(order, "first") })
	a.whenPainted(func() { order = append(order, "second") })
	ch := make(chan tea.Msg, 1024)
	s.Bus.Attach(chanSender(ch))
	a.Update(tea.WindowSizeMsg{Width: 98, Height: 22})
	var paintAt, deferredAt []int // message indexes
	n := 0
	deadline := time.After(20 * time.Second)
	for !a.Settled() {
		select {
		case m := <-ch:
			switch m := m.(type) {
			case firstPaintMsg:
				if es, ok := a.Evidence().Status(adapters.SlotStrings); !ok {
					t.Errorf("firstPaintMsg before the active tab's strings (status %+v)", es)
				}
				if h, sr := a.DrawnRows(); h == 0 || sr == 0 {
					t.Errorf("firstPaintMsg before a frame with hex and strings (%d, %d rows)", h, sr)
				}
				paintAt = append(paintAt, n)
			case bus.EvidenceBatch:
				if m.Engine != adapters.SlotStrings {
					if !a.painted {
						t.Errorf("%s batch before the first paint", m.Engine)
					}
					deferredAt = append(deferredAt, n)
				}
			}
			a.Update(m)
			_ = a.View()
			n++
		case <-deadline:
			t.Fatal("the open did not settle")
		}
	}
	if len(paintAt) != 1 {
		t.Fatalf("firstPaintMsg %d times", len(paintAt))
	}
	if len(deferredAt) == 0 || deferredAt[0] < paintAt[0] {
		t.Errorf("deferred slots at %v, first paint at %v", deferredAt, paintAt)
	}
	for _, tab := range a.allTabs() {
		for _, slot := range []string{adapters.SlotYara, adapters.SlotFeatures, adapters.SlotCapa, adapters.SlotStrings} {
			if es, ok := tab.ev.Status(slot); !ok || !es.Done {
				t.Errorf("tab %s: slot %s not done (%+v)", tab.path, slot, es)
			}
		}
	}
	if _, ok := a.Evidence().Key("yara:prod/SB_Fixture"); !ok {
		t.Error("no YARA-X match after the deferred start")
	}
	if !slices.Equal(order, []string{"first", "second"}) {
		t.Errorf("whenPainted ran %v", order)
	}
	a.whenPainted(func() { order = append(order, "late") })
	if len(order) != 3 {
		t.Error("whenPainted after the paint did not run at once")
	}
}

// TestProvisionalAsksFirstPaint: an active provisional sample (hashed in
// the background) paints its hex view first, so it does not hold the
// other tabs' engines back until its sha256 lands.
func TestProvisionalAsksFirstPaint(t *testing.T) {
	eng := testEngines(t, `rule SB_X { condition: false }`)
	buf, closeBuf := memBuffer(fixtureSample())
	defer closeBuf()
	a, err := New(Options{WizardView: unfoldedWizard, Theme: theme.MonoTheme(), Buffer: buf, Provisional: true})
	if err != nil {
		t.Fatal(err)
	}
	b := bus.New(context.Background())
	ch := make(chan tea.Msg, 16)
	b.Attach(chanSender(ch))
	a.eng, a.bus = startEngines(context.Background(), eng, b, nil), b
	defer func() { b.Close(); a.eng.stop(a.samples) }()
	a.analyze(a.sampleTab)
	if !a.paintAsked {
		t.Fatal("a provisional active tab did not ask for the first paint")
	}
	select {
	case m := <-ch:
		if _, ok := m.(firstPaintMsg); !ok {
			t.Fatalf("got %T, want firstPaintMsg", m)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no firstPaintMsg")
	}
}
