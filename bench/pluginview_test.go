package bench

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"

	"staticbench/internal/config"
	"staticbench/internal/plugin"
	"staticbench/internal/plugin/plugintest"
	"staticbench/internal/plugin/viewhost"
	"staticbench/internal/tui"
)

// pluginViewRows is the grid the slow plugin draws: more rows than any
// screen has, so the view's "only the rows that fit" is what is measured.
const pluginViewRows = 4000

// pluginViewApp is a 2 MB PE open at 160×48 with a view plugin's tab
// showing. The plugin is slow on purpose: every view.render and every
// view.event takes 50 ms, three keystroke budgets, before it answers,
// and its grid has 4,000 rows. The commands the App returns run on goroutines
// of their own, as the program runs them, and their messages wait in the
// returned channel for pump.
type pluginViewApp struct {
	s    *tui.Session
	msgs chan tea.Msg
	// busy counts the keystrokes made while the plugin was being asked.
	busy int
}

func (p *pluginViewApp) Send(m tea.Msg) { p.msgs <- m }

func (p *pluginViewApp) start(cmd tea.Cmd) {
	if cmd == nil {
		return
	}
	go func() {
		switch m := cmd().(type) {
		case nil:
		case tea.BatchMsg:
			for _, c := range m {
				p.start(c)
			}
		default:
			p.msgs <- m
		}
	}()
}

func (p *pluginViewApp) update(m tea.Msg) {
	_, cmd := p.s.App.Update(m)
	p.start(cmd)
}

// pump applies the messages that are waiting, without waiting for more.
func (p *pluginViewApp) pump() {
	for {
		select {
		case m := <-p.msgs:
			p.update(m)
		default:
			return
		}
	}
}

func (p *pluginViewApp) until(tb testing.TB, what string, cond func() bool) {
	tb.Helper()
	deadline := time.After(time.Minute)
	for !cond() {
		select {
		case m := <-p.msgs:
			p.update(m)
		case <-deadline:
			tb.Fatalf("waited a minute for %s (status %q)", what, p.s.App.Status())
		}
	}
}

func openPluginView(tb testing.TB) *pluginViewApp {
	tb.Helper()
	tb.Setenv(config.EnvHome, tb.TempDir())
	paths, err := config.Load()
	if err != nil {
		tb.Fatal(err)
	}
	if err := paths.Ensure(); err != nil {
		tb.Fatal(err)
	}
	dir := plugintest.Install(tb, paths.Plugins, "slow", "ok", plugintest.Manifest("slow", "view", "[view]", `title = "Slow"`))
	for file, text := range map[string]string{"rows": "4000", "slow": "50"} {
		if err := os.WriteFile(filepath.Join(dir, file), []byte(text), 0o600); err != nil {
			tb.Fatal(err)
		}
	}
	vh := viewhost.New(viewhost.Options{})
	tb.Cleanup(vh.Close)
	s, err := tui.OpenSamples(context.Background(), []string{pePath(tb)}, tui.Options{Settings: tui.SettingsOptions{
		Home: paths, UI: config.UI{Plugins: []string{"slow"}}, Plugins: plugin.List(paths.Plugins), SweepEvery: -1, Views: vh}})
	if err != nil {
		tb.Fatal(err)
	}
	tb.Cleanup(func() { _ = s.Close() })
	p := &pluginViewApp{s: s, msgs: make(chan tea.Msg, 4096)}
	s.Bus.Attach(p)
	p.update(tea.WindowSizeMsg{Width: 160, Height: 48})
	p.until(tb, "the open to settle", s.App.Settled)
	p.start(s.App.Run("plugin.view", tui.Args{Name: "slow"}))
	p.update(nil)
	p.until(tb, "the plugin's rows", func() bool {
		v, ok := s.App.PluginView("slow")
		return ok && v.Rows() == pluginViewRows+3 && s.App.PluginViewIdle("slow")
	})
	if frame := s.App.Render(); !strings.Contains(frame, "0x0000") || !strings.Contains(frame, "4003 rows") {
		tb.Fatalf("the plugin's view is not drawn:\n%s", frame)
	}
	return p
}

var (
	keyBigH  = key('H', "H", 0)
	keyBigG  = key('G', "G", 0)
	keyEnter = key(tea.KeyEnter, "", 0)
	keyRight = key('l', "l", 0)
)

// pluginViewKeys is what the analyst types in the plugin's view while the
// plugin is busy: every 40th step asks the plugin to draw again (g H),
// every 160th activates a region it must answer (Enter on [more]), each
// of which it takes 50 ms over, and the steps between move the cursor
// and page through the 4,000 rows.
func pluginViewKeys(i int) []tea.KeyPressMsg {
	switch {
	case i%160 == 20: // the third row has the regions; [more] is its third
		return []tea.KeyPressMsg{keyG, keyG, keyDown, keyDown, keyRight, keyRight, keyEnter}
	case i%40 == 0:
		return []tea.KeyPressMsg{keyG, keyBigH}
	}
	switch i % 8 {
	case 1, 2, 3:
		return []tea.KeyPressMsg{keyPgDown}
	case 4:
		return []tea.KeyPressMsg{keyBigG}
	case 5:
		return []tea.KeyPressMsg{key('k', "k", 0)}
	}
	return []tea.KeyPressMsg{keyDown}
}

// pluginViewKeystroke is the 16 ms path in a plugin's view: the messages
// that are waiting (a grid of 4,000 rows among them, now and then), the
// key, and the frame.
func (p *pluginViewApp) keystroke(i int) {
	p.pump()
	if p.s.App.PluginViewAsking("slow") {
		p.busy++
	}
	for _, k := range pluginViewKeys(i) {
		p.update(k)
	}
	_ = p.s.App.View()
}

func BenchmarkKeystrokePluginView(b *testing.B) {
	p := openPluginView(b)
	b.ReportAllocs()
	i := 0
	for b.Loop() {
		p.keystroke(i)
		i++
	}
}

// TestBudgetPluginViewKeystrokes holds the keystroke budget in a view
// plugin's tab: the view draws
// the last grid it holds and the plugin is asked in jobs, so a plugin
// that takes 50 ms over every answer does not move the 16 ms. The test
// fails if the plugin was not in fact being asked while the keys were
// typed.
func TestBudgetPluginViewKeystrokes(t *testing.T) {
	budgetTest(t)
	p := openPluginView(t)
	before := p.s.App.PluginViewGrids("slow")
	// Keys come 2 ms apart (outside the clock): faster than anyone types,
	// and slow enough that the plugin, re-asked every 40 keys, answers
	// between asks. With no pause the keys (0.3 ms each)
	// outran every answer, and no grid was applied.
	i := 0
	ds := make([]time.Duration, 0, 2000)
	for range 2000 {
		start := time.Now()
		p.keystroke(i)
		ds = append(ds, time.Since(start))
		i++
		time.Sleep(2 * time.Millisecond)
	}
	assertBudget(t, "PluginViewKeystrokes", percentile95(ds), keystrokeBudget)
	grids := p.s.App.PluginViewGrids("slow") - before
	t.Logf("%d of %d keystrokes were made while the plugin was being asked; %d of its grids of %d rows were applied between keys", p.busy, i, grids, pluginViewRows+3)
	if p.busy < i/20 || grids < 5 {
		t.Errorf("the plugin was hardly asked while the keys were typed (%d of %d keystrokes, %d grids): the test measured nothing", p.busy, i, grids)
	}
}
