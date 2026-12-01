package tui

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"

	"staticbench/internal/bus"
	"staticbench/internal/config"
	"staticbench/internal/evidence"
	"staticbench/internal/guard"
	"staticbench/internal/llm"
	"staticbench/internal/llm/agentcli"
	"staticbench/internal/llm/llmtest"
	"staticbench/internal/plugin"
	"staticbench/internal/publish"
	"staticbench/internal/publish/entry"
	"staticbench/internal/ruleprof"
	"staticbench/internal/session"
	"staticbench/internal/termsafe"
	"staticbench/internal/tui/views"
)

// The surfaces that hostileWalk reaches beside the
// views and pages: the Agent page (what goes out and what comes back),
// a view plugin's tab (its grid, its error sentence, its manifest's
// words in the hover box and Explain), prevalence (a goodware OS
// folder's name, in the Inspector and the hover on a count), the rule
// profile (a rule's name, an error, a YARA-X warning in the Library),
// the hover box over the sample's text, and the status line's error
// sentences (a panic, a job's failure, the clipboard tool's).

// hostileSettings are the Settings the walk opens with: a home of its
// own and the fake agent, which echoes the sample's text back.
func hostileSettings(t *testing.T) SettingsOptions {
	t.Helper()
	paths := config.PathsFor(t.TempDir())
	h := hostileText("A")
	fake := &llmtest.Fake{NoTools: true, ProviderName: "claude", ModelName: "default", Func: func(n int, req *llm.Request) llmtest.Reply {
		text := req.Messages[0].Text()
		key := ""
		if i := strings.Index(text, "Subject: "); i >= 0 {
			key = text[i+len("Subject: "):]
			key = key[:max(strings.IndexAny(key, " \n"), 0)]
		}
		a := llm.Answer{Subject: key, Classification: "string_table", Summary: "Summary " + h,
			Hypotheses:    []llm.Hypothesis{{ID: "H1", Claim: "Claim " + h, Confidence: 70}},
			RuleFragments: []string{`$a = "` + strings.ToValidUTF8(h, "") + `"`},
			NextSteps:     []string{"Next " + h}}
		return llmtest.Reply{Text: llmtest.AnswerJSON(a), CostUSD: 0.01}
	}}
	return SettingsOptions{Home: paths, SweepEvery: -1, LLM: config.LLMConfig{Agent: "claude"},
		Agent: func(agentcli.Config) (llm.Provider, error) { return fake, nil }}
}

// hoverSweep rests the mouse on each escape the frame draws (a
// backslash: the sample's hidden characters are drawn as \x1b, \u202e)
// and on each row's first word, and checks the frame with the box open.
func hoverSweep(t *testing.T, a *App, where string, seen map[string]bool, check func(*testing.T, *App, string, map[string]bool)) {
	t.Helper()
	n := 0
	for y, l := range plain(a) {
		rs := []rune(l)
		for x, r := range rs {
			if r != '\\' || n >= 16 {
				continue
			}
			n++
			a.tip = nil
			a.Update(tea.MouseMotionMsg{X: x, Y: y})
			check(t, a, where+" hover", seen)
			break // one a row
		}
	}
	a.tip = nil
}

// hostileGoodOS answers the goodware split with hostile folder names.
type hostileGoodOS struct{ os string }

func (f hostileGoodOS) GoodByOS(context.Context, string) ([]evidence.OSCount, error) {
	return []evidence.OSCount{{OS: f.os, Files: 2}, {OS: "linux", Files: 1}}, nil
}

func (f hostileGoodOS) GoodOSTotals(context.Context) ([]evidence.OSCount, error) {
	return []evidence.OSCount{{OS: f.os, Files: 10}, {OS: "linux", Files: 5}, {OS: "w" + f.os, Files: 3}}, nil
}

func hostileSurfaces(t *testing.T, a *App, ch chan tea.Msg, seen map[string]bool, check func(*testing.T, *App, string, map[string]bool)) {
	t.Helper()
	h := hostileText("S")
	st := a.Evidence()

	// Hovers over the sample's text, in every view.
	for i := 0; i < a.Panel(PanelCenter).Base; i++ {
		a.Run("view.select", Args{Panel: PanelCenter, View: i + 1})
		hoverSweep(t, a, a.Panel(PanelCenter).view().Name(), seen, check)
	}
	a.Run("view.select", Args{Panel: PanelCenter, View: 1})

	// Error sentences in the status line.
	for _, m := range []tea.Msg{
		guard.PanicMsg{Err: &guard.PanicError{Name: "carve " + h, Value: h, Site: "x.go:1"}},
		bus.JobDone{Name: "job " + h, Err: errors.New("broken " + h)},
		bus.JobDone{Name: "engine plugin.x", Err: errors.New("plugin x: " + h)},
		clipErrMsg{err: "pbcopy: " + h},
		bus.PrevalenceBatch{Err: errors.New("index " + h)},
	} {
		a.Update(m)
		check(t, a, fmt.Sprintf("status after %T", m), seen)
	}

	// Prevalence: a hostile key with goodware files, its split by a
	// goodware folder with a hostile name.
	var key string
	for _, e := range st.All() {
		if session.Indexed(e.Kind) && strings.ContainsFunc(e.Value, badRune) {
			key = e.Key
			break
		}
	}
	if key != "" {
		a.Update(bus.PrevalenceBatch{Keys: []string{key}, Results: map[string]evidence.Prevalence{key: {MalFiles: 4, GoodFiles: 3}}})
		if a.eng == nil {
			a.eng = &engineRuntime{ctx: context.Background()}
		}
		f := hostileGoodOS{os: "os" + h}
		a.eng.goodOS = f
		a.jumpEvidence(key)
		a.Update(tea.WindowSizeMsg{Width: 200, Height: 60})
		for k, s := range a.gos.keys {
			if !s.done {
				split, err := f.GoodByOS(context.Background(), k)
				a.Update(goodOSMsg{Key: k, Gen: s.gen, Split: split, Err: err})
			}
		}
		if a.gos.totAsked && !a.gos.totDone {
			tot, err := f.GoodOSTotals(context.Background())
			a.Update(goodOSTotalsMsg{Gen: a.gos.totGen, Tot: tot, Err: err})
		}
		if !hasLine(plain(a), "GOODWARE BY FOLDER") {
			t.Fatalf("the Inspector has no goodware split:\n%s", screen(a))
		}
		check(t, a, "prevalence", seen)
		hoverSweep(t, a, "prevalence", seen, check)
		for y, l := range plain(a) {
			if x := strings.Index(l, " 3g"); x >= 0 {
				a.tip = nil
				a.Update(tea.MouseMotionMsg{X: len([]rune(l[:x])) + 1, Y: y})
				check(t, a, "hover on a goodware count", seen)
				break
			}
		}
		a.tip = nil
	}

	// The Agent page: a string asked about (a hostile one, when Strings
	// has one: most are cut at the controls), the packet that goes out
	// shown, then the answer, which echoes the sample's text.
	a.Run("view.select", Args{Panel: PanelCenter, View: 2}) // Strings
	for range 400 {
		ik, ok := a.Panel(PanelCenter).view().(interface{ InspectKey() (string, bool) })
		if !ok {
			break
		}
		if k, ok := ik.InspectKey(); ok {
			if e, ok := a.ev.Key(k); ok && strings.ContainsFunc(e.Value, termsafe.Hidden) {
				break
			}
		}
		press(a, "j")
	}
	if ik, ok := a.Panel(PanelCenter).view().(interface{ InspectKey() (string, bool) }); ok {
		if k, ok := ik.InspectKey(); !ok || !strings.HasPrefix(k, "string:") {
			press(a, "g", "g")
		}
	}
	pressDrain(a, "Q")
	if !strings.Contains(screen(a), "READY TO SEND") {
		t.Fatalf("Q did not open the confirm card (status %q)", a.Status())
	}
	check(t, a, "Agent confirm", seen)
	hoverSweep(t, a, "Agent confirm", seen, check)
	pressDrain(a, "q", "s")
	pump(t, a, ch, func() bool { return strings.Contains(screen(a), "TURN 1") && strings.Contains(screen(a), "Claim ") })
	check(t, a, "Agent answer", seen)
	hoverSweep(t, a, "Agent answer", seen, check)
	press(a, "g", "a")

	// The rule profile, in the Library: a hostile rule's name and error,
	// and its YARA-X warning.
	pub := &fakePublisher{fp: &fakeProber{}, entries: []publish.Entry{{Rule: "SB_Hostile", File: "x/SB_Hostile.yar", Version: "1", Key: "yara:prod/SB_Hostile",
		Description: "d" + h, State: publish.StateFail, StateWhy: "why " + h,
		Profile:      &entry.Profile{Own: 3e6, Files: 10, Warnings: []string{"slow_pattern: " + h}},
		ProfileStale: "stale " + h}}}
	a.publisher = pub
	press(a, "L")
	a.lib.loaded = false
	a.loadLibrary()
	drain(a, nil)
	check(t, a, "Library", seen)
	if v := a.LibraryView(); v != nil {
		v.SelectRule("SB_Hostile")
	}
	check(t, a, "Library rule", seen)
	hoverSweep(t, a, "Library", seen, check)
	for _, done := range []ruleprof.Done{
		{ID: 7, Err: errors.New("profile " + h)},
		{ID: 7, Report: &ruleprof.Report{Rules: []ruleprof.RuleProfile{{Rule: "R" + h, Own: 2e6}, {Rule: "Q" + h, Err: "e" + h}}}},
	} {
		a.lib.prof = &libProf{id: 7, cancel: func() {}, release: func() {}, line: "profiling " + h}
		check(t, a, "profiling", seen)
		a.libProfMsg(done)
		check(t, a, "profile done", seen)
	}
	press(a, "g", "a")

	// A view plugin's tab: a manifest whose words hold C1 and bidi
	// controls (Parse refuses only C0 and DEL there), a grid with the
	// controls in its cells (CheckGrid cleans them), and an error
	// sentence that holds them.
	u := strings.NewReplacer("\u009b", `\u009b`, "\u009d", `\u009d`, "\u009c", `\u009c`, "\u202e", `\u202e`, "\u202c", `\u202c`, "\u200f", `\u200f`)
	c1 := u.Replace("\u009b2J\u202eexe.txt\u202c\u200f")
	m, err := plugin.Parse("hostile-view", []byte(`name = "hostile-view"
version = "0.1.0"
api = "`+plugin.API+`"
kind = "view"
runtime = "exec"
entry = "run"
about = "About `+c1+`"
[view]
title = "Hv`+u.Replace("\u202e")+`"
[[glossary]]
term = "WORD"
text = "Text `+c1+`"
`))
	if err != nil {
		t.Fatalf("the hostile manifest: %v", err)
	}
	a.usePluginViews([]*plugin.Manifest{m})
	pst := a.pvs["hostile-view"]
	if pst == nil {
		t.Fatal("no tab for the view plugin")
	}
	g := &plugin.Grid{Rows: [][]plugin.Cell{{{Text: "WORD "}, {Text: h, Role: "string"}}, {{Text: "\u009b2J\u202e" + h}}}}
	if err := plugin.CheckGrid(g, a.buf.ID, a.buf.Size); err != nil {
		t.Fatal(err)
	}
	p := a.Panel(PanelCenter)
	i := slices.Index(p.shown(), slices.Index(p.Views, views.View(pst.view)))
	a.Run("view.select", Args{Panel: PanelCenter, View: i + 1})
	if p.view() != views.View(pst.view) {
		t.Fatalf("the plugin's tab is not shown: %s", p.view().Name())
	}
	a.Update(pluginGridMsg{st: pst, grid: g})
	check(t, a, "plugin view", seen)
	hoverSweep(t, a, "plugin view", seen, check)
	for y, l := range plain(a) {
		if x := strings.Index(l, "WORD"); x >= 0 {
			a.tip = nil
			a.Update(tea.MouseMotionMsg{X: len([]rune(l[:x])), Y: y})
			check(t, a, "hover on a plugin's word", seen)
			break
		}
	}
	a.tip = nil
	press(a, "f1")
	check(t, a, "plugin view Explain", seen)
	press(a, "esc")
	a.Update(pluginGridMsg{st: pst, err: errors.New("plugin hostile-view: " + h)})
	check(t, a, "plugin view error", seen)
	a.usePluginViews(nil)
	a.Run("view.select", Args{Panel: PanelCenter, View: 1})
}
