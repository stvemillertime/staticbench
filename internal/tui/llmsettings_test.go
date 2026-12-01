package tui

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"

	"staticbench/internal/config"
	"staticbench/internal/evidence"
	"staticbench/internal/llm"
	"staticbench/internal/llm/agentcli"
	setview "staticbench/internal/tui/views/settings"
)

// llmSettingsApp is the fixture with a home, ui.toml written there, a
// config.toml of the analyst's, and fake as the agent; cfgs records the
// CLI config each ask was made with.
func llmSettingsApp(t *testing.T, fake llm.Provider) (*App, config.Paths, *[]agentcli.Config, string) {
	t.Helper()
	paths := config.PathsFor(t.TempDir())
	if err := os.MkdirAll(paths.Home, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", paths.Home) // paths drawn as ~/…, the same on every run
	cfgBody := "[llm]\nagent = \"claude\"\nmodel = \"sonnet\"\ntimeout_s = 120\n"
	if err := os.WriteFile(paths.Config, []byte(cfgBody), 0o600); err != nil {
		t.Fatal(err)
	}
	to := 120
	var cfgs []agentcli.Config
	fixtureSettings = &SettingsOptions{Home: paths, UIPath: paths.UIPath(), SweepEvery: -1,
		LLM:   config.LLMConfig{Agent: "claude", Model: "sonnet", TimeoutS: &to},
		Agent: func(c agentcli.Config) (llm.Provider, error) { cfgs = append(cfgs, c); return fake, nil }}
	t.Cleanup(func() { fixtureSettings = nil })
	a := newSampleApp(t, fixtureSample(), 160, 48, nil)
	fixtureSettings = nil
	return a, paths, &cfgs, cfgBody
}

func settingsView(t *testing.T, a *App) *setview.View {
	t.Helper()
	v, ok := a.Panel(PanelCenter).view().(*setview.View)
	if !ok {
		t.Fatalf("the center view is %T, not Settings (status %q)", a.Panel(PanelCenter).view(), a.Status())
	}
	return v
}

func selectSetting(t *testing.T, a *App, act string) *setview.View {
	t.Helper()
	v := settingsView(t, a)
	if !v.Select(act) {
		t.Fatalf("no Settings row %q:\n%s", act, screen(a))
	}
	return v
}

// systemText is a request's system blocks joined.
func systemText(req llm.Request) string {
	var b strings.Builder
	for _, s := range req.System {
		b.WriteString(s.Text)
	}
	return b.String()
}

// TestSettingsLLM: Settings → AGENT sets the model, the
// timeout, the budget and llm_confirm in ui.toml (Enter, a click, q m / q
// t / q b / q y), [reset] goes back to config.toml's, and the next ask is
// run with them; PROMPTS lists each prompt and the fixed core (read
// only); the prompt under the cursor is in a drawer, typed into there and
// saved to prompts/<name>.md; the next ask uses it and misses the replay
// cache entry made with the old text; reset to built-in removes the file
// and the old entry is a replay again. config.toml is never written.
func TestSettingsLLM(t *testing.T) {
	var span evidence.Span
	fake := agentFake(func() (evidence.Span, bool) { return span, false })
	a, paths, cfgs, cfgBody := llmSettingsApp(t, fake)

	// A first ask, with config.toml's values and the built-in prompt.
	pressDrain(a, "2", "Q", "q", "s")
	if n := len(fake.Requests()); n != 1 {
		t.Fatalf("%d requests (status %q)", n, a.Status())
	}
	builtin, _ := llm.BuiltinText(llm.PromptString)
	if !strings.Contains(systemText(fake.Requests()[0]), strings.TrimSpace(builtin)) {
		t.Error("the first ask lacks the built-in string prompt")
	}
	if c := (*cfgs)[len(*cfgs)-1]; c.Model != "sonnet" || c.Timeout != 120*time.Second || c.MaxCostUSD != agentcli.DefaultMaxCost {
		t.Errorf("config.toml's values: %+v", c)
	}

	// Settings → AGENT: the values and where each comes from.
	pressDrain(a, ",")
	settle(a)
	v := selectSetting(t, a, "llm:model")
	v.Scroll(8)
	scr := screen(a)
	for _, want := range []string{"   model   sonnet                        config.toml", "   timeout 2m0s", "$0.50 a turn", "first send of a session       the default"} {
		if !strings.Contains(scr, want) {
			t.Errorf("AGENT lacks %q:\n%s", want, scr)
		}
	}
	// Enter on the model types it; the value is kept in ui.toml.
	pressDrain(a, "enter", "ctrl+u")
	typeText(a, "opus")
	pressDrain(a, "enter")
	ui, _ := readUI(paths.UIPath())
	if ui.LLMModel == nil || *ui.LLMModel != "opus" {
		t.Fatalf("ui.toml model: %v (status %q)", ui.LLMModel, a.Status())
	}
	if !strings.Contains(screen(a), "   model   opus                          ui.toml") {
		t.Errorf("model row:\n%s", screen(a))
	}
	// q t and q b, from anywhere; a bad value changes nothing.
	pressDrain(a, "q", "t", "ctrl+u")
	typeText(a, "soon")
	pressDrain(a, "enter")
	if !strings.Contains(a.Status(), "timeout not changed") {
		t.Errorf("bad timeout: %q", a.Status())
	}
	pressDrain(a, "q", "t", "ctrl+u")
	typeText(a, "90s")
	pressDrain(a, "enter")
	pressDrain(a, "q", "b", "ctrl+u")
	typeText(a, "0.25")
	pressDrain(a, "enter")
	// q y steps llm_confirm: always, then the menu's item to never, then
	// Enter on the row back to first.
	pressDrain(a, "q", "y")
	if ui, _ = readUI(paths.UIPath()); ui.LLMConfirm != "always" || *ui.LLMTimeoutS != 90 || *ui.LLMMaxCostUSD != 0.25 {
		t.Fatalf("ui.toml: confirm %q timeout %v budget %v", ui.LLMConfirm, ui.LLMTimeoutS, ui.LLMMaxCostUSD)
	}
	if _, ok := a.reg.Get("settings.llm"); !ok {
		t.Error("no palette command settings.llm")
	}

	// The next ask is run with them (always: it waits for Send).
	pressDrain(a, "g", "a", "2", "j", "Q")
	if len(fake.Requests()) != 1 {
		t.Fatal("llm_confirm always: sent before Send")
	}
	pressDrain(a, "q", "s")
	if c := (*cfgs)[len(*cfgs)-1]; c.Model != "opus" || c.Timeout != 90*time.Second || c.MaxCostUSD != 0.25 {
		t.Errorf("ui.toml's values not used: %+v", c)
	}

	// A click on [reset] of the model: config.toml's again.
	pressDrain(a, ",")
	settle(a)
	selectSetting(t, a, "llm:model")
	if !clickText(t, a, "[reset]") {
		t.Fatalf("no [reset]:\n%s", screen(a))
	}
	if ui, _ = readUI(paths.UIPath()); ui.LLMModel != nil {
		t.Errorf("reset: ui.toml model %q", *ui.LLMModel)
	}
	selectSetting(t, a, "llm:confirm")
	pressDrain(a, "enter", "enter") // always → never → first
	if ui, _ = readUI(paths.UIPath()); ui.LLMConfirm != "" {
		t.Errorf("confirm back to first: %q", ui.LLMConfirm)
	}
	pressDrain(a, "q", "b", "ctrl+u", "enter") // empty: config.toml's
	if ui, _ = readUI(paths.UIPath()); ui.LLMMaxCostUSD != nil {
		t.Errorf("empty budget kept: %v", *ui.LLMMaxCostUSD)
	}

	// PROMPTS: the fixed core is read only; Enter shows its lines.
	var frames []string
	shot := func() { frames = append(frames, screen(a)) }
	v = selectSetting(t, a, "core")
	pressDrain(a, "enter")
	v.Scroll(12)
	if !strings.Contains(screen(a), "│ ## Data blocks") {
		t.Errorf("the fixed core is not shown:\n%s", screen(a))
	}
	shot()
	pressDrain(a, "q", "o")
	if strings.Contains(screen(a), "│ ## Data blocks") {
		t.Error("q o did not hide the core")
	}

	// The drawer follows the cursor onto a prompt.
	v = selectSetting(t, a, "prompt:string")
	scr = screen(a)
	for _, want := range []string{"PROMPTS", "fixed core   read only", "   string       built-in", "PROMPT string · built-in", "[type]", "after the fixed core (read only, above) and the persona", strings.SplitN(builtin, "\n", 2)[0]} {
		if !strings.Contains(scr, want) {
			t.Errorf("PROMPTS lacks %q:\n%s", want, scr)
		}
	}
	shot()
	if v.DrawerRows() == 0 {
		t.Fatal("no drawer")
	}
	// Enter types in it; a marker line goes at the top; ctrl+s saves.
	pressDrain(a, "enter")
	if a.textEdit == nil || a.textEdit.prompt != "string" {
		t.Fatalf("not typing in the prompt (status %q)", a.Status())
	}
	typeText(a, "TUNED-PROMPT-MARK")
	pressDrain(a, "enter")
	if !strings.Contains(screen(a), "string *") || !strings.Contains(screen(a), "[ctrl+s save]") {
		t.Errorf("typing:\n%s", screen(a))
	}
	shot()
	for _, sz := range goldenSizes {
		a.Update(tea.WindowSizeMsg{Width: sz[0], Height: sz[1]})
		frame := a.Render()
		for i, l := range strings.Split(ansi.Strip(frame), "\n") {
			if lw := ansi.StringWidth(l); lw > sz[0] {
				t.Errorf("prompt drawer %dx%d: line %d is %d wide", sz[0], sz[1], i, lw)
			}
		}
		checkGolden(t, "settings_prompt", sz[0], sz[1], frame)
	}
	a.Update(tea.WindowSizeMsg{Width: 160, Height: 48})
	pressDrain(a, "ctrl+s")
	settle(a)
	file := filepath.Join(paths.Prompts, "string.md")
	b, err := os.ReadFile(file)
	if err != nil || !strings.HasPrefix(string(b), "TUNED-PROMPT-MARK\n") {
		t.Fatalf("prompts/string.md: %q %v (status %q)", b, err, a.Status())
	}
	scr = screen(a)
	for _, want := range []string{"   string       changed", "PROMPT string · changed", "[reset to built-in]", "the next ask uses it"} {
		if !strings.Contains(scr, want) {
			t.Errorf("after save lacks %q:\n%s", want, scr)
		}
	}
	shot()

	// The first ask again: the edited prompt is sent, not a replay.
	before := len(fake.Requests())
	pressDrain(a, "g", "a", "2", "g", "g", "Q")
	if n := len(fake.Requests()); n != before+1 || strings.Contains(a.Status(), "replay") {
		t.Fatalf("edited prompt: %d requests, status %q", n-before, a.Status())
	}
	if !strings.Contains(systemText(fake.Requests()[before]), "TUNED-PROMPT-MARK") {
		t.Error("the next ask did not use the edited prompt")
	}

	// q z resets it: the file is gone, and the first ask is a replay.
	pressDrain(a, ",")
	settle(a)
	selectSetting(t, a, "prompt:string")
	pressDrain(a, "q", "z")
	settle(a)
	if _, err := os.Stat(file); !os.IsNotExist(err) {
		t.Fatalf("reset: %v (status %q)", err, a.Status())
	}
	if !strings.Contains(screen(a), "   string       built-in") {
		t.Errorf("reset row:\n%s", screen(a))
	}
	before = len(fake.Requests())
	pressDrain(a, "g", "a", "2", "g", "g", "Q")
	if n := len(fake.Requests()); n != before || !strings.Contains(a.Status(), "replay cache") {
		t.Errorf("after reset: %d requests, status %q", n-before, a.Status())
	}

	// The mouse: a click on the drawer's text types there; [esc done
	// typing] and [reset to built-in] are buttons.
	pressDrain(a, ",")
	settle(a)
	selectSetting(t, a, "prompt:bytes")
	bytesText, _ := llm.BuiltinText(llm.PromptBytes)
	if !clickText(t, a, strings.SplitN(bytesText, "\n", 2)[0][:12]) || a.textEdit == nil || a.textEdit.prompt != "bytes" {
		t.Fatalf("a click on the text did not type in it:\n%s", screen(a))
	}
	typeText(a, "x")
	if !clickText(t, a, "[esc done typing]") || a.textEdit != nil {
		t.Fatalf("[esc done typing]:\n%s", screen(a))
	}
	if !clickText(t, a, "[reset to built-in]") {
		t.Fatalf("no [reset to built-in] for typed text:\n%s", screen(a))
	}
	settle(a)
	if ed := a.set.eds["bytes"]; ed == nil || ed.Dirty() || strings.TrimSpace(ed.Value()) != strings.TrimSpace(bytesText) {
		t.Errorf("[reset to built-in] left the typed text: dirty %v status %q\n%q", ed.Dirty(), a.Status(), ed.Value())
	}

	if b, _ := os.ReadFile(paths.Config); string(b) != cfgBody {
		t.Errorf("config.toml was written: %q", b)
	}

	// Every word drawn is in the glossary.
	all := strings.Join(frames, "\n")
	for _, term := range []string{"PROMPTS", "prompt", "text", "lines", "used for", "fixed core", "read only", "built-in", "changed", "PROMPT", "[type]", "[ctrl+s save]", "[esc done typing]", "[reset to built-in]", "*"} {
		if !strings.Contains(all, term) {
			t.Errorf("%q is never drawn", term)
		}
	}
	for _, term := range []string{"value", "for the CLI in use", "from", "model", "timeout", "budget", "confirm", "ui.toml", "config.toml", "the default", "[reset]",
		"PROMPTS", "prompt", "text", "lines", "used for", "fixed core", "read only", "built-in", "changed", "PROMPT", "[type]", "[save]", "[ctrl+s save]", "[esc done typing]", "[reset to built-in]", "*", "not saved", "not held by codex", "plugin help"} {
		if glossFor("Settings", term) == "" {
			t.Errorf("Settings: %q has no glossary entry", term)
		}
	}
}

// clickText clicks the first cell of the screen's first s.
func clickText(t *testing.T, a *App, s string) bool {
	t.Helper()
	for y, l := range plain(a) {
		if x := strings.Index(l, s); x >= 0 {
			clickDrain(a, len([]rune(l[:x]))+1, y, tea.MouseLeft)
			settle(a)
			return true
		}
	}
	return false
}
