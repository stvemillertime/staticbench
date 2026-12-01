package tui

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"

	"staticbench/internal/analyze"
	"staticbench/internal/config"
	"staticbench/internal/theme"
	setview "staticbench/internal/tui/views/settings"
)

// TestSettingsRules: the rules are one line for prod
// with its count, [re-index] and when its matches were indexed. A ui.toml
// from before, with other sets scanned and a folder kept elsewhere, is
// read once: the status line and RULES say each is no longer a rule set
// and where to import it from, and the next ui.toml written has none of
// its keys. [re-index] and ctrl+r index the rules in a job; a cancelled
// one says so. Every word on the rows is in the glossary.
func TestSettingsRules(t *testing.T) {
	w, h := 160, 48
	home := t.TempDir()
	if err := os.Chmod(home, 0o700); err != nil { // a home staticbench made
		t.Fatal(err)
	}
	t.Setenv("HOME", home) // the paths drawn are ~/…, the same on every machine
	paths := config.PathsFor(home)
	write := func(p, body string) {
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	rule := func(n string) string { return "rule " + n + " { condition: true }\n" }
	write(filepath.Join(paths.Rulesets, "prod", "a.yar"), rule("P1"))
	write(filepath.Join(paths.Rulesets, "prod", "imported", "b.yar"), rule("P2"))
	write(filepath.Join(paths.Rulesets, "drafts", "d.yar"), rule("D1"))
	write(filepath.Join(paths.Rulesets, "linked", "l.yar"), rule("L1"))
	// A folder of rules ui.toml never named, a folder with no rules, and
	// a set ui.toml names whose folder is gone.
	write(filepath.Join(paths.Rulesets, "stray", "deep", "s.yar"), rule("S1"))
	write(filepath.Join(paths.Rulesets, "notes", "readme.txt"), "not rules\n")
	team := filepath.Join(home, "shared", "sbrules")
	write(filepath.Join(team, "everything.yar"), rule("T1")+rule("T2"))
	write(paths.UIPath(), "theme = \"mono\"\nscan = [\"drafts\", \"sbrules\", \"linked\", \"lost\"]\nnew_rules = [\"linked\"]\n[[rule_folder]]\nname = \"sbrules\"\npath = \""+team+"\"\n")
	ui, err := config.ReadUI(paths.UIPath())
	if err != nil {
		t.Fatal(err)
	}

	up := &fakeUpkeep{}
	a, err := New(Options{WizardView: unfoldedWizard, Theme: theme.MonoTheme(), Now: (&clock{t: time.Date(2026, 11, 17, 14, 5, 0, 0, time.Local)}).now, Settings: SettingsOptions{
		UI: ui, Upkeep: up, UIPath: paths.UIPath(), Home: paths, SweepEvery: -1}})
	if err != nil {
		t.Fatal(err)
	}
	// Said once, at start.
	if st := a.Status(); !strings.Contains(st, "sbrules is no longer a rule set") || !strings.Contains(st, "Settings (RULES) says how to import it") || !strings.Contains(st, "and 3 more") {
		t.Errorf("the start's status: %q", st)
	}
	a.Update(tea.WindowSizeMsg{Width: w, Height: h})
	clickTool(t, a, "⚙")
	settle(a)
	v, ok := a.Panel(PanelCenter).view().(*setview.View)
	if !ok {
		t.Fatalf("the center view is not Settings (status %q)", a.Status())
	}
	var frames []string
	shot := func() { frames = append(frames, strings.Join(plain(a), "\n")) }
	shot()
	lines := plain(a)
	for _, want := range []string{"RULES  in ~/rulesets/prod", "   prod     2 rules in 2 files · [re-index] indexed never",
		"sbrules (~/shared/sbrules) is no longer a rule set: there is one, prod. Import it on the Rules page ([+ import…])",
		"linked (~/rulesets/linked) is no longer a rule set: there is one, prod. Import it on the Rules page ([+ import…])",
		"lost is no longer a rule set, and its folder (~/rulesets/lost) is not there: there is nothing to import",
		"stray (~/rulesets/stray) is a folder of rules, not a rule set: import it on the Rules page ([+ import…])",
		"drafts are no longer scanned on open", "every rule is on the Rules page"} {
		if !hasLine(lines, want) {
			t.Errorf("no %q in:\n%s", want, strings.Join(lines, "\n"))
		}
	}
	for _, gone := range []string{"notes (", "RULE SETS", "scan ☑", "scan ☐", "new rules ☐", "add a rule folder", "[remove]", "extra folder"} {
		if hasLine(lines, gone) {
			t.Errorf("%q is still drawn:\n%s", gone, strings.Join(lines, "\n"))
		}
	}
	// The commands that chose among rule sets are gone.
	for _, id := range []string{"settings.newrules", "settings.rulefolder.remove"} {
		if _, ok := a.reg.Get(CommandID(id)); ok {
			t.Errorf("the command %s is still there", id)
		}
	}

	// [re-index] by a click, then ctrl+r on the line.
	x, y := chipAt(t, a, "   prod", "[re-index]")
	clickDrain(a, x, y, tea.MouseLeft)
	settle(a)
	if up.reindexed != 1 || !strings.Contains(a.Status(), "rules indexed: 9 samples scanned") {
		t.Errorf("[re-index]: %d (%q)", up.reindexed, a.Status())
	}
	if !hasLine(plain(a), "[re-index] indexed 2026-11-17 14:02") || !hasLine(plain(a), "last index: 14:05 · 9 samples scanned") {
		t.Errorf("indexed time:\n%s", strings.Join(plain(a), "\n"))
	}
	if !v.Select("rules") {
		t.Fatal("no rules line")
	}
	if a.thPrev.on || a.tk.Name != "mono" {
		t.Errorf("a theme is previewed: %q", a.tk.Name)
	}
	shot()
	for _, sz := range goldenSizes {
		a.Update(tea.WindowSizeMsg{Width: sz[0], Height: sz[1]})
		v.Select("rules")
		checkSettingsGolden(t, a, sz[0], sz[1])
	}
	a.Update(tea.WindowSizeMsg{Width: w, Height: h})
	v.Select("rules")
	a.set.rsBusy = "3 of 9 samples scanned…" // a re-index in flight (TestReindexIsAJob runs one)
	a.set.ver++
	shot()
	a.set.rsBusy = ""
	// A re-index the jobs tray cancelled leaves what it scanned.
	up.reindexErr = analyze.ErrInterrupted // what a cancelled pass returns
	pressDrain(a, "ctrl+r")
	settle(a)
	if up.reindexed != 2 || !strings.Contains(a.Status(), "re-index cancelled") || !hasLine(plain(a), "last index: 14:05 · cancelled") {
		t.Errorf("a cancelled re-index: %d (%q)\n%s", up.reindexed, a.Status(), strings.Join(plain(a), "\n"))
	}
	shot()

	// The next ui.toml written has none of the old keys.
	a.setTheme("gruvbox")
	settle(a)
	b, err := os.ReadFile(paths.UIPath())
	if err != nil || !strings.Contains(string(b), "gruvbox") {
		t.Fatalf("ui.toml after a change: %v\n%s", err, b)
	}
	for _, k := range []string{"scan", "new_rules", "rule_folder", "sbrules"} {
		if strings.Contains(string(b), k) {
			t.Errorf("ui.toml written still has %s:\n%s", k, b)
		}
	}
	// The folders themselves are never touched.
	for _, p := range []string{filepath.Join(team, "everything.yar"), filepath.Join(paths.Rulesets, "linked", "l.yar")} {
		if _, err := os.Stat(p); err != nil {
			t.Errorf("a rule folder's file: %v", err)
		}
	}

	all := strings.Join(frames, "\n")
	for _, term := range []string{"RULES", "re-index", "indexed", "last index:", "now:", "is no longer a rule set", "is a folder of rules, not a rule set", "drafts are no longer scanned on open"} {
		if !strings.Contains(all, term) {
			t.Errorf("%q is never drawn", term)
		}
		if _, _, ok := lookupTermIn(nil, []string{"Settings"}, []rune(term), 0); !ok {
			t.Errorf("%q has no glossary entry", term)
		}
	}
}

// TestSettingsNoRulesYet: a home with no prod folder says how rules get
// there, and a ui.toml with nothing old says nothing at start.
func TestSettingsNoRulesYet(t *testing.T) {
	home := t.TempDir()
	paths := config.PathsFor(home)
	a, err := New(Options{WizardView: unfoldedWizard, Theme: theme.MonoTheme(), Settings: SettingsOptions{
		Upkeep: &fakeUpkeep{}, UIPath: paths.UIPath(), Home: paths, SweepEvery: -1}})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(a.Status(), "rule set") {
		t.Errorf("the start's status: %q", a.Status())
	}
	a.Update(tea.WindowSizeMsg{Width: 160, Height: 48})
	clickTool(t, a, "⚙")
	settle(a)
	if a.thPrev.on || a.tk.Name != "mono" { // the first row with something to do is a theme's
		t.Errorf("opening Settings previewed a theme: %q (%q)", a.tk.Name, a.Status())
	}
	if lines := plain(a); !hasLine(lines, "no rules yet: publishing a rule from the wizard, or importing some on the Rules page, makes prod") || hasLine(lines, "no longer") {
		t.Errorf("no rules yet:\n%s", strings.Join(lines, "\n"))
	}
}

// checkSettingsGolden checks the frame, with the temporary home's path
// cut to ~ (HOME is it) and the times local.
func checkSettingsGolden(t *testing.T, a *App, w, h int) {
	t.Helper()
	frame := a.Render()
	for i, l := range strings.Split(ansi.Strip(frame), "\n") {
		if lw := ansi.StringWidth(l); lw > w {
			t.Errorf("settings %dx%d: line %d is %d wide", w, h, i, lw)
		}
	}
	checkGolden(t, "settings_rules", w, h, frame)
}
