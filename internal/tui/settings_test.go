package tui

import (
	"context"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"

	"staticbench/internal/analyze"
	"staticbench/internal/config"
	"staticbench/internal/corpus"
	"staticbench/internal/evidence"
	"staticbench/internal/index"
	"staticbench/internal/rulesets"
	"staticbench/internal/theme"
	setview "staticbench/internal/tui/views/settings"
	"staticbench/internal/upkeep"
)

// fakeUpkeep is the Settings screen's backend with nothing behind it.
type fakeUpkeep struct {
	corpora []index.CorpusStat
	swept   []string
	added   []string
	indexed []string
	// reindexed is how many times the rules were indexed; at when a
	// rule set was; reindexErr what the next re-index ends with.
	reindexed  int
	at         map[string]time.Time
	reindexErr error
	// health is what Health answers; healthN how many times it was asked.
	health  *corpus.HealthReport
	healthN int
}

func (f *fakeUpkeep) Corpora(context.Context) ([]index.CorpusStat, error) { return f.corpora, nil }

func (f *fakeUpkeep) AddFolder(_ context.Context, dir string, pol index.Polarity) (string, error) {
	f.added = append(f.added, dir+" as "+string(pol))
	f.corpora = append(f.corpora, index.CorpusStat{Corpus: index.Corpus{Name: "inbox", Polarity: pol, Root: dir}})
	return "inbox", nil
}

func (f *fakeUpkeep) Sweep(_ context.Context, name string, progress func(string)) (upkeep.Swept, error) {
	f.swept = append(f.swept, name)
	progress(name + ": looking for new files…")
	return upkeep.Swept{Corpus: name, New: 2, Analyzed: 2}, nil
}

func (f *fakeUpkeep) Reindex(_ context.Context, progress func(string)) (analyze.Stats, error) {
	f.reindexed++
	progress("3 of 9 samples scanned…")
	if err := f.reindexErr; err != nil {
		f.reindexErr = nil
		return analyze.Stats{}, err
	}
	if f.at == nil {
		f.at = map[string]time.Time{}
	}
	f.at[rulesets.ProdName] = time.Date(2026, 11, 17, 14, 2, 0, 0, time.Local)
	return analyze.Stats{Samples: 9, Analyzed: 9, Finished: true}, nil
}

func (f *fakeUpkeep) RulesetsIndexed(context.Context) (map[string]time.Time, error) {
	return maps.Clone(f.at), nil
}

func (f *fakeUpkeep) Health(context.Context) (corpus.HealthReport, error) {
	f.healthN++
	if f.health == nil {
		return corpus.HealthReport{}, nil
	}
	return *f.health, nil
}

func (f *fakeUpkeep) IndexFile(_ context.Context, path string, _ evidence.BufferID) (bool, error) {
	f.indexed = append(f.indexed, path)
	return true, nil
}

func settle(a *App) {
	for range 6 {
		_, c := a.Update(nil)
		drain(a, c)
	}
}

// TestSettings: with no file open, Settings lists the corpora with their
// folders, counts, sizes and when they were indexed, the rule sets and the
// themes; Enter on a theme puts it on and saves it; Enter on a corpus
// watches it and looks for new files at once; [index now] and ctrl+r walk
// one; "add a folder" takes a path and what its files are; the rules are
// one line for prod, whatever other folders rulesets/ holds; and
// everything is kept in ui.toml.
func TestSettings(t *testing.T) {
	home := t.TempDir()
	paths := config.PathsFor(home)
	for _, d := range []string{"prod/alpha", "drafts/unknown", "community", "_global"} {
		if err := os.MkdirAll(filepath.Join(paths.Rulesets, d), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	rule := func(n string) string { return "rule " + n + " { condition: true }\n" }
	for p, body := range map[string]string{"prod/alpha/a.yar": rule("A1") + rule("A2"), "drafts/d.yar": rule("D1"), "community/c.yar": rule("C1") + rule("C2") + rule("C3")} {
		if err := os.WriteFile(filepath.Join(paths.Rulesets, p), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	up := &fakeUpkeep{corpora: []index.CorpusStat{
		{Corpus: index.Corpus{Name: "goodware", Polarity: index.Good, Root: "/data/goodware"}, Files: 65609, Bytes: 50 << 30, Indexed: time.Date(2026, 11, 12, 9, 10, 0, 0, time.Local)},
		{Corpus: index.Corpus{Name: "malware", Polarity: index.Mal, Root: "/data/malware"}, Files: 312440, Bytes: 201 << 30, Unindexed: 12, Indexed: time.Date(2026, 11, 13, 18, 30, 0, 0, time.Local)},
		{Corpus: index.Corpus{Name: "opened", Polarity: index.Unknown, Root: "/"}, Files: 3, Bytes: 2 << 20},
	}}
	a, err := New(Options{WizardView: unfoldedWizard, Theme: theme.MonoTheme(), Now: (&clock{t: time.Unix(1_000_000, 0)}).now, Settings: SettingsOptions{
		Upkeep: up, UIPath: paths.UIPath(), Home: paths, SweepEvery: -1}})
	if err != nil {
		t.Fatal(err)
	}
	a.Update(tea.WindowSizeMsg{Width: 150, Height: 136})
	if ok, why := a.Can("settings.open", Args{}); !ok {
		t.Fatalf("Settings does not apply with no file: %s", why)
	}
	clickTool(t, a, "⚙")
	settle(a)
	v, ok := a.Panel(PanelCenter).view().(*setview.View)
	if !ok {
		t.Fatalf("the center view is not Settings (status %q)", a.Status())
	}
	lines := plain(a)
	for _, want := range []string{"CORPORA  3 corpora · 378,052 files · 251.0 GB",
		"   name     kind         files     size to index  indexed          watched",
		"   goodware goodware    65,609  50.0 GB        0  2026-11-12 09:10 no",
		"            in /data/goodware",
		"   malware  malware    312,440 201.0 GB       12  2026-11-13 18:30 no",
		"            in /data/malware",
		"   opened   unknown          3   2.0 MB        0  never            —",
		"files you opened that no corpus held",
		"[+ add a folder to watch…]", "RULES  in ",
		"   prod     2 rules in 1 file · [re-index] indexed never",
		"every rule is on the Rules page",
		"THEME", " ● mono", "   gruvbox", "WHERE THINGS ARE", "   index "} {
		if !hasLine(lines, want) {
			t.Errorf("no %q in:\n%s", want, strings.Join(lines, "\n"))
		}
	}
	// One rule set: no other folder has a row, and nothing is chosen.
	if !hasLine(lines, "   community (") || !hasLine(lines, "/rulesets/community) is a folder of rules, not a rule") { // the line is cut at the panel's edge
		t.Errorf("a folder of rules beside prod has no line:\n%s", strings.Join(lines, "\n"))
	}
	for _, gone := range []string{"RULE SETS", "community scan", "   drafts", "scan ☑", "scan ☐", "new rules", "add a rule folder"} {
		if hasLine(lines, gone) {
			t.Errorf("%q is still drawn:\n%s", gone, strings.Join(lines, "\n"))
		}
	}
	// A theme.
	if !v.Select("theme:gruvbox") {
		t.Fatal("no gruvbox row")
	}
	pressDrain(a, "enter")
	if a.tk.Name != "gruvbox" || !hasLine(plain(a), " ● gruvbox") {
		t.Errorf("Enter on gruvbox: theme %q (%q)", a.tk.Name, a.Status())
	}
	if ui, err := readUI(paths.UIPath()); err != nil || ui.Theme != "gruvbox" {
		t.Errorf("ui.toml after the theme: %+v %v", ui, err)
	}
	pressDrain(a, "]", "T")
	if a.tk.Name != "kanagawa" {
		t.Errorf("] T: theme %q", a.tk.Name)
	}
	a.setTheme("mono")
	// Watching a corpus looks for new files at once.
	v.Select("watch:malware")
	pressDrain(a, "enter")
	settle(a)
	if !slices.Equal(up.swept, []string{"malware"}) || !strings.Contains(a.Status(), "malware: 2 new files, 2 indexed") {
		t.Errorf("Enter on malware: swept %v, status %q", up.swept, a.Status())
	}
	if !hasLine(plain(a), "201.0 GB       12  2026-11-13 18:30 yes") || !hasLine(plain(a), "last look:") {
		t.Errorf("the watched corpus:\n%s", strings.Join(plain(a), "\n"))
	}
	// [index now] on another, and ctrl+r on the cursor's.
	x, y := chipAt(t, a, "goodware", "[index now]")
	clickDrain(a, x, y, tea.MouseLeft)
	settle(a)
	v.Select("watch:malware")
	pressDrain(a, "ctrl+r")
	settle(a)
	if !slices.Equal(up.swept, []string{"malware", "goodware", "malware"}) {
		t.Errorf("index now: swept %v", up.swept)
	}
	// Add a folder: a path and what its files are.
	pressDrain(a, "ctrl+a")
	if _, open := a.WizEditOpen(); !open {
		t.Fatalf("ctrl+a did not ask for a folder (%q)", a.Status())
	}
	typeText(a, "/data/new samples mal")
	pressDrain(a, "enter")
	settle(a)
	if !slices.Equal(up.added, []string{"/data/new samples as mal"}) || up.swept[len(up.swept)-1] != "inbox" {
		t.Errorf("add a folder: %v, swept %v (%q)", up.added, up.swept, a.Status())
	}
	// Enter on the rules' line switches nothing and starts nothing.
	if !v.Select("rules") {
		t.Fatal("no rules line")
	}
	pressDrain(a, "enter")
	settle(a)
	if up.reindexed != 0 || !strings.Contains(a.Status(), "ctrl+r (or [re-index]) indexes their matches") {
		t.Errorf("Enter on the rules' line: reindexed %d (%q)", up.reindexed, a.Status())
	}
	ui, err := readUI(paths.UIPath())
	if err != nil || ui.Theme != "mono" || !slices.Equal(ui.Watch, []string{"malware", "inbox"}) {
		t.Errorf("ui.toml: %+v %v", ui, err)
	}
}

// TestIndexOnOpen: a file that is opened is handed to the upkeep to be
// added to the index, once; a rule tab is not.
func TestIndexOnOpen(t *testing.T) {
	a := newEvidenceApp(t, fixtureSample(), 120, 40, nil)
	up := &fakeUpkeep{}
	a.initSettings(SettingsOptions{Upkeep: up, SweepEvery: -1})
	a.path = "/samples/fixture.dll"
	drain(a, a.indexOpened(a.sampleTab))
	if !slices.Equal(up.indexed, []string{"/samples/fixture.dll"}) || !strings.Contains(a.Status(), `added to the corpus "opened" and indexed`) {
		t.Errorf("indexed %v, status %q", up.indexed, a.Status())
	}
	if a.indexOpened(a.sampleTab) != nil {
		t.Error("the same file is indexed twice")
	}
	a.Run("rule.new", Args{})
	if a.indexOpened(a.sampleTab) != nil {
		t.Error("a rule tab is handed to the index")
	}
}

// Theme files: a file in themes/ is a theme on the Settings
// screen, Enter puts it on and ui.toml keeps its name; a file that cannot
// be used is a row that says why and changes nothing; ] T steps over the
// themes that can be used; a file added while the app runs is there the
// next time Settings is opened.
func TestSettingsThemeFiles(t *testing.T) {
	home := t.TempDir()
	paths := config.PathsFor(home)
	if err := os.MkdirAll(paths.Themes, 0o700); err != nil {
		t.Fatal(err)
	}
	write := func(name, text string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(paths.Themes, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("dusk.toml", "about = \"evening\"\n[base]\nbg = \"#101010\"\n")
	write("broken.toml", "[base]\nbg = \"red\"\n")
	a, err := New(Options{WizardView: unfoldedWizard, Theme: theme.MonoTheme(), Now: (&clock{t: time.Unix(1_000_000, 0)}).now, Settings: SettingsOptions{
		UIPath: paths.UIPath(), Home: paths, Themes: theme.List(paths.Themes), SweepEvery: -1}})
	if err != nil {
		t.Fatal(err)
	}
	a.Update(tea.WindowSizeMsg{Width: 150, Height: 50})
	clickTool(t, a, "⚙")
	settle(a)
	v := a.Panel(PanelCenter).view().(*setview.View)
	lines := plain(a)
	for _, want := range []string{"   dusk             file  evening", "   broken           file  base.bg = \"red\", want #rrggbb", "to make a theme of your own, run: staticbench theme export mocha --as mine", "then edit the colors in "} {
		if !hasLine(lines, want) {
			t.Errorf("no %q in:\n%s", want, strings.Join(lines, "\n"))
		}
	}
	if v.Select("theme:broken") {
		t.Error("a theme file that cannot be used has an action")
	}
	if !v.Select("theme:dusk") {
		t.Fatal("no dusk row")
	}
	pressDrain(a, "enter")
	if a.tk.Name != "dusk" || !hasLine(plain(a), " ● dusk") || !strings.Contains(a.Status(), "evening") {
		t.Errorf("Enter on dusk: theme %q (%q)", a.tk.Name, a.Status())
	}
	if ui, err := readUI(paths.UIPath()); err != nil || ui.Theme != "dusk" {
		t.Errorf("ui.toml: %+v %v", ui, err)
	}
	// The step wraps from the last usable theme to the first, past broken.
	pressDrain(a, "]", "T")
	if a.tk.Name != "mocha" {
		t.Errorf("] T from dusk: %q", a.tk.Name)
	}
	pressDrain(a, "[", "T")
	if a.tk.Name != "dusk" {
		t.Errorf("[ T from mocha: %q", a.tk.Name)
	}
	a.setTheme("broken")
	if a.tk.Name != "dusk" || !strings.Contains(a.Status(), "cannot be used") {
		t.Errorf("broken put on: %q (%q)", a.tk.Name, a.Status())
	}
	// A new file is listed when Settings is opened again.
	write("dawn.toml", "")
	clickTool(t, a, "Analysis")
	clickTool(t, a, "⚙")
	settle(a)
	if !hasLine(plain(a), "   dawn             file") {
		t.Errorf("dawn not listed:\n%s", strings.Join(plain(a), "\n"))
	}
}

// TestNoSweepAtOpen: a watched corpus is not walked when a sample opens
// (the real goodware corpus took 14 s of CPU beside the
// open's jobs). The timer is set, and its first tick sweeps.
func TestNoSweepAtOpen(t *testing.T) {
	p := filepath.Join(t.TempDir(), "a.dll")
	if err := os.WriteFile(p, fixtureSample(), 0o600); err != nil {
		t.Fatal(err)
	}
	up := &fakeUpkeep{}
	s, err := OpenSamples(context.Background(), []string{p}, Options{Theme: theme.MonoTheme(), Settings: SettingsOptions{
		Upkeep: up, UI: config.UI{Watch: []string{"goodware"}}, SweepEvery: time.Hour}})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	a := s.App
	if len(a.set.busy) != 0 || len(up.swept) != 0 {
		t.Fatalf("the open swept: busy %v, swept %v", a.set.busy, up.swept)
	}
	if !a.set.ticking {
		t.Fatal("no sweep timer after the open")
	}
	_ = a.applySweepTick()
	if a.set.busy["goodware"] == "" {
		t.Errorf("the timer's tick did not sweep: busy %v", a.set.busy)
	}
}

// TestRVSEC012SettingsSaysHomeIsWide: a home the analyst made before
// staticbench (here 0755) keeps its mode, and Settings says so under its
// title with the command that makes it private; a 0700 home says nothing.
func TestRVSEC012SettingsSaysHomeIsWide(t *testing.T) {
	for _, mode := range []os.FileMode{0o755, 0o700} {
		home := t.TempDir()
		if err := os.Chmod(home, mode); err != nil {
			t.Fatal(err)
		}
		paths := config.PathsFor(home)
		a, err := New(Options{WizardView: unfoldedWizard, Theme: theme.MonoTheme(), Now: (&clock{t: time.Unix(1_000_000, 0)}).now, Settings: SettingsOptions{
			UIPath: paths.UIPath(), Home: paths, SweepEvery: -1}})
		if err != nil {
			t.Fatal(err)
		}
		a.Update(tea.WindowSizeMsg{Width: 200, Height: 50})
		clickTool(t, a, "⚙")
		settle(a)
		frame := strings.Join(plain(a), "\n")
		said := strings.Contains(frame, "is 0755: other users can read your index")
		if said != (mode == 0o755) {
			t.Errorf("home %#o: said %v:\n%s", mode, said, frame)
		}
	}
}
