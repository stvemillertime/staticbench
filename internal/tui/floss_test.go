package tui

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"

	"staticbench/internal/config"
	"staticbench/internal/engine/adapters"
	"staticbench/internal/engine/adapters/flosstest"
	"staticbench/internal/evidence"
	"staticbench/internal/runlog"
	"staticbench/internal/theme"
	"staticbench/internal/triage"
	setview "staticbench/internal/tui/views/settings"
)

// TestFLOSSInstallRunsAndReruns: the FLOSS install has a slot of its own
// and runs on open, after strx (a string both found has strx as its
// first source), its stack string arrives and there is no chip; a change
// in Settings marks the run stale, and Run FLOSS runs the install again,
// with the stack strings applied again after it.
func TestFLOSSInstallRunsAndReruns(t *testing.T) {
	flosstest.Canned(t, `{"analysis": {"enable_decoded_strings": true, "enable_stack_strings": true, "enable_static_strings": true, "enable_tight_strings": true}, "metadata": {"imagebase": 0, "language": "", "version": "3.2.0"}, "strings": {"decoded_strings": [], "language_strings": [], "stack_strings": [{"encoding": "ASCII", "function": 1, "program_counter": 2, "string": "tui-run-floss"}], "static_strings": [], "tight_strings": []}}`)
	fl := adapters.NewFLOSS(adapters.FLOSSOptions{Binary: flosstest.Binary(t)})
	eng := testEnginesWith(t, `rule SB_Fixture { condition: is_pe }`, fl)
	p := filepath.Join(t.TempDir(), "s.dll")
	if err := os.WriteFile(p, fixtureSample(), 0o600); err != nil {
		t.Fatal(err)
	}
	var set []config.UIFLOSS
	s, err := OpenSample(context.Background(), p, Options{Theme: theme.MonoTheme(), Engines: eng,
		Settings: SettingsOptions{SetFLOSS: func(u config.UIFLOSS) { set = append(set, u) }}})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ch := make(chan tea.Msg, 1024)
	s.Bus.Attach(chanSender(ch))
	a := s.App
	slot := adapters.FLOSSSlot("floss")
	stack := evidence.StringValueKey(evidence.EncASCII, "tui-run-floss").String()
	flossDone := func() bool {
		es, ok := a.Evidence().Status(slot)
		// The job is out of the table too: a rerun beside it is refused.
		return ok && es.Done && a.stringsSettled(a.sampleTab) && a.det.stackApplied == a.Evidence() && !a.flossRunning(a.sampleTab)
	}
	pump(t, a, ch, flossDone)
	es, _ := a.Evidence().Status(adapters.SlotStrings)
	if es.Impl != "strx" || len(es.Gaps) != 0 || es.Err != nil {
		t.Fatalf("the strings slot on open: %+v", es)
	}
	if es, _ = a.Evidence().Status(slot); es.Impl != "floss" || es.Err != nil || len(es.Gaps) != 0 {
		t.Fatalf("the install's slot on open: %+v", es)
	}
	e, ok := a.Evidence().Key(stack)
	if !ok || e.Source != "floss" {
		t.Fatalf("FLOSS's stack string: %+v %v", e, ok)
	}
	// Every string strx sent is strx's first: FLOSS started after it.
	n := 0
	for _, e := range a.Evidence().StringEntries() {
		if slices.Contains(e.Slots, adapters.SlotStrings) {
			n++
			if e.Source != "strx" || e.Slots[0] != adapters.SlotStrings {
				t.Fatalf("%q: source %q slots %v", e.Value, e.Source, e.Slots)
			}
		}
	}
	if n == 0 {
		t.Fatal("no string of strx's")
	}
	if c := a.flossChip(a.sampleTab); c != "" {
		t.Errorf("chip %q", c)
	}
	if ok, why := a.Can("strings.floss", Args{}); !ok {
		t.Fatalf("strings.floss: %s", why)
	}

	// Settings changes FLOSS: the pool is told, the run is stale.
	a.switchFLOSS("")
	if len(set) != 1 || !set[0].PathOff {
		t.Fatalf("SetFLOSS got %+v", set)
	}
	if c := a.flossChip(a.sampleTab); c != "FLOSS changed · rerun" {
		t.Errorf("stale chip %q", c)
	}
	a.Update(tea.WindowSizeMsg{Width: 160, Height: 40})
	press(a, "2") // the Strings view
	if frame := strings.Join(plain(a), "\n"); !strings.Contains(frame, "[FLOSS changed · rerun]") {
		t.Errorf("the Strings view has no [FLOSS changed · rerun]:\n%s", frame)
	}

	// Run FLOSS: the install's slot again, and the stack strings after it.
	a.cmdRunFLOSS(Args{})
	if !strings.Contains(a.Status(), "FLOSS is running on this file again (floss)") {
		t.Errorf("status %q", a.Status())
	}
	if _, ok := a.Evidence().Key(stack); ok {
		t.Error("FLOSS's string stayed through the reset")
	}
	if a.det.stackApplied != nil {
		t.Error("the stack strings are not applied again after the rerun")
	}
	pump(t, a, ch, flossDone)
	if _, ok := a.Evidence().Key(stack); !ok {
		t.Error("FLOSS's stack string did not come back")
	}
	if c := a.flossChip(a.sampleTab); c != "" {
		t.Errorf("chip after the run %q", c)
	}
	// The Status page's rerun, for one install: its slot alone.
	a.cmdRunFLOSS(Args{Name: slot})
	if !strings.Contains(a.Status(), "(floss)") {
		t.Errorf("one install: status %q", a.Status())
	}
	pump(t, a, ch, flossDone)
	a.cmdRunFLOSS(Args{Name: adapters.FLOSSSlot("nobody")})
	if !strings.Contains(a.Status(), "nobody is not switched on") {
		t.Errorf("an install that is not on: status %q", a.Status())
	}
	pump(t, a, ch, flossDone)
	// An install switched on in Settings since the open is not this
	// tab's: its ledger has no row for it and waits for none.
	late := adapters.NewFLOSS(adapters.FLOSSOptions{Name: "late", Binary: flosstest.Binary(t)})
	if err := eng.Router.Register(late); err != nil {
		t.Fatal(err)
	}
	a.flossGen++
	a.Render() // the strings by source are counted for a frame
	steps, _ := a.Ledger()
	if _, ok := runlog.Find(steps, adapters.FLOSSStep("late")); ok {
		t.Error("an install that was not run on the tab has a row in its ledger")
	}
	if m, _ := runlog.Find(steps, triage.StepMerged); m.State != runlog.OK {
		t.Errorf("merged is %s after an install was switched on", m.State)
	}
	// While an install's job runs, a second run is refused.
	a.jobs[9999] = &jobRow{id: 9999, name: "engine " + slot, tab: a.sampleTab}
	if ok, why := a.Can("strings.floss", Args{}); ok || !strings.Contains(why, "still running") {
		t.Errorf("a rerun beside a running FLOSS: %v %q", ok, why)
	}
	delete(a.jobs, 9999)
	// With no install that reads the file, the stale chip is not offered.
	eng.Router.Remove(slot)
	eng.Router.Remove(adapters.FLOSSSlot("late"))
	if c := a.flossChip(a.sampleTab); c != "" {
		t.Errorf("chip with no install on: %q", c)
	}
	if glossFor("Strings", "FLOSS changed · rerun") == "" {
		t.Error("Strings: the stale chip has no glossary entry")
	}
}

// TestSettingsFLOSS: Settings → FLOSS lists floss on PATH and each
// install with its probe, Enter switches one off and on (ui.toml keeps
// it), the add flow checks the path and asks a name, and every word of
// the rows is in the glossary.
func TestSettingsFLOSS(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	paths := config.PathsFor(home)
	if err := os.MkdirAll(paths.Home, 0o700); err != nil {
		t.Fatal(err)
	}
	exe := filepath.Join(home, "floss-go")
	if err := os.WriteFile(exe, []byte("#!/bin/sh\n"), 0o700); err != nil { //nolint:gosec // never run: the probe is a fake
		t.Fatal(err)
	}
	notExe := filepath.Join(home, "notes.txt")
	if err := os.WriteFile(notExe, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	probe := func(_ context.Context, bin string, template bool) adapters.FLOSSProbe {
		switch bin {
		case "floss":
			return adapters.FLOSSProbe{Path: "/opt/floss/bin/floss", Version: "3.2.0", Dialect: adapters.FLOSSDialectV3}
		case exe:
			return adapters.FLOSSProbe{Path: exe, Version: "0.3.1", Dialect: adapters.FLOSSDialectV4}
		}
		return adapters.FLOSSProbe{Version: "none", Missing: "FLOSS not installed"}
	}
	var set []config.UIFLOSS
	ui := config.UI{FLOSS: config.UIFLOSS{Installs: []config.UIFLOSSInstall{{Name: "gone", Path: "/nowhere/floss"}}}}
	if err := config.WriteUI(paths.UIPath(), ui); err != nil {
		t.Fatal(err)
	}
	a, err := New(Options{WizardView: unfoldedWizard, Theme: theme.MonoTheme(), Settings: SettingsOptions{UI: ui, UIPath: paths.UIPath(), Home: paths, SweepEvery: -1,
		ProbeFLOSS: probe, SetFLOSS: func(u config.UIFLOSS) { set = append(set, u) }}})
	if err != nil {
		t.Fatal(err)
	}
	a.Update(tea.WindowSizeMsg{Width: 170, Height: 48})
	clickTool(t, a, "⚙")
	settle(a)
	v, ok := a.Panel(PanelCenter).view().(*setview.View)
	if !ok {
		t.Fatalf("the center view is not Settings (status %q)", a.Status())
	}
	// With no corpus and no rules the cursor starts on a theme's row:
	// opening Settings is not a move onto it, so nothing is previewed.
	if a.thPrev.on || a.tk.Name != "mono" {
		t.Fatalf("opening Settings previewed a theme: %q (%q)", a.tk.Name, a.Status())
	}
	if !v.Select("floss:") {
		t.Fatal("no row for floss on PATH")
	}
	v.Scroll(6)
	frame := strings.Join(plain(a), "\n")
	for _, want := range []string{"FLOSS", "install", "executable", "FLOSS version", "flags", "on", "floss on PATH", "/opt/floss/bin/floss", "3.2.0", "FLOSS 3",
		"gone", "missing", "[forget]", "[+ add a FLOSS install…]", "time limit", "5m0s", "large files", "default"} {
		if !strings.Contains(frame, want) {
			t.Errorf("frame lacks %q", want)
		}
		if glossFor("Settings", want) == "" && !strings.ContainsAny(want, "/.0123456789") && want != "gone" {
			t.Errorf("Settings: %q has no glossary entry", want)
		}
	}

	// Add: a path that is not executable is refused; one that is asks a name.
	a.settingsAct("flossadd")
	if a.wizEdit == nil || a.wizEdit.field != flossPathField {
		t.Fatal("add did not open the path editor")
	}
	a.wizEdit = nil
	a.applyFLOSSEdit(flossPathField, "relative/floss")
	if !strings.Contains(a.Status(), "full path") {
		t.Errorf("relative path: %q", a.Status())
	}
	a.applyFLOSSEdit(flossPathField, notExe)
	settle(a)
	if !strings.Contains(a.Status(), "is not executable") {
		t.Errorf("not executable: %q", a.Status())
	}
	a.applyFLOSSEdit(flossPathField, exe)
	settle(a)
	if a.wizEdit == nil || a.wizEdit.field != flossNameField || a.wizEdit.value != "floss-go" {
		t.Fatalf("name editor: %+v status %q", a.wizEdit, a.Status())
	}
	a.wizEdit = nil
	a.applyFLOSSEdit(flossNameField, "")
	settle(a)
	got, _ := config.ReadUI(paths.UIPath())
	if len(got.FLOSS.Installs) != 2 || got.FLOSS.Installs[1].Name != "floss-go" || got.FLOSS.Installs[1].Path != exe {
		t.Fatalf("ui.toml installs %+v", got.FLOSS.Installs)
	}
	if !v.Select("floss:floss-go") {
		t.Fatal("no row for the new install")
	}
	frame = strings.Join(plain(a), "\n")
	if !strings.Contains(frame, "0.3.1") || !strings.Contains(frame, "FLOSS 4") {
		t.Errorf("the new install's probe is not shown:\n%s", frame)
	}

	// A new install is on, and the pool was told of it.
	if len(set) == 0 || len(set[len(set)-1].Installs) != 2 || set[len(set)-1].Installs[1].Off {
		t.Fatalf("the pool was not told of the new install: %+v", set)
	}
	// Enter switches it off; ui.toml keeps it; the pool is told. Enter
	// again switches it on.
	pressDrain(a, "enter")
	if got, _ = config.ReadUI(paths.UIPath()); !got.FLOSS.Installs[1].Off || !set[len(set)-1].Installs[1].Off {
		t.Fatalf("off: ui %+v set %+v", got.FLOSS, set[len(set)-1])
	}
	if frame = strings.Join(plain(a), "\n"); !strings.Contains(a.Status(), "floss-go is off") {
		t.Errorf("off: status %q\n%s", a.Status(), frame)
	}
	pressDrain(a, "enter")
	if got, _ = config.ReadUI(paths.UIPath()); got.FLOSS.Installs[1].Off || set[len(set)-1].Installs[1].Off {
		t.Fatalf("on again: ui %+v", got.FLOSS)
	}
	// floss on PATH has its own switch.
	a.settingsAct("floss:")
	settle(a)
	if got, _ = config.ReadUI(paths.UIPath()); !got.FLOSS.PathOff || !strings.Contains(a.Status(), "floss on PATH is off") {
		t.Errorf("floss on PATH off: %+v, status %q", got.FLOSS, a.Status())
	}
	a.settingsAct("floss:")
	settle(a)
	if got, _ = config.ReadUI(paths.UIPath()); got.FLOSS.PathOff {
		t.Error("floss on PATH did not come back on")
	}
	// The time limit and large files.
	a.applyFLOSSEdit(flossTimeoutField, "90")
	a.settingsAct("flosslarge")
	settle(a)
	if got, _ = config.ReadUI(paths.UIPath()); got.FLOSS.Timeout != "1m30s" || !got.FLOSS.LargeFile {
		t.Errorf("timeout and -L: %+v", got.FLOSS)
	}
	// Forget the one that is gone.
	a.settingsAct("flossrm:gone")
	settle(a)
	if got, _ = config.ReadUI(paths.UIPath()); len(got.FLOSS.Installs) != 1 {
		t.Errorf("forget: %+v", got.FLOSS.Installs)
	}
	// The palette and the Settings menu have them.
	for _, id := range []CommandID{"strings.floss"} {
		if _, ok := a.reg.Get(id); !ok {
			t.Errorf("no palette command %s", id)
		}
	}
}
