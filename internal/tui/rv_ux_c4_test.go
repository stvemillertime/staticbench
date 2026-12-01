package tui

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"

	"staticbench/internal/analyze"
	"staticbench/internal/engine"
	"staticbench/internal/engine/adapters"
	"staticbench/internal/evidence"
	"staticbench/internal/index"
	"staticbench/internal/publish"
	"staticbench/internal/theme"
	wizview "staticbench/internal/tui/views/wizard"
	"staticbench/internal/wizard/wizhome"
)

// c4App is an App on a sample with real rule sets (prod holds one rule
// that matches nothing) and the rescan wired as `open` wires it. update
// hands the App a message and runs what it returns as Bubble Tea does;
// pumpAll feeds the messages back until done.
func c4App(t *testing.T) (*App, string, func(tea.Msg), func(func() bool)) {
	t.Helper()
	empty := filepath.Join(t.TempDir(), "gitconfig")
	if err := os.WriteFile(empty, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GIT_CONFIG_GLOBAL", empty)
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	home := t.TempDir()
	prod := filepath.Join(home, "rulesets", "prod")
	if err := os.MkdirAll(prod, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(prod, "old.yar"), []byte(`rule SB_Old { condition: false }`), 0o600); err != nil {
		t.Fatal(err)
	}
	rs := engine.NewRuleSets(filepath.Join(home, "rulesets"), filepath.Join(home, "cache", "rules"), 0, 0)
	t.Cleanup(rs.Close)
	r, err := adapters.Default(rs, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	db, err := index.Open(context.Background(), filepath.Join(home, "index.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	eng := &Engines{Router: r, Cache: engine.NewResultCache(filepath.Join(home, "cache")), Lookup: db}

	p := filepath.Join(t.TempDir(), "s.dll")
	if err := os.WriteFile(p, fixtureSample(), 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := OpenSample(context.Background(), p, Options{Theme: theme.MonoTheme(), Engines: eng, RefreshRules: RefreshProd(rs, nil)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	a := s.App
	ch := make(chan tea.Msg, 1024)
	s.Bus.Attach(chanSender(ch))
	a.Update(tea.WindowSizeMsg{Width: 160, Height: 48})
	// Commands an Update returns run as Bubble Tea runs them, and their
	// messages come back through ch.
	var run func(tea.Cmd)
	run = func(c tea.Cmd) {
		if c == nil {
			return
		}
		go func() {
			switch m := c().(type) {
			case nil:
			case tea.BatchMsg:
				for _, cc := range m {
					run(cc)
				}
			default:
				ch <- m
			}
		}()
	}
	update := func(m tea.Msg) { _, c := a.Update(m); run(c) }
	pumpAll := func(done func() bool) {
		t.Helper()
		deadline := time.After(20 * time.Second)
		for !done() {
			select {
			case m := <-ch:
				update(m)
			case <-deadline:
				t.Fatalf("timed out (status %q)", a.status)
			}
		}
	}
	pumpAll(a.Settled)
	return a, prod, update, pumpAll
}

// TestC4PublishLightsTheOpenSample: a publish through the App scans the
// open sample again with prod as it is then, so its Evidence holds
// yara:prod/<rule> without a reopen, the row is selected in the panel,
// and the status line says it matches this file and how many corpus
// files. Before, the hit showed only after a
// reopen.
func TestC4PublishLightsTheOpenSample(t *testing.T) {
	a, prod, update, pumpAll := c4App(t)
	if _, ok := a.Evidence().Key("yara:prod/SB_New"); ok {
		t.Fatal("the rule matches before it is published")
	}

	// The publish: the rule lands in prod (as Promote moves it), and its
	// Done reaches the App for the tab's promotion.
	if err := os.WriteFile(filepath.Join(prod, "new.yar"), []byte(c4New), 0o600); err != nil {
		t.Fatal(err)
	}
	tab := a.sampleTab
	tab.wiz.pub = &pubRun{id: 7, cancel: func() {}, release: func() {}, rule: "SB_New"}
	update(publish.Done{ID: 7, Result: &publish.Result{Rule: "SB_New", Version: 1, Prod: "SB_New.yar", Published: true,
		Index: &analyze.RuleIndexStats{Prev: evidence.Prevalence{MalFiles: 3}}}})
	pumpAll(func() bool {
		_, ok := a.Evidence().Key("yara:prod/SB_New")
		return ok && a.Settled() && tab.rescan == nil
	})
	if !strings.Contains(a.status, "SB_New now matches this file, and 3 files in the corpora") {
		t.Errorf("status %q", a.status)
	}
	if k, ok := tab.evPanel.CursorKey(); !ok || k != "yara:prod/SB_New" {
		t.Errorf("the new hit is not selected: %q", k)
	}
}

// c4New is the rule a C-4 test puts in prod: it matches the fixture.
const c4New = `rule SB_New { strings: $a = "GetProcAddress" condition: $a }`

// TestC4DrawerPublishLightsTheOpenSample: P and update (g W) in the
// Library's drawer change prod as the wizard's publish does, so the open
// sample is scanned again and says it matches. Before, only the wizard's
// publish did this, and the drawer's hit showed after a reopen.
func TestC4DrawerPublishLightsTheOpenSample(t *testing.T) {
	for _, updated := range []bool{false, true} {
		a, prod, update, pumpAll := c4App(t)
		if err := os.WriteFile(filepath.Join(prod, "new.yar"), []byte(c4New), 0o600); err != nil {
			t.Fatal(err)
		}
		tab := a.sampleTab
		// The drawer's job ends in promoted's message (drawerRun).
		m := promoted(&publish.Result{Rule: "SB_New", Version: 1, Prod: "SB_New.yar", Published: true, Updated: updated,
			Index: &analyze.RuleIndexStats{Prev: evidence.Prevalence{MalFiles: 2, GoodFiles: 1}}}, nil)
		m.Rule, m.Drawer = "SB_New", true
		update(m)
		pumpAll(func() bool {
			_, ok := a.Evidence().Key("yara:prod/SB_New")
			return ok && a.Settled() && tab.rescan == nil
		})
		if !strings.Contains(a.status, "SB_New now matches this file, and 3 files in the corpora") {
			t.Errorf("updated=%v: status %q", updated, a.status)
		}
		if k, ok := tab.evPanel.CursorKey(); !ok || k != "yara:prod/SB_New" {
			t.Errorf("updated=%v: the new hit is not selected: %q", updated, k)
		}
	}
}

// TestC4DrawerPublishBlockedScansNothing: a publish the test blocked
// left prod as it was, so no file is scanned again.
func TestC4DrawerPublishBlockedScansNothing(t *testing.T) {
	if m := promoted(&publish.Result{Rule: "SB_New", Blocked: []string{"it matches goodware"}}, publish.ErrBlocked); m.Rescan {
		t.Error("a blocked publish asks for a rescan")
	}
}

// TestC4UnpublishClearsTheOpenSample: a rule moved back to drafts is out
// of prod, so the open sample loses its hit without a reopen.
func TestC4UnpublishClearsTheOpenSample(t *testing.T) {
	a, prod, update, pumpAll := c4App(t)
	if err := os.WriteFile(filepath.Join(prod, "new.yar"), []byte(c4New), 0o600); err != nil {
		t.Fatal(err)
	}
	tab := a.sampleTab
	a.rescanRules("", -1)
	update(nil)
	pumpAll(func() bool {
		_, ok := a.Evidence().Key("yara:prod/SB_New")
		return ok && a.Settled() && tab.rescan == nil
	})

	// The unpublish: the rule leaves prod (as Unpublish moves it).
	if err := os.Remove(filepath.Join(prod, "new.yar")); err != nil {
		t.Fatal(err)
	}
	update(unpublishedMsg{Rule: "SB_New", Res: &publish.UnpublishResult{Rule: "SB_New", Draft: "SB_New.yar", Commit: "abc1234"}})
	pumpAll(func() bool {
		_, ok := a.Evidence().Key("yara:prod/SB_New")
		return !ok && a.Settled() && tab.rescan == nil
	})
}

// TestRVUX013PublishAsksTwice: a rule whose test found no corpus malware
// (it finds only its reference) is published on a second P, and the
// first says why; the status after the test says it too.
func TestRVUX013PublishAsksTwice(t *testing.T) {
	a := newEvidenceApp(t, fixtureSample(), 160, 48, nil)
	withCases(t, a)
	a.wizHome = &wizhome.Home{Rulesets: t.TempDir(), Author: "sm"}
	fp := &fakeProber{}
	a.probes.init(fp)
	a.wizTester = &fakeTester{fp: fp, shape: wizview.StoryOnlyItself}
	a.publisher = &fakePublisher{fp: fp}
	wizardCart(t, a)
	pressDrain(a, "W", "T")
	if !strings.Contains(a.status, "matches no corpus malware: it finds only its reference") {
		t.Errorf("after the test: %q", a.status)
	}
	pressDrain(a, "P")
	if !strings.Contains(a.status, "P again publishes it anyway") || a.wiz.pubResult != nil {
		t.Fatalf("the first P: %q", a.status)
	}
	pressDrain(a, "P")
	if !strings.HasPrefix(a.status, "published ") {
		t.Errorf("the second P: %q", a.status)
	}
}
