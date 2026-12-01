package tui

import (
	"context"
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"

	"staticbench/internal/abdiff"
	"staticbench/internal/analyze"
	"staticbench/internal/evidence"
	"staticbench/internal/publish"
	"staticbench/internal/ruleprof"
	"staticbench/internal/rulesets"
	"staticbench/internal/ruletest"
	"staticbench/internal/scan"
	"staticbench/internal/wizard/wizhome"
)

// fakePublisher answers promotions, the library, tests of every rule and
// unpublishes with canned results.
type fakePublisher struct {
	mu       sync.Mutex
	fp       *fakeProber
	block    bool
	promotes []publish.Request
	imports  []publish.ImportRequest
	holds    []int
	unpubs   []string
	switches []string // "off:<rule>", "on:<rule>"
	discards []string
	restores []string
	gone     map[string][]publish.Entry
	// restoreErr fails RestoreDraft (undo_test.go).
	restoreErr error
	saves      []string // "<rule> keep=<bool>"
	reqs       []publish.SaveRequest
	saved      string   // the last text saved
	tests      []string // texts tested from the drawer
	specs      map[string]ruletest.Spec
	specErr    error
	libraries  int
	testAlls   []publish.TestAllRequest
	profiles   []publish.ProfileRequest
	entries    []publish.Entry
}

// Profile answers with Echo slowest, Alpha next and a rule that did not
// compile alone, after one Progress; a cancelled ctx ends it cancelled.
func (f *fakePublisher) Import(ctx context.Context, req publish.ImportRequest) (*publish.ImportReport, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.imports = append(f.imports, req)
	return &publish.ImportReport{Source: "src", Imported: []publish.ImportedRule{{Rule: "Imp_A", File: "src/Imp_A.yar"}},
		Drafts: []publish.ImportedRule{{Rule: "Imp_Vt", File: "src/Imp_Vt.yar", Why: "module vt is not an approved module"}}}, nil
}

func (f *fakePublisher) Profile(ctx context.Context, req publish.ProfileRequest, send func(tea.Msg)) (*ruleprof.Report, error) {
	f.mu.Lock()
	f.profiles = append(f.profiles, req)
	f.held()
	f.mu.Unlock()
	send(ruleprof.Progress{ID: req.ID, Done: 1, Total: 3, Rule: "MAL_Mac_Echo"})
	rep := &ruleprof.Report{ID: req.ID, Set: "prod", Baseline: 66 * time.Millisecond, Elapsed: 1200 * time.Millisecond,
		Slice: ruleprof.Slice{Samples: []ruleprof.Sample{{SHA256: "aa", Mal: true}, {SHA256: "bb"}}},
		Rules: []ruleprof.RuleProfile{{Rule: "MAL_Mac_Echo", Own: 37 * time.Millisecond}, {Rule: "MAL_Win_Alpha", Own: 2400 * time.Microsecond}, {Rule: "MAL_Bad", Err: "no"}}}
	if err := ctx.Err(); err != nil {
		rep.Cancelled = true
		send(ruleprof.Done{ID: req.ID, Report: rep, Err: err})
		return rep, err
	}
	send(ruleprof.Done{ID: req.ID, Report: rep})
	return rep, nil
}

func (f *fakePublisher) held() {
	if f.fp != nil {
		f.fp.mu.Lock()
		f.holds = append(f.holds, f.fp.holds)
		f.fp.mu.Unlock()
	}
}

func (f *fakePublisher) Promote(ctx context.Context, req publish.Request, send func(tea.Msg)) (*publish.Result, error) {
	f.mu.Lock()
	f.promotes = append(f.promotes, req)
	f.held()
	block := f.block
	if !block { // the draft takes the published rule's place
		for i := range f.entries {
			if e := &f.entries[i]; e.Rule == req.Rule && e.Pending != nil {
				e.Text, e.Pending = e.Pending.Text, nil
				if !req.KeepVersion {
					e.Version = "9"
				}
			}
		}
	}
	f.mu.Unlock()
	send(publish.Progress{ID: req.ID, Stage: publish.StageRead})
	rr := &ruletest.RuleReport{Rule: req.Rule, Verdict: ruletest.Pass, Metrics: ruletest.Metrics{TPFiles: 9}}
	rep := &ruletest.Report{ID: req.ID, Stage: ruletest.StageCorpus, Corpus: true, Rules: []*ruletest.RuleReport{rr}}
	rep.Phases[scan.PhaseMal] = scan.PhaseStats{Planned: 10, Done: 5}
	send(publish.Progress{ID: req.ID, Stage: publish.StageTest, Test: rep})
	if err := ctx.Err(); err != nil {
		res := &publish.Result{Rule: req.Rule, Test: rep}
		send(publish.Done{ID: req.ID, Result: res, Err: err})
		return res, err
	}
	done := *rep
	done.Stage = ruletest.StageDone
	res := &publish.Result{Rule: req.Rule, Test: &done, Verdict: ruletest.Pass}
	if block {
		rr2 := *rr
		rr2.Verdict, rr2.Why = ruletest.Fail, []string{"goal fp_files == 0 failed (2)"}
		done.Rules = []*ruletest.RuleReport{&rr2}
		res.Verdict = ruletest.Fail
		res.Blocked = []string{"the test did not pass: fail", "goal fp_files == 0 failed (2)"}
		send(publish.Done{ID: req.ID, Result: res, Err: publish.ErrBlocked})
		return res, publish.ErrBlocked
	}
	send(publish.Progress{ID: req.ID, Stage: publish.StageCommit})
	res.Published, res.Version, res.Prod, res.Commit, res.History = true, 1, "alpha/"+req.Rule+".yar", "abc1234", 1
	res.Reuse = publish.Reuse{Reused: true, Why: "the gating test's hits"}
	res.Index = &analyze.RuleIndexStats{Rule: req.Rule, Reused: 30, Posted: 9, Indexed: true, Prev: evidence.Prevalence{MalFiles: 9}}
	send(publish.Done{ID: req.ID, Result: res})
	return res, nil
}

func (f *fakePublisher) Unpublish(_ context.Context, rule string) (*publish.UnpublishResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.unpubs = append(f.unpubs, rule)
	for i := range f.entries { // back in drafts: still a rule the analyst has
		if f.entries[i].Rule == rule {
			f.entries[i].Where, f.entries[i].HasPrev = publish.Draft, false
		}
	}
	return &publish.UnpublishResult{Rule: rule, Draft: "x/" + rule + ".yar", Commit: "def5678"}, nil
}

func (f *fakePublisher) setWhere(rule string, w publish.Where) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for i := range f.entries {
		if f.entries[i].Rule == rule {
			f.entries[i].Where = w
		}
	}
}

func (f *fakePublisher) Disable(_ context.Context, rule string) (*publish.SwitchResult, error) {
	f.setWhere(rule, publish.Off)
	f.switches = append(f.switches, "off:"+rule)
	return &publish.SwitchResult{Rule: rule, Commit: "aaa1111"}, nil
}

func (f *fakePublisher) Enable(_ context.Context, rule string, _ uint64, _ func(tea.Msg)) (*publish.SwitchResult, error) {
	f.setWhere(rule, publish.Published)
	f.switches = append(f.switches, "on:"+rule)
	return &publish.SwitchResult{Rule: rule, Enabled: true, Commit: "bbb2222", Index: &analyze.RuleIndexStats{Matched: 9}}, nil
}

func (f *fakePublisher) DiscardDraft(rule string) (*publish.Discarded, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.discards = append(f.discards, rule)
	var gone []publish.Entry
	f.entries = slices.DeleteFunc(f.entries, func(e publish.Entry) bool {
		if e.Rule == rule && e.Where == publish.Draft {
			gone = append(gone, e)
			return true
		}
		return false
	})
	for i := range f.entries {
		if f.entries[i].Rule == rule {
			f.entries[i].Pending = nil
		}
	}
	if f.gone == nil {
		f.gone = map[string][]publish.Entry{}
	}
	f.gone[rule] = gone
	return &publish.Discarded{Rule: rule, Rel: "x/" + rule + ".yar", Files: []publish.KeptFile{{Rel: "x/" + rule + ".yar", Data: []byte("rule " + rule)}}}, nil
}

// RestoreDraft puts the entries DiscardDraft took back; restoreErr fails it.
func (f *fakePublisher) RestoreDraft(d *publish.Discarded) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.restoreErr != nil {
		return f.restoreErr
	}
	f.restores = append(f.restores, d.Rule)
	f.entries = append(f.entries, f.gone[d.Rule]...)
	delete(f.gone, d.Rule)
	return nil
}

func (f *fakePublisher) Prelude() string { return rulesets.DefaultPrelude }

func (f *fakePublisher) Save(_ context.Context, req publish.SaveRequest) (*publish.SavedVersion, error) {
	text, keep := req.Text, req.Keep
	f.mu.Lock()
	defer f.mu.Unlock()
	f.reqs = append(f.reqs, req)
	names, err := rulesets.RuleNames(text)
	if err != nil || len(names) != 1 {
		return nil, fmt.Errorf("the text holds %d rules", len(names))
	}
	f.saves = append(f.saves, fmt.Sprintf("%s keep=%v", names[0], keep))
	f.saved = text
	// As publish.Home.Save: a new name renames the rule, and an edit that
	// leaves what it matches alone is saved where the rule is.
	was := ""
	for i := range f.entries {
		e := &f.entries[i]
		if req.Was == "" || e.Rule != req.Was {
			continue
		}
		if e.Rule != names[0] {
			was, e.Rule = e.Rule, names[0]
		}
		if publish.SameLogic(e.Text, text) {
			e.Text = text
			return &publish.SavedVersion{Rule: names[0], Was: was, Rel: "x/" + names[0] + ".yar", Version: 1, Details: true, Prod: e.Where != publish.Draft}, nil
		}
	}
	for i := range f.entries {
		if e := &f.entries[i]; e.Rule == names[0] {
			if e.Where == publish.Draft {
				e.Text = text
			} else {
				e.Pending = &publish.Pending{File: "x/" + e.Rule + ".yar", Version: "9", Text: text}
			}
		}
	}
	return &publish.SavedVersion{Rule: names[0], Was: was, Rel: "x/" + names[0] + ".yar", Version: 9}, nil
}

func (f *fakePublisher) TestText(ctx context.Context, text string, id uint64, publish func(tea.Msg)) (*ruletest.Report, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.tests = append(f.tests, text)
	f.held()
	if publish != nil { // as ruletest.Run: where the run is, then its end
		publish(ruletest.Progress{ID: id, Report: &ruletest.Report{Stage: ruletest.StageSample}})
	}
	rep := &ruletest.Report{Stage: ruletest.StageDone, Rules: []*ruletest.RuleReport{{Rule: "x", Verdict: ruletest.Pass,
		Goals: []ruletest.GoalResult{{Goal: "fp_files == 0", State: ruletest.GoalPass, Have: "0"}}}}}
	if err := ctx.Err(); err != nil {
		rep.Stage, rep.Rules[0].Verdict = ruletest.StageSample, ruletest.Incomplete
		return rep, err
	}
	return rep, nil
}

func (f *fakePublisher) RuleSpec(rule string) (ruletest.Spec, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.specs[rule].Clone(), f.specErr
}

func (f *fakePublisher) Library(context.Context) (*publish.Library, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.libraries++
	return &publish.Library{Entries: slices.Clone(f.entries), Notes: []string{"prod/hand.yar is not committed: it decorates files but has no publish history"}}, nil
}

func (f *fakePublisher) TestAll(_ context.Context, req publish.TestAllRequest, send func(tea.Msg)) (*ruletest.Report, error) {
	f.mu.Lock()
	f.testAlls = append(f.testAlls, req)
	f.held()
	f.mu.Unlock()
	rep := &ruletest.Report{ID: req.ID, Stage: ruletest.StageCorpus, Corpus: true}
	rep.Phases[scan.PhaseMal] = scan.PhaseStats{Planned: 4, Done: 2}
	send(ruletest.Progress{ID: req.ID, Report: rep})
	done := *rep
	done.Stage = ruletest.StageDone
	done.Rules = []*ruletest.RuleReport{{Rule: "MAL_Win_Alpha", Verdict: ruletest.Pass}, {Rule: "MAL_Lnx_Charlie", Verdict: ruletest.Fail}, {Rule: "MAL_Mac_Echo", Verdict: ruletest.Untested}}
	send(ruletest.Done{ID: req.ID, Report: &done})
	return &done, nil
}

// libEntries: alpha passes (its reference is the open sample), charlie
// fails (its reference is in the store), echo is stale and untested-ish.
func libEntries(open, stored evidence.BufferID) []publish.Entry {
	return []publish.Entry{
		{Text: "rule MAL_Win_Alpha\n{\n    strings:\n        $s1 = \"alpha gate\" wide\n    condition:\n        is_pe and $s1\n}\n", Description: "Alpha loader gate string",
			Rule: "MAL_Win_Alpha", File: "alpha/MAL_Win_Alpha.yar", TTP: []string{"T1055"}, Version: "2",
			Key: "yara:prod/SB_Condition", State: publish.StatePass, HasTest: true, HasPrev: true, Prev: evidence.Prevalence{MalFiles: 9},
			Match: []ruletest.Ref{{SHA256: open.String()}}, Decisions: []abdiff.Decision{{Kept: "B"}}, Commit: "abc1234 2026-11-13 publish: MAL_Win_Alpha v2"},
		{Text: "rule MAL_Lnx_Charlie\n{\n    meta:\n        version = 1\n    strings:\n        $s1 = \"charlie beacon\"\n    condition:\n        is_elf and $s1\n}\n",
			Rule: "MAL_Lnx_Charlie", File: "charlie/MAL_Lnx_Charlie.yar", TTP: []string{"T1055", "T1027"}, Version: "1",
			Key: "yara:prod/MAL_Lnx_Charlie", State: publish.StateFail, StateWhy: "goal fp_files == 0 failed (3)", HasTest: true, HasPrev: true,
			Prev: evidence.Prevalence{MalFiles: 4, GoodFiles: 3}, Match: []ruletest.Ref{{SHA256: stored.String()}}},
		{Rule: "MAL_Mac_Echo", File: "echo/MAL_Mac_Echo.yar", Version: "1", Key: "yara:prod/MAL_Mac_Echo",
			State: publish.StateStale, StateWhy: "YARA-X 1.22.0 tested it; now 1.23.0"},
	}
}

// TestWizardPublish: P saves the draft and promotes it as a bus-less job
// with the probes held; the gating test's snapshot fills the TEST rows,
// the PUBLISH line shows the outcome, a blocked promotion lists why, and
// P is refused with several variants or no home. [P publish], the rule
// menu and the palette reach the same command.
func TestWizardPublish(t *testing.T) {
	a := newEvidenceApp(t, fixtureSample(), 160, 48, nil)
	withCases(t, a)
	a.wizHome = &wizhome.Home{Rulesets: t.TempDir(), Author: "sm"}
	fp := &fakeProber{}
	a.probes.init(fp)
	a.wizTester = &fakeTester{fp: fp}
	wizardCart(t, a)
	pressDrain(a, "W")

	pressDrain(a, "P")
	if !strings.Contains(a.status, "no staticbench home") {
		t.Fatalf("P without a publisher: %q", a.status)
	}
	pub := &fakePublisher{fp: fp}
	a.publisher = pub
	pressDrain(a, "w", "v")
	pressDrain(a, "P")
	if !strings.Contains(a.status, "keep one A/B variant first") || len(pub.promotes) != 0 {
		t.Fatalf("P with two variants: %q", a.status)
	}
	pressDrain(a, "w", "d")

	// A save the metadata blocks blocks the promotion too (a score out of
	// range: the description is optional).
	wizRetype(a, func(s string) string {
		return wizMetaLine(s, "score", `999`)
	})
	pressDrain(a, "P")
	if !strings.Contains(a.status, "blocked: metadata score") || len(pub.promotes) != 0 || a.wizTab().wiz.publishAfterSave {
		t.Fatalf("P with a score out of range: %q", a.status)
	}
	wizRetype(a, func(s string) string {
		return wizMetaLine(s, "score", `50`)
	})
	wizRetype(a, func(s string) string {
		return wizMetaLine(s, "description", `"Gate string and a hex pattern, for the publish test"`)
	})
	if a.wizTab().wiz.draft.Hand != "" {
		t.Fatal("typing metadata values made a cart-built rule hand-written")
	}
	pressDrain(a, "enter")

	pressDrain(a, "P")
	_, r, _ := a.Wizard()
	if len(pub.promotes) != 1 || pub.promotes[0].Rule != r.Name || pub.promotes[0].Sample == nil || pub.promotes[0].Sample.SHA256 != a.buf.ID {
		t.Fatalf("promotions %+v (%q)", pub.promotes, a.status)
	}
	if pub.holds[0] != 1 || fp.holds != 0 {
		t.Fatalf("probe holds during %v, after %d", pub.holds, fp.holds)
	}
	if _, err := os.Stat(filepath.Join(a.wizHome.(*wizhome.Home).Rulesets, "drafts")); err != nil {
		t.Fatalf("P did not save the draft first: %v", err)
	}
	if !strings.HasPrefix(a.status, "published "+r.Name+" v1 → prod/alpha/"+r.Name+".yar · commit abc1234 · mal 9 good 0 (from the test's hits)") {
		t.Fatalf("status %q", a.status)
	}
	oneColumn(a)
	a.WizardView().Top()
	a.Render()
	lines := plain(a)
	for _, want := range []string{"[S save] [P publish]", "PUBLISH ✓ published v1 → prod/alpha/" + r.Name + ".yar · commit abc1234",
		"· 1 A/B decision(s) carried into prod's history", "· indexed (the test's hits reused): mal 9 · good 0"} {
		if !hasLine(lines, want) {
			t.Errorf("no %q in:\n%s", want, strings.Join(lines, "\n"))
		}
	}
	if a.PublishResult() == nil || !a.PublishResult().Published {
		t.Fatal("no result")
	}

	// Blocked, through the chip.
	pub.block = true
	a.WizardView().Top()
	a.Render()
	x, y := chipAt(t, a, "[S save]", "[P publish]")
	clickDrain(a, x, y, tea.MouseLeft)
	if len(pub.promotes) != 2 || !strings.Contains(a.status, "BLOCKED") {
		t.Fatalf("chip: %d promotions, %q", len(pub.promotes), a.status)
	}
	a.WizardView().Top()
	a.Render()
	lines = plain(a)
	if !hasLine(lines, "PUBLISH ✗ blocked: "+r.Name+" stays a draft (verdict fail)") || !hasLine(lines, "· goal fp_files == 0 failed (2)") {
		t.Fatalf("blocked rows:\n%s", strings.Join(lines, "\n"))
	}

	// The rule menu and the palette.
	a.WizardView().Top()
	a.Render()
	row := slices.IndexFunc(plain(a), func(l string) bool { return strings.Contains(l, "[S save]") })
	cr, _ := a.layout.Rect(PanelCenter)
	a.Update(tea.MouseClickMsg{X: cr.X + 2, Y: row, Button: tea.MouseRight})
	a.Render()
	if open, items := a.MenuOpen(); !open || !slices.Contains(items, "Publish to prod (save, test, commit, index)") {
		t.Fatalf("menu %v %v", open, items)
	}
	press(a, "esc")
	pub.block = false
	press(a, "ctrl+p")
	typeText(a, "promote the draft")
	pressDrain(a, "enter")
	if len(pub.promotes) != 3 || !strings.HasPrefix(a.status, "published ") {
		t.Fatalf("palette: %d, %q", len(pub.promotes), a.status)
	}
}

// TestWizardPublishCancel: P while the promotion tests cancels it.
func TestWizardPublishCancel(t *testing.T) {
	a := newEvidenceApp(t, fixtureSample(), 160, 48, nil)
	withCases(t, a)
	a.wizHome = &wizhome.Home{Rulesets: t.TempDir(), Author: "sm"}
	a.publisher = &fakePublisher{}
	wizardCart(t, a)
	pressDrain(a, "W")
	// Start it without running the job, then cancel before it runs.
	a.startPublish(a.sampleTab)
	if a.pubViewState(a.sampleTab).Line == "" || !a.pubViewState(a.sampleTab).Running {
		t.Fatal("no running line")
	}
	pressDrain(a, "P") // cancels, then the queued job runs and ends
	if a.wizTab().wiz.pub != nil || !strings.Contains(a.status, "cancelled: nothing was published") {
		t.Fatalf("after cancel: %+v %q", a.wizTab().wiz.pub, a.status)
	}
}

// TestLibrary: L (and ":library") opens the Library view grouped by
// rule set with test badges, prevalence and chips; ] l regroups; Enter on
// an entry whose reference is open selects the rule; O opens a stored
// reference in a new tab with the rule selected; R tests every rule with
// the probes held and reloads; U twice unpublishes; chips and menus reach
// the same commands.
func TestLibrary(t *testing.T) {
	a := newEvidenceApp(t, fixtureSample(), 160, 48, nil)
	withCases(t, a)
	fp := &fakeProber{}
	a.probes.init(fp)
	other := append([]byte("MZ"), make([]byte, 4096)...)
	stored := evidence.BufferID(sha256.Sum256(other))
	path := filepath.Join(t.TempDir(), "ref.bin")
	if err := os.WriteFile(path, other, 0o600); err != nil {
		t.Fatal(err)
	}
	a.samplePath = func(evidence.BufferID) string { return path }
	pub := &fakePublisher{fp: fp, entries: libEntries(a.buf.ID, stored)}
	a.publisher = pub

	pressDrain(a, "L")
	lines := plain(a)
	// The page: the header with its buttons at the right, the column
	// headings, and every rule's numbers under them.
	for _, want := range []string{"RULES · 3 in the library · 1 failing · grouped by [rule set]", "[R test all]  [B profile]  [+ new rule]",
		"prod/hand.yar is not committed", "RULE SET prod · 3",
		"   rule▾           state  ver    mal  good  refs  A/B   time  ttp", "sorted by [name]", " / filter: type to list only the rules",
		" ✓ MAL_Win_Alpha   pub     v2      9     0     1    1      —  T1055",
		" ✗ MAL_Lnx_Charlie pub     v1      4     3     1    —      —  T1055,T1027",
		" ~ MAL_Mac_Echo    pub     v1      —     —     0    —      —  not indexed", "[open sample] [disable]"} {
		if !hasLine(lines, want) {
			t.Errorf("no %q in:\n%s", want, strings.Join(lines, "\n"))
		}
	}
	// One rule set, its rules by name: the cursor starts on the first.
	v := a.LibraryView()
	if e, ok := v.CursorEntry(); !ok || e.Rule != "MAL_Lnx_Charlie" {
		t.Fatalf("cursor %+v", e)
	}
	v.SelectRule("MAL_Win_Alpha")
	if !strings.Contains(v.Where(), "abc1234 2026-11-13 publish: MAL_Win_Alpha v2") {
		t.Errorf("where %q", v.Where())
	}

	// Grouping.
	pressDrain(a, "]", "l")
	if !hasLine(plain(a), "TTP T1055 · 2") || !hasLine(plain(a), "TTP T1027 · 1") || !hasLine(plain(a), "TTP (no ttp) · 1") {
		t.Errorf("ttp:\n%s", strings.Join(plain(a), "\n"))
	}
	x, y := chipAt(t, a, "RULES ·", "[ttp]")
	clickDrain(a, x, y, tea.MouseLeft)
	if !hasLine(plain(a), "grouped by [nothing]") || hasLine(plain(a), "RULE SET ") || hasLine(plain(a), "TTP T1055") {
		t.Errorf("one list:\n%s", strings.Join(plain(a), "\n"))
	}
	pressDrain(a, "[", "l", "[", "l")
	if !hasLine(plain(a), "RULE SET prod · 3") {
		t.Errorf("back to the rule sets:\n%s", strings.Join(plain(a), "\n"))
	}

	// The drawer at the bottom shows the rule under the cursor: there is
	// nothing to unfold. Enter types in it, where it is drawn.
	settle := func() { // the drawer follows the cursor, then its lint lands
		for range 3 {
			_, c := a.Update(nil)
			drain(a, c)
		}
		a.Render()
	}
	v.SelectRule("MAL_Win_Alpha")
	settle()
	lines = plain(a)
	for _, want := range []string{"↕─ MAL_Win_Alpha [v2 published] ─", "[i edit] [save as v3] [update v2] [T test] [disable] [work on a copy]",
		"  1  rule MAL_Win_Alpha", `  4          $s1 = "alpha gate" wide`, "  6          is_pe and $s1", "✓ compiles"} {
		if !hasLine(lines, want) {
			t.Errorf("drawer: no %q in:\n%s", want, strings.Join(lines, "\n"))
		}
	}
	pressDrain(a, "enter")
	if a.textEdit == nil || a.textEdit.tab != nil || !strings.HasPrefix(plain(a)[a.h-1], " EDIT ") {
		t.Fatalf("Enter did not start typing in the drawer: %q", a.status)
	}
	a.textEdit.ed.SetCursor(6)
	pressDrain(a, "end", "space", "a", "n", "d", "space", "t", "r", "u", "e")
	if !hasLine(plain(a), "  6          is_pe and $s1 and true") || !hasLine(plain(a), "edited, not saved") {
		t.Fatalf("typing in the drawer:\n%s", strings.Join(plain(a), "\n"))
	}
	pressDrain(a, "esc")
	if a.textEdit != nil || len(pub.saves) != 0 {
		t.Fatalf("esc: still typing %v, saves %v", a.textEdit != nil, pub.saves)
	}
	// The text typed stays with its rule while another is looked at.
	pressDrain(a, "k")
	if e, _ := v.CursorEntry(); e.Rule == "MAL_Win_Alpha" || hasLine(plain(a), "and $s1 and true") {
		t.Fatalf("k: the drawer did not follow the cursor to %s", e.Rule)
	}
	v.SelectRule("MAL_Win_Alpha")
	settle()
	if !hasLine(plain(a), "  6          is_pe and $s1 and true") {
		t.Fatalf("the unsaved text was lost:\n%s", strings.Join(plain(a), "\n"))
	}
	// T tests the text as typed, unsaved. It is a job: while it runs the
	// drawer's TEST area says where it is and its button cancels it.
	_, testCmd := a.Update(keyMsg("T"))
	for _, want := range []string{"TEST · [T cancel] · compiling…", "[i edit] [save as v3] [update v2] [T cancel]"} {
		if !hasLine(plain(a), want) {
			t.Fatalf("a test running: no %q in:\n%s", want, strings.Join(plain(a), "\n"))
		}
	}
	if a.lib.tests["MAL_Win_Alpha"] == nil || fp.holds != 1 {
		t.Fatalf("a test running: probes held %d times", fp.holds)
	}
	drain(a, testCmd)
	settle()
	if len(pub.tests) != 1 || !strings.Contains(pub.tests[0], "and $s1 and true") || !hasLine(plain(a), "test: PASS") {
		t.Fatalf("T: %d tests (%q)\n%s", len(pub.tests), a.status, strings.Join(plain(a), "\n"))
	}
	// Its result stays in the drawer: the TEST area, as the wizard's.
	for _, want := range []string{"TEST · [T run test]", "goals     none", "REFERENCES · 0 must match, 0 must not", "goal      ✓ fp_files == 0 (0)", "verdict   PASS", "[T test]"} {
		if !hasLine(plain(a), want) {
			t.Errorf("after a test: no %q in:\n%s", want, strings.Join(plain(a), "\n"))
		}
	}
	if fp.holds != 0 {
		t.Errorf("the probes are still held after the test (%d)", fp.holds)
	}
	// It is this rule's: another rule's drawer has none, and coming back
	// shows it again.
	pressDrain(a, "k")
	if hasLine(plain(a), "TEST · ") {
		t.Fatalf("another rule shows this rule's test:\n%s", strings.Join(plain(a), "\n"))
	}
	v.SelectRule("MAL_Win_Alpha")
	settle()
	if !hasLine(plain(a), "verdict   PASS") {
		t.Fatalf("the test's result did not stay with its rule:\n%s", strings.Join(plain(a), "\n"))
	}
	// T while a test runs cancels it; what it had is kept, marked partial.
	_, testCmd = a.Update(keyMsg("T"))
	pressDrain(a, "T")
	if !strings.Contains(a.status, "cancelling the test") {
		t.Fatalf("T on a running test: %q", a.status)
	}
	drain(a, testCmd)
	settle()
	if len(pub.tests) != 2 || !hasLine(plain(a), "cancelled: the results are partial") || !hasLine(plain(a), "TEST · [T run test]") || fp.holds != 0 {
		t.Fatalf("a cancelled test (%d tests, %d holds):\n%s", len(pub.tests), fp.holds, strings.Join(plain(a), "\n"))
	}
	pressDrain(a, "T") // a whole run again, for the steps below
	settle()
	if len(pub.tests) != 3 || !hasLine(plain(a), "verdict   PASS") {
		t.Fatalf("T after a cancelled test:\n%s", strings.Join(plain(a), "\n"))
	}
	// g w saves it as the next version, a draft: the rule has two texts
	// now, and the draft is the one shown.
	pressDrain(a, "g", "w")
	if !slices.Equal(pub.saves, []string{"MAL_Win_Alpha keep=false"}) || !strings.Contains(pub.saved, "and $s1 and true") {
		t.Fatalf("g w: %v (%q)", pub.saves, a.status)
	}
	for _, want := range []string{"↕─ MAL_Win_Alpha [v2 published] [v9 draft] ─", "[i edit] [save draft] [T test] [P publish] [work on a copy]", "+v9 draft", "saved as v9, a draft"} {
		if !hasLine(plain(a), want) {
			t.Errorf("after g w: no %q in:\n%s", want, strings.Join(plain(a), "\n"))
		}
	}
	if hasLine(plain(a), "edited, not saved") {
		t.Error("a saved text still reads as not saved")
	}
	// The chip of the published version shows that text. It is not
	// updated while the draft of the next version waits: the update
	// would be written over that draft.
	x, y = chipAt(t, a, "↕─ MAL_Win_Alpha", "[v2 published]")
	clickDrain(a, x+1, y, tea.MouseLeft)
	if hasLine(plain(a), "and $s1 and true") || !hasLine(plain(a), "[update v2]") {
		t.Fatalf("the published chip:\n%s", strings.Join(plain(a), "\n"))
	}
	n := len(pub.promotes)
	pressDrain(a, "g", "W")
	if len(pub.promotes) != n || len(pub.saves) != 1 || !strings.Contains(a.status, "has a draft of its next version") {
		t.Fatalf("g W with a draft waiting: %v (%q)", pub.saves, a.status)
	}
	// g k shows the other version.
	pressDrain(a, "g", "k")
	if !hasLine(plain(a), "and $s1 and true") {
		t.Fatalf("g k did not show the draft: %q", a.status)
	}
	// P on the draft publishes it as the next version.
	pressDrain(a, "P")
	if len(pub.promotes) != n+1 || pub.promotes[n].KeepVersion || pub.promotes[n].Rule != "MAL_Win_Alpha" {
		t.Fatalf("P: %+v (%q)", pub.promotes[n:], a.status)
	}
	settle()
	if !hasLine(plain(a), "↕─ MAL_Win_Alpha [v9 published] ─") || !hasLine(plain(a), "and $s1 and true") {
		t.Fatalf("after P:\n%s", strings.Join(plain(a), "\n"))
	}
	// An edit of a comment, a tag or the meta section is not a version:
	// the buttons become one save, which writes the rule where it is.
	// Nothing is tested or published.
	pressDrain(a, "enter")
	a.textEdit.ed.SetCursor(1)
	pressDrain(a, "end", "space", "/", "/", "space", "w", "h", "y", "esc")
	settle()
	if !hasLine(plain(a), "[i edit] [save details] [T test] [work on a copy]") || hasLine(plain(a), "[update v9]") {
		t.Fatalf("a details edit's buttons:\n%s", strings.Join(plain(a), "\n"))
	}
	tests := len(pub.tests)
	pressDrain(a, "g", "w")
	settle()
	if len(pub.promotes) != n+1 || len(pub.tests) != tests || !strings.Contains(a.status, "saved in place") || !strings.Contains(a.status, "no test and no publish") {
		t.Fatalf("g w of a details edit: promotes %d tests %d (%q)", len(pub.promotes)-n, len(pub.tests)-tests, a.status)
	}
	if last := pub.reqs[len(pub.reqs)-1]; last.Was != "MAL_Win_Alpha" || last.Draft || !strings.Contains(last.Text, "// why") {
		t.Fatalf("the save request: %+v", last)
	}
	if !hasLine(plain(a), "↕─ MAL_Win_Alpha [v9 published] ─") || hasLine(plain(a), "draft]") || hasLine(plain(a), "edited, not saved") || !hasLine(plain(a), "[update v9]") {
		t.Fatalf("after a details save:\n%s", strings.Join(plain(a), "\n"))
	}
	// A new name is the same rule: one row, under the new name, and the
	// cursor stays on it.
	namedRows := func() int {
		n := 0
		for _, l := range plain(a) {
			if strings.Contains(l, "MAL_Win_Alpha") && !strings.Contains(l, "↕─") && !strings.Contains(l, "rule MAL_Win_Alpha") {
				n++
			}
		}
		return n
	}
	named := namedRows()
	pressDrain(a, "enter")
	a.textEdit.ed.SetCursor(1)
	pressDrain(a, "home")
	for range len("rule MAL_Win_Alpha") {
		pressDrain(a, "right")
	}
	pressDrain(a, "_", "X", "esc")
	settle()
	if !hasLine(plain(a), "  1  rule MAL_Win_Alpha_X") || !hasLine(plain(a), "[save details]") {
		t.Fatalf("a rename's buttons:\n%s", strings.Join(plain(a), "\n"))
	}
	pressDrain(a, "g", "w")
	settle()
	if e, _ := v.CursorEntry(); e.Rule != "MAL_Win_Alpha_X" || !strings.Contains(a.status, "renamed MAL_Win_Alpha → MAL_Win_Alpha_X") {
		t.Fatalf("after a rename the cursor is on %q (%q)", e.Rule, a.status)
	}
	if !hasLine(plain(a), "↕─ MAL_Win_Alpha_X [v9 published] ─") || namedRows() != named || len(pub.promotes) != n+1 {
		t.Fatalf("after a rename (%d rows named MAL_Win_Alpha, were %d):\n%s", namedRows(), named, strings.Join(plain(a), "\n"))
	}
	// Back to its name, for the steps below.
	pressDrain(a, "enter")
	a.textEdit.ed.SetCursor(1)
	pressDrain(a, "home")
	for range len("rule MAL_Win_Alpha_X") {
		pressDrain(a, "right")
	}
	pressDrain(a, "backspace", "backspace", "esc")
	settle()
	pressDrain(a, "g", "w")
	settle()
	if e, _ := v.CursorEntry(); e.Rule != "MAL_Win_Alpha" {
		t.Fatalf("renamed back: the cursor is on %q (%q)", e.Rule, a.status)
	}
	// g W updates the published version under its number, when what the
	// rule matches was edited.
	pressDrain(a, "enter")
	a.textEdit.ed.SetCursor(6)
	pressDrain(a, "end", "space", "a", "n", "d", "space", "t", "r", "u", "e", "esc")
	settle()
	pressDrain(a, "g", "W")
	if len(pub.promotes) != n+2 || !pub.promotes[n+1].KeepVersion || pub.saves[len(pub.saves)-1] != "MAL_Win_Alpha keep=true" {
		t.Fatalf("g W: %+v %v (%q)", pub.promotes[n:], pub.saves, a.status)
	}
	settle()
	// A click on the drawer's text types at that place.
	row := slices.IndexFunc(plain(a), func(l string) bool { return strings.Contains(l, "│  1  rule MAL_Win_Alpha") })
	cr, _ := a.layout.Rect(PanelCenter)
	clickDrain(a, cr.X+1+5+5, row, tea.MouseLeft)
	if a.textEdit == nil {
		t.Fatalf("a click on the drawer's text: %q", a.status)
	}
	if line, col := a.textEdit.ed.Cursor(); line != 1 || col != 6 {
		t.Errorf("click cursor %d:%d", line, col)
	}
	pressDrain(a, "esc")
	// [+ new rule] begins a rule in progress, with no tab.
	x, y = chipAt(t, a, "[R test all]", "[+ new rule]") // the header's buttons, on its row or the next
	clickDrain(a, x, y, tea.MouseLeft)
	if a.Tabs() != 1 || !a.wizTab().scratch {
		t.Fatalf("[+ new rule]: %d tabs, scratch %v (%q)", a.Tabs(), a.wizTab().scratch, a.status)
	}
	pressDrain(a, "esc", "esc", "w", "q") // leave the editor, close the rule
	if len(a.ruleTabs()) != 0 {
		t.Fatalf("the rule did not close: %d rules (%q)", len(a.ruleTabs()), a.status)
	}
	// [open sample] on a rule whose reference is the open sample selects
	// the rule in it.
	pressDrain(a, "L")
	a.LibraryView().SelectRule("MAL_Win_Alpha")
	pressDrain(a, "O")
	if a.sel.key != "yara:prod/SB_Condition" {
		t.Fatalf("O selected %q (%q)", a.sel.key, a.status)
	}
	// O: a stored reference opens in a new tab with its rule selected.
	pressDrain(a, "L")
	a.LibraryView().SelectRule("MAL_Lnx_Charlie")
	pressDrain(a, "O")
	if len(a.samples) != 2 || a.buf.ID != stored || a.sel.key != "yara:prod/MAL_Lnx_Charlie" {
		t.Fatalf("O: %d tabs, %v, key %q (%q)", len(a.samples), a.buf.ID, a.sel.key, a.status)
	}
	pressDrain(a, "g", "t") // back to the first tab
	if a.buf.ID == stored {
		pressDrain(a, "g", "T")
	}

	// R tests every rule, holding the probes; the library reloads.
	pressDrain(a, "L")
	before := pub.libraries
	pressDrain(a, "R")
	if len(pub.testAlls) != 1 || pub.holds[len(pub.holds)-1] != 1 || fp.holds != 0 {
		t.Fatalf("R: %d runs, holds %v, after %d", len(pub.testAlls), pub.holds, fp.holds)
	}
	if a.status != "tested 3 published rules: 1 pass · 1 untested · 1 fail or undecided" || pub.libraries != before+1 {
		t.Fatalf("after R: %q, %d loads", a.status, pub.libraries-before)
	}

	// U disables the rule where it is: one press, and the rule stays in
	// the list, marked off, with [enable] where [disable] was.
	a.LibraryView().SelectRule("MAL_Mac_Echo")
	pressDrain(a, "U")
	if !slices.Equal(pub.switches, []string{"off:MAL_Mac_Echo"}) || !strings.HasPrefix(a.status, "disabled MAL_Mac_Echo: still saved here") {
		t.Fatalf("U: %v %q", pub.switches, a.status)
	}
	if !a.LibraryView().SelectRule("MAL_Mac_Echo") || !hasLine(plain(a), "MAL_Mac_Echo    off") || !hasLine(plain(a), "[enable]") {
		t.Fatalf("a disabled rule left the list or is not marked off:\n%s", strings.Join(plain(a), "\n"))
	}
	// U again enables it.
	pressDrain(a, "U")
	if !slices.Equal(pub.switches, []string{"off:MAL_Mac_Echo", "on:MAL_Mac_Echo"}) || !strings.HasPrefix(a.status, "enabled MAL_Mac_Echo: it matches again, on 9 files") {
		t.Fatalf("U again: %v %q", pub.switches, a.status)
	}
	// The button.
	x, y = chipAt(t, a, "MAL_Lnx_Charlie", "[disable]")
	clickDrain(a, x, y, tea.MouseLeft)
	x, y = chipAt(t, a, "MAL_Lnx_Charlie", "[enable]")
	clickDrain(a, x, y, tea.MouseLeft)
	if got := pub.switches[2:]; !slices.Equal(got, []string{"off:MAL_Lnx_Charlie", "on:MAL_Lnx_Charlie"}) {
		t.Fatalf("buttons: %v (%q)", got, a.status)
	}

	// g U twice moves a rule back to drafts; the first arms it. The rule
	// is still listed, as a draft, and has nothing to disable.
	a.LibraryView().SelectRule("MAL_Mac_Echo")
	pressDrain(a, "g", "U")
	if len(pub.unpubs) != 0 || !strings.Contains(a.status, "g U again moves MAL_Mac_Echo back to drafts") || !hasLine(plain(a), "g U again: back to drafts") {
		t.Fatalf("first g U: %q", a.status)
	}
	pressDrain(a, "g", "U")
	if !slices.Equal(pub.unpubs, []string{"MAL_Mac_Echo"}) || !strings.HasPrefix(a.status, "MAL_Mac_Echo is a draft again") {
		t.Fatalf("second g U: %v %q", pub.unpubs, a.status)
	}
	if !a.LibraryView().SelectRule("MAL_Mac_Echo") || !hasLine(plain(a), "MAL_Mac_Echo    draft") {
		t.Fatalf("a rule moved to drafts left the list:\n%s", strings.Join(plain(a), "\n"))
	}
	pressDrain(a, "U")
	if len(pub.switches) != 4 || !strings.Contains(a.status, "is a draft") {
		t.Fatalf("U on a draft: %v %q", pub.switches, a.status)
	}
	// g D twice discards the draft, and only a draft.
	pressDrain(a, "g", "D")
	if len(pub.discards) != 0 || !strings.Contains(a.status, "g D again deletes the draft MAL_Mac_Echo") {
		t.Fatalf("first g D: %q", a.status)
	}
	pressDrain(a, "g", "D")
	if !slices.Equal(pub.discards, []string{"MAL_Mac_Echo"}) || a.LibraryView().SelectRule("MAL_Mac_Echo") {
		t.Fatalf("second g D: %v %q", pub.discards, a.status)
	}
	a.LibraryView().SelectRule("MAL_Lnx_Charlie")
	pressDrain(a, "g", "D")
	if len(pub.discards) != 1 || !strings.Contains(a.status, "is published: U disables it") {
		t.Fatalf("g D on a published rule: %q", a.status)
	}

	// The entry menu.
	row = slices.IndexFunc(plain(a), func(l string) bool { return strings.Contains(l, "MAL_Win_Alpha  ") })
	cr, _ = a.layout.Rect(PanelCenter)
	a.Update(tea.MouseClickMsg{X: cr.X + 4, Y: row, Button: tea.MouseRight})
	a.Render()
	open, items := a.MenuOpen()
	want := []string{"Edit the rule (type in the drawer)", "Save as a new version (a draft)", "Update the published version", "Test this rule's text",
		"Work on a copy (hit lists, A/B)", "Open its reference sample", "Pivot on the rule", "Test every published rule",
		"Time each published rule (profile)", "Import rules from a file or folder…", "Filter the rules (type to narrow)…", "Sort the rules: next order", "Next grouping", "Disable (stays saved, matches nothing)", "Move back to drafts…"}
	if !open || len(items) < len(want) || !slices.Equal(items[:len(want)], want) {
		t.Fatalf("menu %v %v", open, items)
	}
	press(a, "esc")

	// ":library" in the palette.
	pressDrain(a, "1")
	press(a, ":")
	typeText(a, "library")
	pressDrain(a, "enter")
	if !a.libShown() {
		t.Errorf("':library' did not show the library (%q)", a.status)
	}
}

// TestLibraryNoHome: without a home the view says so and R and U refuse.
func TestLibraryNoHome(t *testing.T) {
	a := newEvidenceApp(t, fixtureSample(), 98, 22, nil)
	pressDrain(a, "L")
	if !hasLine(plain(a), "no staticbench home: there is no prod ru") {
		t.Fatalf("view:\n%s", strings.Join(plain(a), "\n"))
	}
	pressDrain(a, "R")
	if !strings.Contains(a.status, "no staticbench home") {
		t.Errorf("R: %q", a.status)
	}
	pressDrain(a, "1", "R")
	if !strings.Contains(a.status, "the library is not open here") {
		t.Errorf("R outside: %q", a.status)
	}
	if a.LibraryView() == nil {
		t.Fatal("no view")
	}
}

func TestGoldenLibrary(t *testing.T) {
	goldenEvidence(t, "library", func(a *App) {
		a.publisher = &fakePublisher{entries: libEntries(a.buf.ID, evidence.BufferID{0xee})}
		pressDrain(a, "L", "j")
		a.Render()
	})
}

// libRules are the rules the Library lists, top to bottom.
func libRules(a *App) []string {
	var out []string
	for _, l := range plain(a) {
		fs := strings.Fields(l)
		for i, f := range fs {
			if i > 0 && strings.HasPrefix(f, "MAL_") && slices.Contains([]string{"✓", "✗", "~"}, strings.TrimLeft(fs[i-1], "│▸")) {
				out = append(out, f)
				break
			}
		}
	}
	return out
}

// TestLibraryFilterSort: / narrows the Library to the rules that hold
// every word typed (in a name, a tag, a description, the rule's
// text), with no file open too; s and a click on a column heading sort
// the rules, and a second click reverses; grouped by nothing the library
// is one sorted list.
func TestLibraryFilterSort(t *testing.T) {
	a := newEvidenceApp(t, fixtureSample(), 160, 48, nil)
	withCases(t, a)
	fp := &fakeProber{}
	a.probes.init(fp)
	a.publisher = &fakePublisher{fp: fp, entries: libEntries(a.buf.ID, evidence.BufferID{1})}
	pressDrain(a, "L")
	v := a.LibraryView()
	all := []string{"MAL_Lnx_Charlie", "MAL_Mac_Echo", "MAL_Win_Alpha"}
	if got := libRules(a); !slices.Equal(got, all) {
		t.Fatalf("the library lists %v", got)
	}
	// The filter: a word of a rule's text, then two words of two fields.
	press(a, "/")
	typeText(a, "gate")
	if got := libRules(a); !slices.Equal(got, []string{"MAL_Win_Alpha"}) || !hasLine(plain(a), "RULES · 1 of 3 rules") || !hasLine(plain(a), "/ gate▏") {
		t.Errorf("filter gate: %v\n%s", got, strings.Join(plain(a), "\n"))
	}
	press(a, "ctrl+u")
	typeText(a, "t1055 CHARLIE")
	press(a, "enter")
	if got := libRules(a); !slices.Equal(got, []string{"MAL_Lnx_Charlie"}) || v.Filter() != "t1055 CHARLIE" || !hasLine(plain(a), "RULE SET prod · 1") {
		t.Errorf("filter of two words: %v (%q)", got, v.Filter())
	}
	if e, ok := v.CursorEntry(); !ok || e.Rule != "MAL_Lnx_Charlie" {
		t.Errorf("the cursor is on %q", e.Rule)
	}
	press(a, "/")
	typeText(a, "zzz")
	if got := libRules(a); len(got) != 0 || !hasLine(plain(a), "no rule holds") {
		t.Errorf("a filter nothing holds lists %v", got)
	}
	press(a, "esc")
	if got := libRules(a); !slices.Equal(got, all) || v.Filter() != "" {
		t.Errorf("Esc left %v (%q)", got, v.Filter())
	}
	// Grouped by nothing: one list. s sorts by malware matches next.
	press(a, "]", "l", "]", "l")
	if got := libRules(a); !hasLine(plain(a), "grouped by [nothing]") || hasLine(plain(a), "RULE SET ") ||
		!slices.Equal(got, []string{"MAL_Lnx_Charlie", "MAL_Mac_Echo", "MAL_Win_Alpha"}) {
		t.Errorf("one list by name: %v", got)
	}
	press(a, "s")
	if got := libRules(a); !slices.Equal(got, []string{"MAL_Win_Alpha", "MAL_Lnx_Charlie", "MAL_Mac_Echo"}) || !strings.Contains(a.Status(), "sorted by malware matches") ||
		!hasLine(plain(a), "mal▾") {
		t.Errorf("s: %v (%q)", got, a.Status())
	}
	// A click on the good heading sorts by goodware matches; again reverses.
	x, y := chipAt(t, a, "state ", "good")
	click(a, x, y)
	if got := libRules(a); got[0] != "MAL_Lnx_Charlie" || !hasLine(plain(a), "good▾") {
		t.Errorf("a click on good: %v", got)
	}
	x, y = chipAt(t, a, "state ", "good")
	click(a, x, y)
	if got := libRules(a); got[2] != "MAL_Lnx_Charlie" || !hasLine(plain(a), "good▴") {
		t.Errorf("a second click on good: %v", got)
	}
	// State: the failing rule first.
	v.SetSort(3) // library.SortState
	if got := libRules(a); !slices.Equal(got, []string{"MAL_Lnx_Charlie", "MAL_Mac_Echo", "MAL_Win_Alpha"}) {
		t.Errorf("by state: %v", got)
	}

	// With no file open the Library is filtered all the same.
	b := newApp(t, 160, 48)
	b.publisher = &fakePublisher{fp: fp, entries: libEntries(evidence.BufferID{2}, evidence.BufferID{1})}
	pressDrain(b, "L")
	if ok, why := b.Can("view.filter", Args{}); !ok {
		t.Fatalf("no filter with no file open: %s", why)
	}
	press(b, "/")
	typeText(b, "echo")
	if got := libRules(b); !slices.Equal(got, []string{"MAL_Mac_Echo"}) {
		t.Errorf("with no file open the filter lists %v\n%s", got, strings.Join(plain(b), "\n"))
	}
}
