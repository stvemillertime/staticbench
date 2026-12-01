package tui

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"

	"staticbench/internal/cases"
	"staticbench/internal/evidence"
	"staticbench/internal/finder"
	"staticbench/internal/rulesets"
	"staticbench/internal/ruletest"
	wizview "staticbench/internal/tui/views/wizard"
	"staticbench/internal/wizard"
	"staticbench/internal/wizard/wizhome"
)

// waitFor pumps the bus and the queued commands until cond holds.
func waitFor(t *testing.T, h *recipeHarness, what string, cond func() bool) {
	t.Helper()
	deadline := time.After(90 * time.Second)
	for {
		_, c := h.a.Update(struct{}{})
		drain(h.a, c)
		if cond() {
			h.a.Render()
			return
		}
		select {
		case m := <-h.ch:
			drain(h.a, func() tea.Msg { return m })
		case <-deadline:
			t.Fatalf("%s: timed out (status %q)", what, h.a.Status())
		case <-time.After(20 * time.Millisecond):
		}
	}
}

// TestClusterDoneWhen:
// finder rows become a cluster rule that compiles
// against the prelude, matches every selected member and no goodware
// fixture, and publishes with its test file. The corpora are gen.Cluster
// ingested and analyzed by the real pipeline; the wizard's home, the
// tester and the publisher are the real ones, over the real YARA-X.
func TestClusterDoneWhen(t *testing.T) {
	const n = 5
	w := newClusterWorld(t, n)
	w.publish = true
	h := w.app(t, w.c.Members[0])
	a := h.a
	tab := a.sampleTab

	// The group's corpus builds, picked from a pivot on the Rich hash,
	// and what the five share.
	runQueued(a, "pivot.open", Args{Key: featureWith(t, a, "feature:sb.pe.rich.hash=").Key})
	pressDrain(a, "a")
	runQueued(a, "finder.open", Args{})
	finderDone(t, h)
	f := &tab.fnd
	if f.err != nil || f.res == nil || f.res.N != n {
		t.Fatalf("finder: %v %+v", f.err, f.res)
	}
	rows := f.rows
	// The planted function's n-gram: a row inside it in the open sample.
	var fn *finder.Item
	codeLo, codeHi := w.c.CodeAt[0], w.c.CodeAt[0]+int64(len(w.c.Code))
	for i := range rows {
		it := &rows[i]
		if it.Kind != finder.KindGram || it.Cover != n {
			continue
		}
		if _, sp, ok := a.finderLocate(tab, it); ok && sp.Offset >= codeLo && sp.Offset+sp.Length <= codeHi && strings.Contains(it.Pattern.Hex(), "?") {
			fn = it
			break
		}
	}
	if fn == nil {
		t.Fatal("no masked n-gram of the planted function among the rows")
	}
	imphash := featureWith(t, a, "feature:pe.imphash=").Key
	a.focus = PanelCenter
	for _, id := range []string{"s:" + w.c.String, fn.ID, imphash, "s:" + w.c.Partial} {
		i, _ := commonRow(rows, id)
		if i < 0 {
			t.Fatalf("no row %s", id)
		}
		runQueued(a, "view.top", Args{})
		for range i {
			pressDrain(a, "j")
		}
		pressDrain(a, "space")
	}
	pressDrain(a, "c")
	if len(a.CartItems()) != 4 {
		t.Fatalf("%d cart items after c (%q)", len(a.CartItems()), a.Status())
	}
	// The case keeps what the finder knew: the four pinned builds with
	// their format and size, and which of them has which row.
	cl := tab.cs.kase.Cluster
	if cl == nil || len(cl.Members) != n-1 || len(cl.Rows) != 4 {
		t.Fatalf("the case's cluster: %+v", cl)
	}
	last := w.drift[n-2]
	for _, m := range cl.Members {
		if m.Format != "pe" || m.Size == 0 {
			t.Errorf("cluster member %+v", m)
		}
	}
	partial := 0
	for _, r := range cl.Rows {
		switch {
		case r.Of != n:
			t.Errorf("row %+v: of %d", r, r.Of)
		case r.Cover == n-1:
			partial++
			if len(r.Members) != n-2 || slices.Contains(r.Members, last) {
				t.Errorf("the partial string's row lists %d members, the last build among them: %v", len(r.Members), slices.Contains(r.Members, last))
			}
		case len(r.Members) != n-1:
			t.Errorf("row %+v: %d members", r, len(r.Members))
		}
	}
	if partial != 1 {
		t.Errorf("%d rows that one build lacks, want the partial string's", partial)
	}

	// --- the wizard: the finder's rows choose cluster ---
	runQueued(a, "wizard.open", Args{})
	waitFor(t, h, "the wizard's lint", func() bool {
		d, _, _ := a.Wizard()
		return d != nil && a.wiz.linted && !a.wiz.linting && a.wiz.lintVer == a.wiz.ver
	})
	d, r, lint := a.Wizard()
	if d.Template != wizard.FinderCluster {
		t.Fatalf("template %s, want cluster", d.Template)
	}
	if !lint.Compiles {
		t.Fatalf("the rule does not compile against the prelude: %+v\n%s", lint.Findings, r.Text)
	}
	if strings.Contains(r.Text, "import ") {
		t.Errorf("the rule carries an import line:\n%s", r.Text)
	}
	// The name follows the sample.
	if want := fmt.Sprintf("MAL_Win_%x", tab.buf.ID[:4]); r.Name != want {
		t.Errorf("name %s, want %s", r.Name, want)
	}
	// Two strings and the masked function counted, with the largest N
	// every build reaches: the last build lacks the partial string, so 2
	// of 3. The imphash, which every build has, is a condition.
	if r.Counted != 3 || r.N != 2 || !strings.Contains(r.Cond, "2 of ($s1, $s2, $h1)") || !strings.Contains(r.Cond, "pe.imphash() ==") {
		t.Fatalf("counted %d, N %d:\n%s", r.Counted, r.N, r.Text)
	}
	if !strings.Contains(r.Text, "{ "+fn.Pattern.Hex()+" }") {
		t.Errorf("the rule's hex is not the finder's masked pattern {%s}:\n%s", fn.Pattern.Hex(), r.Text)
	}
	if r.Guard != "is_pe" || r.Shape.Pinned != n-1 || r.Size <= 0 {
		t.Errorf("guard %q, size %d, shape %+v", r.Guard, r.Size, r.Shape)
	}
	if c := r.Cover; c.Members != n || c.Tuned != 2 || len(c.Short) != 0 || r.FinderWarning() != "" {
		t.Errorf("cover %+v", c)
	}
	oneColumn(a)
	frame := ansi.Strip(a.Render())
	for _, want := range []string{"cluster", "cluster of 5 (this sample and 4 pinned): every member has at least 2 of the 3 counted finder rows", "4 pinned by the finder", "2 of 3"} {
		if !strings.Contains(frame, want) {
			t.Errorf("the wizard lacks %q:\n%s", want, frame)
		}
	}
	// All of them would leave the last build out, and the wizard says so.
	runQueued(a, "wizard.n", Args{Step: 1})
	if _, r2, _ := a.Wizard(); r2.N != 3 || len(r2.Cover.Short) != 1 || r2.Cover.Short[0].SHA256 != last {
		t.Errorf("3 of 3: N %d, short %+v", r2.N, r2.Cover.Short)
	}
	if frame := ansi.Strip(a.Render()); !strings.Contains(frame, "the rule leaves out 1 member") {
		t.Errorf("no warning at 3 of 3:\n%s", frame)
	}
	runQueued(a, "wizard.n", Args{Step: -1})
	// The template cycles like the others and comes back.
	runQueued(a, "wizard.template", Args{Step: 1})
	if d, _, _ := a.Wizard(); d.Template != wizard.StringsNofM {
		t.Errorf("after cluster: %s", d.Template)
	}
	runQueued(a, "wizard.template", Args{Step: -1})
	if d, r2, _ := a.Wizard(); d.Template != wizard.FinderCluster || r2.N != 2 {
		t.Fatalf("back on cluster: %s, N %d", d.Template, r2.N)
	}

	// --- the test: every selected member, no goodware ---
	wizRetype(a, func(s string) string {
		return wizMetaLine(s, "description", `"Drift builds: their mutex, beacon format and key mixer"`)
	})
	_, r, _ = a.Wizard()
	name := r.Name
	pressDrain(a, "T")
	waitFor(t, h, "the rule test", func() bool {
		rep, running := a.TestReport()
		return rep != nil && !running && rep.Corpus
	})
	rep, _ := a.TestReport()
	rr := rep.Rule(name)
	if rr == nil || rr.Sample == nil || !rr.Sample.Matched {
		t.Fatalf("the open sample does not match: %+v (%q)", rr, a.Status())
	}
	want := sortedIDs(append([]evidence.BufferID{a.buf.ID}, w.drift...))
	var matched []string
	for _, u := range rr.Units {
		if !u.Match || !u.Matched || !u.Pass {
			t.Errorf("reference %s: match %v matched %v pass %v %v", u.Ref.SHA256, u.Match, u.Matched, u.Pass, u.Why)
		}
		matched = append(matched, u.Ref.SHA256)
	}
	slices.Sort(matched)
	if !slices.Equal(matched, want) {
		t.Errorf("the unit test matched %v, want the sample and the four pinned builds %v", matched, want)
	}
	m := rr.Metrics
	if m.TPFiles != n-1 || m.FPFiles != 0 {
		t.Errorf("corpora: %d TP, %d FP; want the group's %d builds and no goodware", m.TPFiles, m.FPFiles, n-1)
	}
	if rr.Verdict != ruletest.Pass {
		t.Errorf("verdict %s: %v", rr.Verdict, rr.Why)
	}

	// --- publish: the rule and its test file in prod ---
	pressDrain(a, "P")
	waitFor(t, h, "the promotion", func() bool { return a.PublishResult() != nil || a.wiz.pubErr != "" })
	res := a.PublishResult()
	if res == nil || !res.Published || res.Rule != name || res.Version != 1 {
		t.Fatalf("not published: %+v (%q, %q)", res, a.wiz.pubErr, a.Status())
	}
	prod := filepath.Join(w.paths.Rulesets, rulesets.ProdName)
	text, err := os.ReadFile(filepath.Join(prod, res.Prod))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"rule " + name, `status = "published"`, "2 of ($s1, $s2, $h1)", "pe.imphash() =="} {
		if !strings.Contains(string(text), want) {
			t.Errorf("the published rule lacks %q:\n%s", want, text)
		}
	}
	if strings.Contains(string(text), "import ") {
		t.Errorf("the published rule carries an import line:\n%s", text)
	}
	spec, ok, err := ruletest.Load(ruletest.TestPath(filepath.Join(prod, res.Prod), name))
	if err != nil || !ok {
		t.Fatalf("no test file beside the published rule: %v", err)
	}
	var refs []string
	for _, ref := range spec.Match {
		refs = append(refs, ref.SHA256)
	}
	slices.Sort(refs)
	if !slices.Equal(refs, want) {
		t.Errorf("the published test file's match references %v, want %v", refs, want)
	}
	testRel, _ := filepath.Rel(prod, ruletest.TestPath(filepath.Join(prod, res.Prod), name))
	if !slices.Contains(res.Files, res.Prod) || !slices.Contains(res.Files, testRel) {
		t.Errorf("committed files %v, want %s and %s", res.Files, res.Prod, testRel)
	}
	out, err := exec.CommandContext(context.Background(), "git", "-C", prod, "log", "-1", "--name-only", "--format=%s").Output()
	if err != nil || !strings.Contains(string(out), name) || !strings.Contains(string(out), testRel) {
		t.Errorf("prod's last commit: %v\n%s", err, out)
	}
	// The index has the new rule on the group's builds and nowhere else.
	prev, err := w.db.Prevalence(context.Background(), []string{"yara:prod/" + name})
	if err != nil {
		t.Fatal(err)
	}
	if p := prev["yara:prod/"+name]; p.MalFiles != n-1 || p.GoodFiles != 0 {
		t.Errorf("the published rule's prevalence: %+v, want %d malware and no goodware", p, n-1)
	}
}

// TestGoldenWizardCluster: the wizard on a cluster draft, over the
// fixture's three-item cart with a cluster of four pinned samples set in
// the case as the finder's c would: every one has the string and the
// imphash, one lacks the hex pattern, and the analyst asked for both
// counted rows, so the hint and the warning are both drawn.
func TestGoldenWizardCluster(t *testing.T) {
	goldenEvidence(t, "wizard_cluster", func(a *App) {
		a.wizOpts = wizview.Options{} // drawn as the wizard opens: the cart is one row
		withCases(t, a)
		a.wizHome = &wizhome.Home{Author: "sm"}
		wizardCart(t, a)
		c := a.cs.kase
		var ids []evidence.BufferID
		cl := &cases.Cluster{}
		for i := range 4 {
			var id evidence.BufferID
			id[0], id[1] = 0x9c, byte(i+1)
			ids = append(ids, id)
			cl.Member(cases.ClusterMember{ID: id, Format: "pe", Size: int64(40+30*i) << 10})
			c.Pin(id)
		}
		for i, f := range c.Items {
			has := ids
			if i == 1 {
				has = ids[:3] // the hex pattern: the last member lacks it
			}
			cl.Row(cases.ClusterRow{Item: f.ID, Members: has, Of: 5, Cover: len(has) + 1, BothWidths: i == 0})
		}
		c.Cluster = cl
		a.wiz.finderStale = true
		pressDrain(a, "W")
		d, r, _ := a.Wizard()
		if d.Template != wizard.FinderCluster || r.N != 1 {
			t.Fatalf("template %s, N %d", d.Template, r.N)
		}
		runQueued(a, "wizard.n", Args{Step: 1})
		cartItem(a, 1)
		a.Render()
	})
}
