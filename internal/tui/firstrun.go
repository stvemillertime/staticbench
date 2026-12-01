package tui

// The first frame of an empty home: the center says the app
// works with no corpus and lists the first steps, each a click or Enter
// away: open a file, then the whole path that gives evidence its counts
// (add a corpus, ingest it, analyze it, build the chaff filter), then a
// first rule. A step is dropped once it is done. What is done is read
// in a job: the corpora from the index, the rules from prod. Under the
// steps is what start-up could not set up (SettingsOptions.Startup).

import (
	"fmt"

	tea "charm.land/bubbletea/v2"

	"staticbench/internal/index"
	"staticbench/internal/tui/views"
	"staticbench/internal/tui/views/welcome"
)

// firstRunMsg says what of a new home is set up.
type firstRunMsg struct {
	corpora, rules int
	// files are the corpora's files, unread the ones no engine has
	// analyzed, good the goodware corpora (the chaff filter is built
	// from them).
	files, unread, good int
}

// firstRunOf counts the corpora for the welcome view's steps.
func firstRunOf(cs []index.CorpusStat, rules int) firstRunMsg {
	// A corpus is one the analyst added, of malware or of goodware: the
	// corpus of opened files, which the first open makes, gives no counts.
	m := firstRunMsg{rules: rules}
	for _, c := range cs {
		if c.Polarity != index.Mal && c.Polarity != index.Good {
			continue
		}
		m.corpora++
		m.files += c.Files
		m.unread += c.Unindexed
		if c.Polarity == index.Good {
			m.good++
		}
	}
	return m
}

// firstRunCmd reads the home's corpora and prod rules, for the welcome
// view's steps; nil when a sample is open.
func (a *App) firstRunCmd() tea.Cmd {
	if a.buf != nil || a.welcomeView() == nil {
		return nil
	}
	up, dir, ctx := a.set.opts.Upkeep, a.set.opts.Home.Rulesets, a.jobCtx()
	return func() tea.Msg {
		var cs []index.CorpusStat
		if up != nil {
			cs, _ = up.Corpora(ctx)
		}
		rules := 0
		if rs, ok := countRules(dir); ok {
			rules = rs.Rules
		}
		return firstRunOf(cs, rules)
	}
}

// welcomeView is the empty workbench's welcome view, or nil.
func (a *App) welcomeView() *welcome.View {
	if p := a.panels[PanelCenter]; p != nil {
		for _, v := range p.Views {
			if w, ok := v.(*welcome.View); ok {
				return w
			}
		}
	}
	return nil
}

// applyFirstRun lists the steps not done yet. Opening a file is always
// one: the welcome view is drawn only with no file open.
func (a *App) applyFirstRun(m firstRunMsg) {
	w := a.welcomeView()
	if w == nil {
		return
	}
	w.SetSteps(firstSteps(m, a.chaffOn))
	notes := make([]welcome.Notice, len(a.set.opts.Startup))
	for i, n := range a.set.opts.Startup {
		notes[i] = welcome.Notice{What: n.What, Why: n.Why}
	}
	w.SetNotices(notes)
}

// firstSteps are the steps not done yet, in the order they are done:
// a file first (it needs nothing), then the corpus path one step at a
// time (the next step is named only when the one before it is done),
// then a rule. Settings → CORPORA ingests and analyzes a folder it
// adds; the chaff filter is built in a shell.
func firstSteps(m firstRunMsg, chaff bool) []welcome.Step {
	steps := []welcome.Step{{Text: "open a file to triage: it needs nothing else", Key: "o", Act: "file.open"}}
	settings := func(text string) { steps = append(steps, welcome.Step{Text: text, Key: ",", Act: "settings.open"}) }
	switch {
	case m.corpora == 0:
		settings("add a corpus: a folder of malware or goodware (Settings → CORPORA). Adding it ingests it, then analyzes it; then build chaff")
	case m.files == 0:
		settings("ingest: your corpora hold no files yet. Settings → CORPORA looks through a corpus's folder (or: staticbench corpus ingest <name>)")
	case m.unread > 0:
		settings(fmt.Sprintf("analyze: %s not been read by YARA-X yet, so counts are short (Settings → CORPORA, or: staticbench corpus analyze)",
			pluralIrr(m.unread, "corpus file has", "corpus files have")))
	case !chaff && m.good == 0:
		settings("add a goodware corpus: the chaff filter, which dims strings common in clean files, is built from one (Settings → CORPORA)")
	case !chaff:
		steps = append(steps, welcome.Step{Text: "build chaff, so strings common in goodware are dimmed. In a shell: staticbench chaff build (then start staticbench again)"})
	}
	if m.rules == 0 {
		steps = append(steps, welcome.Step{Text: "write a first rule and publish it to prod (P in the wizard)", Key: "ctrl+n", Act: "rule.new"})
	}
	return steps
}

// welcomeJump is Enter or a click on a first step: it runs the step.
func (a *App) welcomeJump(args Args) (tea.Cmd, bool) {
	w, ok := a.panels[a.target(args)].view().(*welcome.View)
	if !ok {
		return nil, false
	}
	st, ok := w.Cursor()
	if args.Point {
		st, ok = w.StepAt(views.Point{X: args.X, Y: args.Y})
	}
	if !ok {
		return nil, true
	}
	if st.Act == "" { // a step done in a shell: say it whole, where it can be read and copied
		a.status = st.Text
		return nil, true
	}
	return a.Run(CommandID(st.Act), Args{}), true
}
