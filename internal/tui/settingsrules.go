package tui

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	tea "charm.land/bubbletea/v2"

	"staticbench/internal/analyze"
	"staticbench/internal/config"
	"staticbench/internal/rulesets"
	"staticbench/internal/termsafe"
	"staticbench/internal/theme"
	"staticbench/internal/tui/layout"
	setview "staticbench/internal/tui/views/settings"
	"staticbench/internal/usererr"
)

// The rules on the Settings page. There is one rule
// set, prod: its line says how many rules it holds and when their matches
// were last indexed, with [re-index] (ctrl+r on the row: the corpora's
// "index now") to index them now. Nothing about rules is chosen here:
// every rule is on the Rules page, and rules written elsewhere get there
// by its Import rules….

// reindexJob is the jobs tray's name of the re-index.
const reindexJob = "re-index rules"

type (
	settingsReindexProgressMsg struct{ Line string }
	settingsReindexedMsg       struct {
		Stats analyze.Stats
		Err   error
	}
)

// onRulesRow reports whether the Settings cursor is on the rules' line.
func (a *App) onRulesRow(args Args) bool {
	v, ok := a.panels[a.target(args)].view().(*setview.View)
	return ok && v.CursorAct() == "rules"
}

// reindexRules indexes prod's matches over the analyzed samples, as a job
// the jobs tray lists and cancels, unless one is running.
func (a *App) reindexRules() tea.Cmd {
	s := &a.set
	if s.opts.Upkeep == nil {
		a.status = "no index is open: there is nothing to index into"
		return nil
	}
	if s.rsBusy != "" {
		a.status = "the rules are being indexed: " + s.rsBusy
		return nil
	}
	if a.compacting("the rules' indexing") {
		return nil
	}
	s.rsBusy = "indexing the rules' matches…"
	s.ver++
	a.status = "indexing the rules' matches over the analyzed samples (the jobs tray cancels it)…"
	up, b := s.opts.Upkeep, a.bus
	a.storJob(reindexJob, func(ctx context.Context) tea.Msg {
		st, err := up.Reindex(ctx, func(line string) {
			if b != nil {
				b.Publish(settingsReindexProgressMsg{Line: line})
			}
		})
		return settingsReindexedMsg{Stats: st, Err: err}
	}, func(err error) tea.Msg { return settingsReindexedMsg{Err: err} })
	return nil
}

func (a *App) applyReindexProgress(m settingsReindexProgressMsg) {
	s := &a.set
	if s.rsBusy == "" {
		return
	}
	s.rsBusy = m.Line
	s.ver++
	a.status = "rules: " + m.Line
}

func (a *App) applyReindexed(m settingsReindexedMsg) {
	s := &a.set
	s.rsBusy = ""
	s.ver++
	at := a.now().Format("15:04") + " · "
	switch {
	case errors.Is(m.Err, analyze.ErrInterrupted), errors.Is(m.Err, context.Canceled):
		// A pass writes as it goes: what it scanned is kept, and the next
		// re-index scans the rest.
		a.status = "re-index cancelled: the samples scanned so far are kept, and the next re-index scans the rest"
		s.rsLast = at + "cancelled"
		return
	case m.Err != nil:
		a.status = "rules not indexed: " + usererr.Text(m.Err)
		s.rsLast = at + "not indexed: " + usererr.Text(m.Err)
		return
	}
	st := m.Stats
	line := fmt.Sprintf("%d samples scanned, %d up to date", st.Analyzed, st.UpToDate)
	if r := st.Rules; r != nil && r.DroppedKeys > 0 {
		line += fmt.Sprintf(", %d deleted rules dropped", r.DroppedKeys)
	}
	s.rsLast = at + line
	a.status = "rules indexed: " + line + "; their matches' prevalence shows in Evidence"
	a.loadSettings()
}

// goneStatus is the start's status line about the rule sets an older
// ui.toml named (its scan, new_rules and [[rule_folder]]), "" with none:
// the first, and how many more Settings lists. It reads no disk; RULES'
// lines (goneRuleSetLines) say where each is.
func goneStatus(gone []config.GoneRuleSet, drafts bool) string {
	n := len(gone)
	if drafts {
		n++
	}
	if n == 0 {
		return ""
	}
	st := draftsNotScanned
	if len(gone) > 0 {
		st = termsafe.Line(gone[0].Name) + " is no longer a rule set: there is one, prod. Settings (RULES) says how to import it"
	}
	if n > 1 {
		st += fmt.Sprintf(" (and %d more there)", n-1)
	}
	return st
}

const draftsNotScanned = "drafts are no longer scanned on open: a draft matches in its own test (Rules page), and everywhere once it is published"

// goneRuleSetLines are RULES' lines about folders of rules that are not
// rule sets: each set an older ui.toml named (gone), with where to import
// it from or that its folder is not there; each other folder under
// rulesetsDir that holds rule files (it was a rule set too, and its rows
// left the index with the others'); and, with drafts, that drafts are no
// longer scanned on open. A name and a path are the analyst's own text.
// It reads the disk: call it off the UI goroutine.
func goneRuleSetLines(gone []config.GoneRuleSet, drafts bool, rulesetsDir string) []string {
	const how = "Import it on the Rules page ([+ import…]) and its rules are scanned and listed again"
	var out []string
	named := map[string]bool{rulesets.ProdName: true, rulesets.DraftsName: true}
	for _, g := range gone {
		named[g.Name] = true
		dir := g.Path
		if dir == "" && rulesetsDir != "" {
			dir = filepath.Join(rulesetsDir, g.Name)
		}
		name, at := termsafe.Line(g.Name), termsafe.Line(tilde(dir))
		switch fi, err := os.Stat(dir); {
		case dir == "":
			out = append(out, name+" is no longer a rule set: there is one, prod")
		case err != nil || !fi.IsDir():
			out = append(out, name+" is no longer a rule set, and its folder ("+at+") is not there: there is nothing to import")
		default:
			out = append(out, name+" ("+at+") is no longer a rule set: there is one, prod. "+how)
		}
	}
	if rulesetsDir != "" {
		ents, _ := os.ReadDir(rulesetsDir)
		for _, e := range ents {
			n := e.Name()
			dir := filepath.Join(rulesetsDir, n)
			if named[n] || strings.HasPrefix(n, ".") || strings.HasPrefix(n, "_") || !holdsRules(dir) {
				continue
			}
			out = append(out, termsafe.Line(n)+" ("+termsafe.Line(tilde(dir))+") is a folder of rules, not a rule set: import it on the Rules page ([+ import…]) and its rules are scanned and listed")
		}
	}
	if drafts {
		out = append(out, draftsNotScanned)
	}
	return out
}

// holdsRules reports whether dir (a folder, or a link to one) has a
// .yar or .yara file anywhere in it, hidden folders aside. It stops at
// the first, and after looking at a few thousand entries.
func holdsRules(dir string) bool {
	fi, err := os.Stat(dir)
	if err != nil || !fi.IsDir() {
		return false
	}
	if real, err := filepath.EvalSymlinks(dir); err == nil {
		dir = real
	}
	found, seen := false, 0
	_ = filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil //nolint:nilerr // what cannot be read holds no rule to import
		}
		if seen++; seen > 5000 {
			return filepath.SkipAll
		}
		if d.IsDir() {
			if p != dir && strings.HasPrefix(d.Name(), ".") {
				return filepath.SkipDir
			}
			return nil
		}
		if ext := strings.ToLower(filepath.Ext(d.Name())); ext == ".yar" || ext == ".yara" {
			found = true
			return filepath.SkipAll
		}
		return nil
	})
	return found
}

// rulesJob counts prod's rules and, with an index, reads when their
// matches were last indexed. It reads files; it runs in a job. ok is
// false when there is no prod folder yet.
func rulesJob(ctx context.Context, dir string, up Upkeep) (info ruleSetInfo, ok bool) {
	if info, ok = countRules(dir); !ok || up == nil {
		return info, ok
	}
	if at, err := up.RulesetsIndexed(ctx); err == nil {
		info.Indexed = at[rulesets.ProdName]
	}
	return info, true
}

// rulesRows are the rules' rows on the Settings page: the line with the
// count, [re-index] and when the matches were last indexed, then the
// re-index in flight or the last one's result.
func (a *App) rulesRows(rs ruleSetInfo, nameW int, cell func(string, int, theme.Role) setview.Seg, btn func(string, string) setview.Seg) []setview.Row {
	s := &a.set
	what := "your rules, in " + tilde(rs.Dir) + ": every one that is switched on is scanned on each file you open · the Rules page lists, edits and imports them"
	segs := []setview.Seg{
		cell("   "+rulesets.ProdName, nameW+3, theme.Text),
		{Text: plural(rs.Rules, "rule") + " in " + plural(rs.Files, "file") + " · ", Role: theme.Text},
	}
	if s.opts.Upkeep != nil {
		what += " · ctrl+r indexes their matches"
		segs = append(segs, btn("re-index", "reindex"), setview.Seg{Text: " indexed " + whenAt(rs.Indexed), Role: theme.Text})
	} else {
		segs = append(segs, setview.Seg{Text: "no index", Role: theme.Dim})
	}
	rows := []setview.Row{{Act: "rules", What: what, Segs: segs}}
	note := func(text string, role theme.Role) {
		rows = append(rows, setview.Row{Segs: []setview.Seg{{Text: strings.Repeat(" ", nameW+4) + text, Role: role}}})
	}
	switch {
	case s.rsBusy != "":
		note("now: "+s.rsBusy, theme.Uncommon)
	case s.rsLast != "":
		note("last index: "+s.rsLast, theme.Dim)
	}
	return rows
}

// onRulesLine and notOnRulesLine are the Settings menu's checks: ctrl+r indexes
// the rules' matches on their line, a corpus's new files elsewhere.
func onRulesLine(a *App, id layout.ID) (bool, string) {
	if a.onRulesRow(Args{Panel: id}) {
		return true, ""
	}
	return false, "the cursor is not on the rules' line (RULES)"
}

func notOnRulesLine(a *App, id layout.ID) (bool, string) {
	if a.onRulesRow(Args{Panel: id}) {
		return false, "on the rules' line this indexes their matches (the item below)"
	}
	return true, ""
}
