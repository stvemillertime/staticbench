package tui

import (
	"context"
	"fmt"

	tea "charm.land/bubbletea/v2"

	"staticbench/internal/publish"
	"staticbench/internal/usererr"
)

// Import rules. Rules written somewhere else come into
// prod from the Rules page: [+ import…] (g J, the list's menu, the
// palette) asks for a .yar file or a folder of them, and a job copies
// each rule into prod/<name>/ as a file of its own (publish.Import). They
// are then rules like any other on this page. What prod could not take is
// in drafts with its reason, and the page's notes say how many.

func ruleImportCommands() []Command {
	return []Command{{
		ID: "library.import", Title: "Rules: import rules from a .yar file or a folder into prod, one rule per file…",
		Bindings: []Binding{{Keys: []string{"g J"}, Short: "Import rules…"}},
		Run:      (*App).cmdLibraryImport, Keep: true,
	}}
}

// libImportField is the one-line editor's field for the path to import.
const libImportField = "library:import"

// libImportedMsg is an import's report.
type libImportedMsg struct {
	Rep *publish.ImportReport
	Err error
}

func (a *App) cmdLibraryImport(args Args) tea.Cmd {
	if _, ok := a.libTarget(args); !ok {
		return nil
	}
	if a.publisher == nil {
		a.status = "no staticbench home: there is no prod rule set to import into"
		return nil
	}
	if a.lib.importing {
		a.status = "an import is running: wait for it"
		return nil
	}
	a.openWizEdit(libImportField, "a .yar file or a folder of them to import into prod", "")
	a.status = "type the path · Enter imports its rules into prod, one rule per file · Esc cancels"
	return nil
}

// importRules runs the import of the path typed, in a job.
func (a *App) importRules(value string) tea.Cmd {
	if value == "" {
		a.status = "no path typed"
		return nil
	}
	path, err := expandDir(value)
	if err != nil {
		a.status = "not imported: " + err.Error()
		return nil
	}
	pub := a.publisher
	if pub == nil || a.lib.importing {
		return nil
	}
	a.lib.importing = true
	a.lib.ver++
	a.status = "importing the rules of " + tilde(path) + " into prod…"
	run := func(ctx context.Context) tea.Msg {
		rep, err := pub.Import(ctx, publish.ImportRequest{Path: path})
		return libImportedMsg{Rep: rep, Err: err}
	}
	if a.bus != nil {
		a.bus.Go(a.jobCtx(), "import rules", func(ctx context.Context, send func(tea.Msg)) error {
			send(run(ctx))
			return nil
		})
		return nil
	}
	ctx := a.jobCtx()
	return func() tea.Msg { return run(ctx) }
}

// importNotesMax is how many of an import's reasons the page lists; the
// rest are counted. Every one is in its draft's first lines.
const importNotesMax = 6

func (a *App) applyLibImported(m libImportedMsg) {
	a.lib.importing = false
	a.lib.ver++
	if m.Err != nil {
		a.lib.imported = nil
		a.status = "not imported: " + usererr.Text(m.Err)
		return
	}
	r := m.Rep
	notes := []string{"import: " + r.Summary()}
	var why []string
	for _, d := range r.Drafts {
		why = append(why, "draft "+d.Rule+": "+d.Why)
	}
	for _, s := range r.Skipped {
		why = append(why, "skipped "+s.Rule+": "+s.Why)
	}
	why = append(why, r.Notes...)
	if len(why) > importNotesMax {
		why = append(why[:importNotesMax:importNotesMax], fmt.Sprintf("… and %d more: each draft says why in its first lines", len(why)-importNotesMax))
	}
	notes = append(notes, why...)
	a.lib.imported = notes
	a.status = "import: " + r.Summary()
	if n := len(r.Imported) + len(r.Updated); n > 0 {
		a.status += " · open files are scanned again · Settings' [re-index] gives the new rules their counts (the jobs tray cancels it)"
		a.rescanRules("", -1) // prod changed: the open files get its new hits
	}
	a.loadLibrary()
}
