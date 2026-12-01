package main

import (
	"fmt"
	"io"

	"staticbench/internal/triage"
)

// startNotes are what a command could not set up as it started and runs
// without: a settings file that does not read, a theme that is gone, a
// plugin that does not load. The TUI lists them in the Status ledger's
// startup step and on the welcome view, since its screen covers stderr;
// a headless command also says each on echo as it happens.
type startNotes struct {
	list []triage.Notice
	echo io.Writer
}

// warn keeps one: what it is about in a word or two, and why with what
// is in use instead.
func (n *startNotes) warn(what, why string) {
	n.list = append(n.list, triage.Notice{What: what, Why: why})
	if n.echo != nil {
		fmt.Fprintf(n.echo, "warning: %s: %s\n", what, why)
	}
}

// print says every one kept on w: for a TUI that did not start.
func (n *startNotes) print(w io.Writer) {
	for _, x := range n.list {
		fmt.Fprintf(w, "warning: %s: %s\n", x.What, x.Why)
	}
}
