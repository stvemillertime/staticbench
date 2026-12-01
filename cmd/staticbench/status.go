package main

import (
	"fmt"
	"io"
	"strings"
	"time"

	"staticbench/internal/runlog"
	"staticbench/internal/session"
	"staticbench/internal/termsafe"
	"staticbench/internal/tui/views"
)

// printStatus is the ledger as text: every processor
// and subsystem of the open under its group, with its mark (✓ ok,
// ! partial, ✗ failed, – not applicable), what it produced and why it
// has less than all of it; a program's command line under its row; then
// how the strings divide by kind and source.
func printStatus(w io.Writer, steps []runlog.Step, strs *session.StringStats) {
	t := runlog.Count(steps)
	fmt.Fprintf(w, "STATUS  %d ok · %d partial · %d failed · %d n/a", t.OK, t.Partial, t.Failed, t.NA)
	if t.Running > 0 {
		fmt.Fprintf(w, " · %d not finished", t.Running)
	}
	fmt.Fprintln(w)
	group := ""
	for _, s := range steps {
		if s.Group != group {
			group = s.Group
			fmt.Fprintf(w, "  %s\n", strings.ToUpper(group))
		}
		pad := "    "
		if s.Parent != "" {
			pad = "      "
		}
		fmt.Fprintf(w, "%s%s\n", pad, statusLine(s))
		if len(s.Cmd) > 0 {
			fmt.Fprintf(w, "%s    $ %s\n", pad, termsafe.Line(s.CmdLine()))
			if len(s.Env) > 0 {
				fmt.Fprintf(w, "%s    env: %s\n", pad, termsafe.Line(strings.Join(s.Env, ", ")))
			}
		}
	}
	if strs != nil && strs.Unique > 0 {
		printStringStats(w, *strs)
	}
}

// statusLine is one step: mark, label with its version, count, the rest.
func statusLine(s runlog.Step) string {
	name := s.Label
	if s.Version != "" && s.Parent == "" && (s.Impl == "strx" || len(s.Cmd) > 0 || s.Exit != "") {
		// flogg's version says its name already ("flogg 0.1.0-dev").
		if v, ok := strings.CutPrefix(s.Version, s.Label+" "); ok {
			name += " " + v
		} else {
			name += " " + s.Version
		}
	}
	var parts []string
	if s.Counted {
		parts = append(parts, views.Commas(s.Count)+" "+s.Unit)
	}
	if s.Why != "" {
		parts = append(parts, s.Why)
	}
	if s.Exit != "" && s.Exit != "0" {
		parts = append(parts, "exit "+s.Exit)
	}
	if s.Cached {
		parts = append(parts, "from the result cache")
	}
	if s.Elapsed >= time.Millisecond {
		parts = append(parts, s.Elapsed.Round(time.Millisecond).String())
	}
	return termsafe.Line(fmt.Sprintf("%s %-22s %s", s.State.Glyph(), name, strings.Join(parts, " · ")))
}

// printStringStats is the strings by kind and source: each cell the
// strings of that kind the source found, "only" the ones no other source
// did. A string two sources found is in both columns and listed once.
func printStringStats(w io.Writer, st session.StringStats) {
	fmt.Fprintf(w, "  STRINGS BY SOURCE  %s found · %s unique, each listed once · %s found by 2+ sources\n",
		views.Commas(st.Found), views.Commas(st.Unique), views.Commas(st.Many))
	row := func(head string, total string, cells []string) {
		fmt.Fprintf(w, "    %-8s %9s", head, total)
		for _, c := range cells {
			fmt.Fprintf(w, " %10s", c)
		}
		fmt.Fprintln(w)
	}
	names := make([]string, len(st.Sources))
	for i, s := range st.Sources {
		names[i] = s.Name
	}
	row("", "all", names)
	num := func(n int) string {
		if n == 0 {
			return "–"
		}
		return views.Commas(n)
	}
	for _, k := range st.Kinds {
		cells := make([]string, len(k.By))
		for i, n := range k.By {
			cells[i] = num(n)
		}
		row(k.Kind, num(k.Total), cells)
	}
	found, only := make([]string, len(st.Sources)), make([]string, len(st.Sources))
	for i, s := range st.Sources {
		found[i], only[i] = num(s.Found), num(s.Only)
	}
	row("found", num(st.Unique), found)
	row("only", "", only)
	for _, p := range st.Pairs {
		fmt.Fprintf(w, "    %s and %s both found %s\n", p.A, p.B, views.Commas(p.N))
	}
}
