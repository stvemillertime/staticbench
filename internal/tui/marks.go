package tui

import (
	"fmt"
	"slices"
	"strings"

	tea "charm.land/bubbletea/v2"

	"staticbench/internal/cart"
	"staticbench/internal/evidence"
	"staticbench/internal/tui/layout"
	"staticbench/internal/tui/views"
)

// Marked rows: a list whose rows are evidence (the Strings
// view and the Evidence panel, views.KeyMarker) lets the analyst mark
// several: Space or a click in the gutter marks a row, shift+up and
// shift+down, a shift-click or a drag mark a run, a marks every row shown
// (in Evidence: of the cursor's section), v drops the marks. With rows
// marked, c, D, y and K act on all of them: c puts each in the cart, D
// takes out the ones that are in it, y copies their YARA-X together and
// K their text a line a row. A command run by the mouse on a row that is not marked
// still acts on that row alone.

func markCommands() []Command {
	return []Command{{
		ID: "marks.clear", Title: "Unmark every marked row (in the pivot list, Common and Diff with none marked: empty the sample selection)",
		Bindings: []Binding{{Keys: []string{"g V"}, Short: "Unmark all"}},
		Run:      (*App).cmdMarksClear, Keep: true,
	}}
}

// marksOf is the marked rows a command run with args acts on, as
// evidence keys: nil when the target view has none, or when the command
// was pointed at a row that is not one of them.
func (a *App) marksOf(args Args) (views.KeyMarker, []string) {
	p := a.panels[a.target(args)]
	if p == nil {
		return nil, nil
	}
	km, ok := p.view().(views.KeyMarker)
	if !ok {
		return nil, nil
	}
	if args.Point && !km.MarkedAt(views.Point{X: args.X, Y: args.Y}) {
		return nil, nil
	}
	keys := km.MarkedKeys()
	if len(keys) == 0 {
		return nil, nil
	}
	return km, keys
}

// hasMarks: the panel's list has marked rows (menu items show on it).
func hasMarks(a *App, id layout.ID) bool {
	_, keys := a.marksOf(Args{Panel: id})
	return keys != nil
}

func noMarks(a *App, id layout.ID) bool { return !hasMarks(a, id) }

// every2 shows a menu item when both checks do.
func every2(f, g func(*App, layout.ID) bool) func(*App, layout.ID) bool {
	return func(a *App, id layout.ID) bool { return f(a, id) && g(a, id) }
}

// isKeyMarker: the panel's list can have marked rows.
func isKeyMarker(a *App, id layout.ID) bool {
	if p := a.panels[id]; p != nil {
		_, ok := p.view().(views.KeyMarker)
		return ok
	}
	return false
}

func canMarksClear(a *App, args Args) (bool, string) {
	if a.picksToClear(args) {
		return true, ""
	}
	if args.Name == "picks" {
		return false, "no sample is picked (space ticks one in the pivot list)"
	}
	if _, keys := a.marksOf(Args{Panel: a.target(args)}); keys == nil {
		return false, "no row is marked (space marks one)"
	}
	return true, ""
}

func (a *App) cmdMarksClear(args Args) tea.Cmd {
	km, keys := a.marksOf(Args{Panel: a.target(args)})
	// The sample selection (compare.go): the compare bar's [clear], or
	// g V on a compare view with no marked rows of its own.
	if a.picksToClear(args) && (args.Name == "picks" || keys == nil) {
		n := a.clearPicks()
		a.status = fmt.Sprintf("selection emptied: %s unpicked", plural(n, "sample"))
		return nil
	}
	if keys == nil {
		a.status = "no row is marked"
		return nil
	}
	km.ClearMarks()
	a.status = fmt.Sprintf("%s unmarked", plural(len(keys), "row"))
	return nil
}

// markHint is the status line after the marks changed.
func markHint(n int) string {
	if n == 0 {
		return "no row marked"
	}
	return fmt.Sprintf("%s marked · c adds them to the cart · D takes them out · K copies them · y copies their YARA-X · v unmarks", plural(n, "row"))
}

// markedNoun is what the status line calls the marked rows: strings, or
// rows when some are not.
func markedNoun(keys []string) string {
	for _, k := range keys {
		if !strings.HasPrefix(k, "string:") {
			return "row"
		}
	}
	return "string"
}

// anyMarkedInCart: a marked row of the panel's list is in the cart (the
// menu's take-out item shows).
func anyMarkedInCart(a *App, id layout.ID) bool {
	_, keys := a.marksOf(Args{Panel: id})
	if a.cs.kase == nil {
		return false
	}
	for _, k := range keys {
		if _, found := a.cs.kase.Find(k, nil); found {
			return true
		}
	}
	return false
}

// uncartMarked takes every key that is in the cart out of it. ctrl+z
// puts them all back, each where it was (undoCartAll).
func (a *App) uncartMarked(keys []string) tea.Cmd {
	c, t := a.cs.kase, a.sampleTab
	var was []cartWas
	for _, k := range keys {
		f, found := c.Find(k, nil)
		if !found {
			continue
		}
		id := f.ID
		if at := slices.IndexFunc(c.Items, func(g evidence.CartItem) bool { return g.ID == id }); at >= 0 {
			was = append(was, cartWas{c.Items[at], at})
		}
	}
	noun := markedNoun(keys)
	if len(was) == 0 {
		a.status = fmt.Sprintf("none of the %s is in the cart", plural(len(keys), "marked "+noun))
		return nil
	}
	slices.SortFunc(was, func(x, y cartWas) int { return x.at - y.at }) // list order: the undo puts the earlier ones back first
	for _, w := range was {
		c.Remove(w.item.ID, a.now())
		if a.editor != nil && a.editor.id == w.item.ID {
			a.editor = nil
		}
	}
	a.caseChanged(t)
	a.status = plural(len(was), noun) + " out of the cart"
	if rest := len(keys) - len(was); rest > 0 {
		a.status += fmt.Sprintf(" · %d were not in it", rest)
	}
	a.pushUndo(t, undoEntry{kind: undoCartAll, label: "take-out of " + plural(len(was), "marked "+noun), cart: was})
	return nil
}

// cartMarked is c on marked rows: every key goes in the cart, and one
// that is in it already stays as it is (D takes the marked rows out: c
// on a run with some in and some out would not say which it does).
func (a *App) cartMarked(keys []string) tea.Cmd {
	c := a.cs.kase
	added, had, rules := 0, 0, 0
	for _, k := range keys {
		if yaraKey(k) { // a rule's match is not rule content
			rules++
			continue
		}
		if _, found := c.Find(k, nil); found {
			had++
			continue
		}
		c.Add(evidence.CartItem{Key: k}, a.now())
		a.cartBuiltData(a.sampleTab, k) // a built string's bytes in data
		added++
	}
	if added > 0 {
		a.caseChanged(a.sampleTab)
	}
	what := plural(added, markedNoun(keys)) + " added to the cart (C lists it)"
	if had > 0 {
		what += fmt.Sprintf(" · %d in the cart already", had)
	}
	if rules > 0 {
		what += fmt.Sprintf(" · %s left out: a rule's match does not go in the cart", plural(rules, "rule"))
		if added == 0 && had == 0 {
			what = noRuleInCart
		}
	}
	a.status = what
	return nil
}

// copyMarkedText copies the marked rows' own text, a line a row: every
// marked row, also the ones scrolled out of view.
func (a *App) copyMarkedText(km views.KeyMarker) tea.Cmd {
	lines := km.MarkedText()
	a.copied = lines
	a.status = fmt.Sprintf("copied %s, one a line", plural(len(lines), "string"))
	return a.clip(strings.Join(lines, "\n"))
}

// copyMarkedYara copies the marked rows as YARA-X string definitions,
// named as the cart would name them together.
func (a *App) copyMarkedYara(keys []string) tea.Cmd {
	items := make([]evidence.CartItem, len(keys))
	for i, k := range keys {
		items[i] = evidence.CartItem{ID: evidence.CartID(i + 1), Key: k} //nolint:gosec // a row count
	}
	var out []string
	skipped := 0
	for _, it := range cart.Build(items, a.cartEnv(a.sampleTab)) {
		if it.Snippet == "" || it.Pending != "" || it.Problem != "" {
			skipped++
			continue
		}
		out = append(out, it.Snippet)
	}
	if len(out) == 0 {
		a.status = "none of the marked rows can be written as YARA-X"
		return nil
	}
	a.status = fmt.Sprintf("copied %s as YARA-X", plural(len(out), "string"))
	if skipped > 0 {
		a.status += fmt.Sprintf(" · %d could not be written", skipped)
	}
	return a.clip(strings.Join(out, "\n"))
}
