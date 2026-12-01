package tui

import (
	"strings"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"

	"staticbench/internal/theme"
	"staticbench/internal/tui/layout"
	"staticbench/internal/tui/views"
	qview "staticbench/internal/tui/views/queue"
)

// The hint line is the row above the tray. It always shows
// what can be done with the thing under the cursor of the focused panel:
// a few of its context menu's items that can run now, each with its key,
// most useful first. A click runs one. It adds no action: every hint is
// a menu item (menuTable, panelMenu), found by its key, so key, menu,
// palette and hint do the same thing. The row ends with a button that
// opens the whole menu.

// hintMinH is the shortest terminal that gets the hint line: below it
// the row goes to the panels.
const hintMinH = 14

// hintSpec names one hint: the menu item with this key.
type hintSpec struct {
	Key string
	// Label replaces the menu item's title, lower-cased, when that
	// reads badly in a row of hints.
	Label string
	// From takes the item from another object's menu (the wizard's rule
	// actions, offered on every wizard row). Zero: this object's menu,
	// then the panel menu.
	From views.Object
}

// hintTable lists each object's hints, most useful first. As many as fit
// are drawn, and one that cannot run now is left out. An object with no
// entry gets its menu's first items.
var hintTable = map[views.Object][]hintSpec{
	views.ObjBytes: {
		{Key: "v", Label: "select"}, {Key: "c"},
		{Key: "X", Label: "open as buffer"}, {Key: "g I", Label: "which rule matches"}, {Key: "g F", Label: "disassemble"}, {Key: "g x", Label: "xrefs"},
		{Key: "] d", Label: "next change"}, {Key: "] r"}, {Key: "g X", Label: "transform…"},
		{Key: "/", Label: "search"}, {Key: "f", Label: "next match"},
	},
	views.ObjEvidence: {
		{Key: "enter", Label: "go to it"}, {Key: "space", Label: "mark"}, {Key: "p", Label: "pivot (who else has it)"},
		{Key: "c"}, {Key: "D", Label: "uncart"}, {Key: "/", Label: "search"}, {Key: "tab"}, {Key: "g F", Label: "disassemble"}, {Key: "y"},
	},
	views.ObjString: {
		{Key: "enter", Label: "go to it"}, {Key: "space", Label: "tick"}, {Key: "a", Label: "tick all"}, {Key: "c"}, {Key: "D", Label: "uncart"}, {Key: "y"},
		{Key: "s", Label: "sort"}, {Key: "/", Label: "search"},
	},
	views.ObjFold: {{Key: "space", Label: "fold/unfold"}, {Key: "/", Label: "search"}, {Key: "n"}, {Key: "H", Label: "show hidden"}},
	views.ObjNode: {
		{Key: "enter", Label: "go to it"}, {Key: "p", Label: "pivot (who else has it)"},
		{Key: "X", Label: "open as buffer"}, {Key: "c"}, {Key: "g d"}, {Key: "g X", Label: "transform…"},
		{Key: "/", Label: "search"},
	},
	views.ObjUse: {
		{Key: "enter", Label: "go to the instruction"}, {Key: "] u", Label: "next string"}, {Key: "] U", Label: "next rare string"},
		{Key: "space", Label: "list all / fewer"},
	},
	views.ObjInst: {
		{Key: "enter", Label: "go to bytes"}, {Key: "] u", Label: "next string"}, {Key: "g b", Label: "follow branch"}, {Key: "g x", Label: "xrefs"},
		{Key: "g c", Label: "find elsewhere"}, {Key: "g C", Label: "add as rule hex"},
	},
	views.ObjFunc:    {{Key: "enter", Label: "disassemble"}, {Key: "g n"}, {Key: "s", Label: "sort"}},
	views.ObjCarved:  {{Key: "X", Label: "open as buffer"}, {Key: "enter", Label: "go to it"}, {Key: "g E"}, {Key: "g P"}, {Key: "c"}},
	views.ObjDerived: {{Key: "enter"}, {Key: "g p"}},
	views.ObjXref:    {{Key: "g r"}},
	views.ObjSample: {
		{Key: "enter", Label: "open"}, {Key: "d", Label: "diff with this"}, {Key: "space", Label: "tick"},
		{Key: "a", Label: "tick all"}, {Key: "g M", Label: "finder (what they share)"},
		{Key: "t", Label: "mal/good"}, {Key: "O", Label: "open in tab"},
	},
	views.ObjCommon: {
		{Key: "space", Label: "tick"}, {Key: "a", Label: "tick all"}, {Key: "c", Label: "ticked → cart"},
		{Key: "W"}, {Key: "enter", Label: "go to it"}, {Key: "p", Label: "pivot"},
	},
	views.ObjDiff: {
		{Key: "space", Label: "fold/unfold"}, {Key: "enter", Label: "go to it"}, {Key: "] d", Label: "next change"},
		{Key: "t", Label: "A / B / both"}, {Key: "g =", Label: "both → finder"}, {Key: "O", Label: "open B"},
	},
	views.ObjMatch: {{Key: "enter"}, {Key: "tab"}, {Key: "c"}, {Key: "g F", Label: "disassemble"}},
	views.ObjCartItem: {
		{Key: "space", Label: "mark"}, {Key: "w a", Label: "add to the rule shown"},
		{Key: "] c", Label: "clause in the rule"}, {Key: "w o", Label: "leave out"}, {Key: "w O", Label: "only this"},
		{Key: "enter", Label: "go to it"}, {Key: "W"}, {Key: "D"}, {Key: "e"}, {Key: "y"},
	},
	views.ObjWizRule: {
		{Key: "T", Label: "test on both corpora"}, {Key: "] t"}, {Key: "] n", Label: "need one more"},
		{Key: "[ n", Label: "one fewer"}, {Key: "i", Label: "type in the rule"}, {Key: "S", Label: "save draft"},
		{Key: "P", Label: "publish"}, {Key: "q h", Label: "LLM help"},
	},
	views.ObjWizTest: {
		{Key: "T", Label: "run/cancel test"}, {Key: "enter", Label: "open sample"}, {Key: "w +", Label: "add near-misses"},
		{Key: "w l", Label: "drop build conditions"}, {Key: "w r"}, {Key: "w m"}, {Key: "S", Label: "save draft"},
	},
	views.ObjWizMeta:    {{Key: "i", Label: "edit"}, {Key: "T", Label: "test rule", From: views.ObjWizRule}, {Key: "S", Label: "save draft"}},
	views.ObjWizRules:   {{Key: "enter", Label: "work in it"}, {Key: "i", Label: "type in it"}, {Key: "T", Label: "test it"}, {Key: "S", Label: "save draft"}, {Key: "P", Label: "publish"}, {Key: "] R", Label: "next rule"}, {Key: "w q", Label: "close this rule"}, {Key: "ctrl+n", Label: "new rule"}},
	views.ObjWizVariant: {{Key: "w v"}, {Key: "] a"}, {Key: "T", Label: "test all"}, {Key: "w p", Label: "keep this one"}, {Key: "w d", Label: "drop"}},
	views.ObjLibEntry:   {{Key: "enter", Label: "edit the rule"}, {Key: "g w", Label: "save as new version"}, {Key: "T", Label: "test it"}, {Key: "U", Label: "disable or enable"}, {Key: "/", Label: "filter"}, {Key: "s", Label: "sort"}, {Key: "O", Label: "open its sample"}, {Key: "p", Label: "pivot"}, {Key: "R", Label: "test all rules"}, {Key: "B", Label: "time each rule"}, {Key: "] l"}},
	views.ObjPlugin:     {{Key: "enter", Label: "do what it does"}, {Key: "g H", Label: "draw again"}, {Key: "g Y", Label: "next plugin view"}, {Key: "f1", Label: "explain this view"}},
	views.ObjSettings:   {{Key: "enter", Label: "change this"}, {Key: "g a", Label: "back to analysis"}, {Key: "ctrl+r", Label: "index now"}, {Key: "ctrl+a", Label: "add a folder"}, {Key: "] T", Label: "next theme"}},
	views.ObjAgent: {
		{Key: "enter", Label: "do it"}, {Key: "c", Label: "cart"}, {Key: "q c", Label: "challenge"},
		{Key: "q r", Label: "reject"}, {Key: "q a", Label: "accept"}, {Key: "q f", Label: "follow up"}, {Key: "q k", Label: "keep"},
		{Key: "q w", Label: "use it"}, {Key: "q i", Label: "install draft"},
	},
	views.ObjStatus: {
		{Key: "enter", Label: "list it, or say why"}, {Key: "space", Label: "fold group"}, {Key: "K", Label: "copy row"},
		{Key: "ctrl+w u", Label: "run again"}, {Key: "g a", Label: "back to analysis"}, {Key: "f1", Label: "explain this view"},
	},
	views.ObjQueue: {
		{Key: "enter", Label: "open in a tab"}, {Key: "/", Label: "filter"}, {Key: "s", Label: "sort"}, {Key: "] b", Label: "next show chip"},
		{Key: "ctrl+x", Label: "stop or again"}, {Key: "ctrl+w o", Label: "open folder…"},
	},
	views.ObjLibrary: {{Key: "/", Label: "filter"}, {Key: "s", Label: "sort"}, {Key: "ctrl+n", Label: "new rule"}, {Key: "] l"}, {Key: "R", Label: "test all rules"}, {Key: "B", Label: "time each rule"}, {Key: "L", Label: "reload"}},
}

// hintsNoObject are the hints when nothing is under the cursor: no
// sample is open, or the view has no rows.
var hintsNoObject = []hintSpec{{Key: "o"}, {Key: "ctrl+n", Label: "new rule"}, {Key: "W"}, {Key: "L"}, {Key: ",", Label: "settings"}, {Key: "f1", Label: "explain this view"}, {Key: "?"}}

// hintMore is the button at the right end of the row: the whole menu.
const hintMore = "▾ all actions"

// hint is one drawn hint.
type hint struct {
	key, label string
	cmd        CommandID
	args       Args
	spec       *menuSpec
	panel      layout.ID
	span       tabSpan // its columns on the row; empty: it did not fit
}

// hintState is the last drawn hint line.
type hintState struct {
	head  string
	items []hint
	more  tabSpan
}

// hintOn reports whether the frame has the hint row.
func (a *App) hintOn() bool { return a.h >= hintMinH }

// footRows is the chrome below the panels: the tray and the status
// line, and the hint line when it is shown.
func (a *App) footRows() int {
	if a.hintOn() {
		return footerRows + 1
	}
	return footerRows
}

// hintRow is the screen row of the hint line.
func (a *App) hintRow() int { return a.h - footerRows - 1 }

// cursorObject is what the context menu of panel id would be built for,
// without moving anything.
func (a *App) cursorObject(id layout.ID) views.Object {
	pn := a.panels[id]
	if pn == nil {
		return views.ObjNone
	}
	if q, ok := pn.view().(*qview.View); ok { // the Queue needs no sample
		return q.CursorObject()
	}
	if a.buf == nil {
		return views.ObjNone
	}
	switch v := pn.view().(type) {
	case views.Contexter:
		return v.CursorObject()
	case views.Seeker:
		return views.ObjBytes
	}
	return views.ObjNone
}

// findMenuSpec is the first item of specs with this key that is shown
// in panel id.
func (a *App) findMenuSpec(specs []menuSpec, key string, id layout.ID) *menuSpec {
	for i := range specs {
		sp := &specs[i]
		if sp.Key != key || (sp.Show != nil && !sp.Show(a, id)) {
			continue
		}
		return sp
	}
	return nil
}

// hintLabel is a menu title as a hint reads: lower case, with no
// parenthesis and no ellipsis.
func hintLabel(title string) string {
	if i := strings.Index(title, " ("); i > 0 {
		title = title[:i]
	}
	return strings.ToLower(strings.TrimSuffix(title, "…"))
}

// hintsFor lists the hints of the focused panel that can run now, most
// useful first.
func (a *App) hintsFor(id layout.ID) (head string, out []hint) {
	obj := a.cursorObject(id)
	head = objectHeads[obj]
	specs := hintTable[obj]
	if obj == views.ObjNone {
		specs = hintsNoObject
	}
	add := func(sp *menuSpec, label string) {
		if sp == nil {
			return
		}
		// The spec's key is the one the binding was built with; the row
		// shows the one it has now ([keys]). A binding left with no key
		// has no hint: the row lists keys, and the menu still has the item.
		key, bound := a.reg.KeyNow(sp.Key)
		if !bound {
			return
		}
		if sp.Command == "match.here" && !a.underlinedHere() {
			return // the one rule here is the selected one: the crumbs name it
		}
		h := hint{key: key, label: label, cmd: sp.Command, args: sp.Args, spec: sp, panel: id}
		if h.label == "" {
			h.label = hintLabel(sp.Title)
		}
		h.args.Panel = id
		if sp.Panel != nil {
			if pid := sp.Panel(a); pid != "" {
				h.args.Panel = pid
			}
		}
		if ok, _ := a.hintCheck(&h); ok {
			out = append(out, h)
		}
	}
	if specs == nil { // no table entry: the menu's first items
		own := menuTable[obj]
		for i := range own {
			if sp := &own[i]; sp.Key != "" && (sp.Show == nil || sp.Show(a, id)) {
				add(sp, "")
			}
		}
		return head, out
	}
	for _, hs := range specs {
		var sp *menuSpec
		if hs.From != views.ObjNone {
			sp = a.findMenuSpec(menuTable[hs.From], hs.Key, id)
		} else if sp = a.findMenuSpec(menuTable[obj], hs.Key, id); sp == nil {
			if sp = a.findMenuSpec(searchMenu, hs.Key, id); sp == nil || !isSearcher(a, id) { // the search row's (searchbar.go)
				sp = a.findMenuSpec(panelMenu, hs.Key, id)
			}
		}
		add(sp, hs.Label)
	}
	return head, out
}

// hintCheck is whether the hint can run now: the command's answer, then
// the menu item's own (menuCheck's two steps).
func (a *App) hintCheck(h *hint) (bool, string) {
	if ok, why := a.Can(h.cmd, h.args); !ok {
		return false, why
	}
	if h.spec != nil && h.spec.Can != nil {
		if ok, why := h.spec.Can(a, h.panel); !ok {
			return false, why
		}
	}
	return true, ""
}

// hintLine draws the hint row and records each hint's columns.
func (a *App) hintLine() string {
	head, items := a.hintsFor(a.focus)
	st := hintState{head: head, items: items}
	var b strings.Builder
	x := 0
	put := func(role theme.Role, s string) {
		b.WriteString(a.tk.Render(role, s))
		x += ansi.StringWidth(s)
	}
	moreW := ansi.StringWidth(hintMore)
	room := a.w - moreW - 2 // the hints end two cells before the button
	if room < 12 {
		room = a.w // too narrow for the button: hints only
	}
	put(theme.Status, " ")
	if head != "" && x+ansi.StringWidth(head)+2 < room {
		put(theme.Tag, head) // what the cursor is on, as the status line's mode is drawn
		put(theme.Status, "  ")
	}
	drawn := 0
	for i := range st.items {
		h := &st.items[i]
		sep := ""
		if drawn > 0 {
			sep = "  "
		}
		w := ansi.StringWidth(h.key) + 1 + ansi.StringWidth(h.label)
		if x+ansi.StringWidth(sep)+w > room {
			continue // a shorter one further on may still fit
		}
		put(theme.Status, sep)
		h.span = tabSpan{x, x + w}
		put(theme.StatusKey, h.key)
		put(theme.Status, " ")
		put(theme.Link, h.label) // a click runs it: not the dim of the row's own words
		drawn++
	}
	if drawn == 0 && a.buf == nil {
		put(theme.Status, "open a file to begin")
	}
	if room < a.w {
		put(theme.Status, strings.Repeat(" ", max(a.w-moreW-1-x, 0)))
		st.more = tabSpan{x, x + moreW}
		put(theme.Button, hintMore)
	}
	put(theme.Status, strings.Repeat(" ", max(a.w-x, 0)))
	a.hint = st
	return b.String()
}

// hintPress runs the hint at column x, as its key would; the button at
// the end opens the focused panel's context menu.
func (a *App) hintPress(x int) tea.Cmd {
	if s := a.hint.more; x >= s.x0 && x < s.x1 {
		a.keys.Reset()
		a.menuAt = [2]int{}
		return a.Run("menu.open", Args{Panel: a.focus})
	}
	for i := range a.hint.items {
		h := &a.hint.items[i]
		if x < h.span.x0 || x >= h.span.x1 {
			continue
		}
		a.keys.Reset()
		if ok, why := a.hintCheck(h); !ok {
			a.status = h.label + ": " + why
			return nil
		}
		a.status = ""
		return a.Run(h.cmd, h.args)
	}
	return nil
}

// Hint is a drawn hint, for tests and the gate.
type Hint struct {
	Key, Label string
	Command    CommandID
	X0, X1     int // screen columns [X0, X1) on the hint row
}

// Hints lists the hints of the last frame, and the heading before them;
// nil when the terminal is too short for the row. HintRow is its row.
func (a *App) Hints() (head string, out []Hint) {
	if !a.hintOn() {
		return "", nil
	}
	for _, h := range a.hint.items {
		if h.span.x1 == 0 {
			continue
		}
		out = append(out, Hint{Key: h.key, Label: h.label, Command: h.cmd, X0: h.span.x0, X1: h.span.x1})
	}
	return a.hint.head, out
}

// HintRow is the screen row of the hint line.
func (a *App) HintRow() int { return a.hintRow() }
