package tui

import (
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/charmbracelet/x/ansi"

	"staticbench/internal/theme"
)

// Key help is what the chord popup (whichkey.go) and the
// cheat sheet (keysheet.go) share: which views a command works in, and a
// short label for each binding. Both read the registry, so a new command
// shows up in them without being listed anywhere else.

// viewOrder is the views' names (views.View.Name) in the order the cheat
// sheet lists them.
var viewOrder = []string{"Hex", "Strings", "Structures", "Dis", "Functions", "Xrefs", "Evidence", "Inspector", "Pivot", "Common", "Diff", "Cart", "Wizard", "Rules", "Queue", "Status"}

// cmdViews names the views a command works in. A command that is not
// listed works everywhere: it acts on the sample, the frame, or whatever
// is under the cursor in any view. The popup dims a continuation whose
// views do not include the focused one, and the cheat sheet lists it
// under those views only. TestKeyHelpTable checks the IDs and names.
var cmdViews = map[CommandID][]string{
	"sel.range":      {"Hex", "Strings", "Pivot", "Common"},
	"marks.clear":    {"Strings", "Pivot", "Common", "Diff"},
	"strings.mutate": {"Strings"},
	"copy.offset":    {"Hex", "Strings", "Structures", "Dis", "Inspector", "Pivot", "Diff"},
	"sample.open":    {"Pivot", "Wizard", "Rules", "Diff"},
	"view.fold":      {"Evidence", "Structures", "Cart", "Pivot", "Common", "Diff", "Strings", "Dis", "Status"},
	"select.all":     {"Pivot", "Common", "Strings"},
	"pivot.split":    {"Pivot", "Diff"},
	"diff.open":      {"Pivot", "Diff"},
	"diff.step":      {"Hex", "Diff"},
	"diff.common":    {"Diff"},
	"search.step":    {"Hex", "Dis"},

	"strs.sort":      {"Strings", "Pivot", "Functions", "Rules", "Queue"},
	"queue.show":     {"Queue"},
	"status.rerun":   {"Status"},
	"strs.reverse":   {"Strings"},
	"strs.kind":      {"Strings"},
	"strs.minlen":    {"Strings"},
	"strs.wrap":      {"Strings"},
	"strs.clear":     {"Strings"},
	"strs.source":    {"Strings"},
	"strs.tags":      {"Strings"},
	"strs.section":   {"Strings"},
	"strs.structure": {"Strings"},
	"profile.hide":   {"Evidence", "Strings"},

	"dis.range":        {"Hex", "Strings", "Structures", "Dis", "Inspector"},
	"dis.func":         {"Hex", "Strings", "Structures", "Dis", "Inspector", "Evidence"},
	"dis.follow":       {"Dis"},
	"dis.use":          {"Dis"},
	"dis.arch":         {"Hex", "Dis"},
	"derive.open":      {"Hex", "Strings", "Structures", "Dis", "Inspector"},
	"derive.source":    {"Hex", "Strings", "Structures", "Dis", "Inspector", "Evidence"},
	"recipe.edit":      {"Hex", "Strings", "Structures", "Dis", "Inspector"},
	"recipe.apply":     {"Hex", "Strings", "Structures", "Dis", "Inspector"},
	"recipe.again":     {"Hex", "Strings", "Structures", "Dis", "Inspector"},
	"transform.base64": {"Hex", "Strings", "Structures", "Dis", "Inspector"},
	"xor.brute":        {"Hex", "Strings", "Structures", "Dis", "Inspector"},
	"xref.list":        {"Hex", "Strings", "Structures", "Dis", "Inspector"},
	"xref.open":        {"Xrefs", "Inspector"},
	"match.here":       {"Hex"},
	"region.step":      {"Hex", "Dis"},
	"carve.open":       {"Hex", "Strings", "Structures", "Dis", "Inspector"},
	"carve.step":       {"Hex", "Dis"},
	"carve.expand":     {"Hex", "Structures"},
	"carve.password":   {"Hex", "Structures"},
	"code.find":        {"Dis"},
	"code.copy":        {"Dis"},
	"code.mark":        {"Dis"},
	"code.mask":        {"Dis"},
	"code.label":       {"Dis"},
	"code.cart":        {"Dis", "Hex"},
	"code.boiler":      {"Functions"},
	"hood.cart":        {"Functions", "Dis", "Hex", "Strings", "Structures", "Inspector"},

	"cart.add":        {"Cart"},
	"cart.clear":      {"Cart"},
	"wizard.template": {"Wizard", "Rules"},
	"wizard.slot":     {"Cart", "Wizard", "Rules"},
	"wizard.mod":      {"Cart", "Wizard", "Rules"},
	"wizard.guard":    {"Wizard", "Rules"},
	"wizard.size":     {"Wizard", "Rules"},
	"wizard.n":        {"Wizard", "Rules"},
	"wizard.incode":   {"Wizard", "Rules"},
	"wizard.edit":     {"Wizard", "Rules"},
	"wizard.save":     {"Wizard", "Rules"},
	"wizard.test":     {"Wizard", "Rules"},
	"wizard.ref":      {"Wizard", "Rules"},
	"wizard.fork":     {"Cart", "Wizard", "Rules"},
	"wizard.variant":  {"Wizard", "Rules"},
	"wizard.pick":     {"Wizard", "Rules"},
	"wizard.drop":     {"Wizard", "Rules"},
	"wizard.rule":     {"Wizard", "Rules"},
	"wizard.close":    {"Wizard", "Rules"},
	"wizard.publish":  {"Wizard", "Rules"},
	"wizard.text":     {"Wizard", "Rules"},
	"wizard.unhand":   {"Wizard", "Rules"},
	"wizard.off":      {"Cart", "Wizard", "Rules"},
	"wizard.only":     {"Cart", "Wizard", "Rules"},
	"wizard.widen":    {"Wizard", "Rules"},
	"wizard.loosen":   {"Wizard", "Rules"},

	"library.group":     {"Rules"},
	"library.test":      {"Rules"},
	"library.unpublish": {"Rules"},
	"library.toggle":    {"Rules"},
	"library.save":      {"Rules"},
	"library.update":    {"Rules"},
	"library.version":   {"Rules"},
	"library.wizard":    {"Rules"},
	"library.discard":   {"Rules"},
	"library.drawer":    {"Rules"},
	"library.text":      {"Rules"},
	"rules.focus":       {"Cart", "Wizard", "Rules", "Inspector", "Pivot"},
}

// focusView is the focused panel's active view's name ("Hex"), or "".
func (a *App) focusView() string {
	if p := a.panels[a.focus]; p != nil {
		if v := p.view(); v != nil {
			return v.Name()
		}
	}
	return ""
}

// cmdHere reports whether the command works in the named view and, when
// not, the first view it does work in.
func cmdHere(id CommandID, view string) (bool, string) {
	vs := cmdViews[id]
	if len(vs) == 0 || slices.Contains(vs, view) {
		return true, ""
	}
	return false, vs[0]
}

// labelMax is the widest short label; a longer title is cut at its colon.
// pairMax is the widest "this / that" label of a two-key sheet row, which
// has less room than a popup cell.
const (
	labelMax = 36
	pairMax  = 30
)

// labelContexts are the title prefixes that only say where a command
// works, which the popup's tag and the sheet's section already say.
var labelContexts = []string{"Wizard: ", "Library: ", "Strings: ", "Dis: ", "Code signature: ", "Detection cart: "}

// shortLabel cuts a palette title down to a label: without its context
// prefix, its parenthesis and its "or …" clause, and without what follows
// a colon when it is still too long.
func shortLabel(t string) string {
	for _, c := range labelContexts {
		if rest, ok := strings.CutPrefix(t, c); ok {
			t = rest
			break
		}
	}
	for _, cut := range []string{" (", ", or "} {
		if i := strings.Index(t, cut); i > 0 {
			t = t[:i]
		}
	}
	if ansi.StringWidth(t) > labelMax {
		if i := strings.Index(t, ": "); i > 0 {
			t = t[:i]
		}
	}
	if r, n := utf8.DecodeRuneInString(t); n > 0 && unicode.IsLower(r) {
		t = string(unicode.ToUpper(r)) + t[n:]
	}
	return t
}

// bindLabel is the binding's short label.
func bindLabel(c *Command, b *Binding) string {
	switch {
	case b.Short != "":
		return b.Short
	case b.Title != "":
		return shortLabel(b.Title)
	}
	return shortLabel(c.Title)
}

// pairLabel labels a row holding two bindings of one command ("] t" and
// "[ t"): "Next / previous template", "Back / Forward", or the command's
// own label when the two do not fit.
func pairLabel(c *Command, x, y *Binding) string {
	lx, ly := bindLabel(c, x), bindLabel(c, y)
	if rx, ok := strings.CutPrefix(lx, "Next "); ok {
		if ry, ok := strings.CutPrefix(ly, "Previous "); ok && rx == ry {
			return "Next / previous " + rx
		}
	}
	if s := lx + " / " + ly; ansi.StringWidth(s) <= pairMax {
		return s
	}
	return shortLabel(c.Title)
}

// bindingOf finds the binding a key action came from, and its place in
// registration order.
func (a *App) bindingOf(act KeyAction) (*Command, *Binding, int) {
	c, ok := a.reg.Get(act.Command)
	if !ok {
		return nil, nil, 0
	}
	for i := range c.Bindings {
		if b := &c.Bindings[i]; b.Args == act.Args && slices.Contains(b.Keys, act.Seq) {
			return c, b, a.reg.order[c.ID]<<8 + i
		}
	}
	return c, nil, a.reg.order[c.ID] << 8
}

// boxTop is an overlay's top edge, inner cells wide between the corners:
// the title on the left and, when it fits, a dim hint on the right.
func (a *App) boxTop(title, hint string, inner int) string {
	tk := a.tk
	title = ansi.Truncate(title, max(inner-1, 0), "…")
	fill := max(inner-1-ansi.StringWidth(title), 0)
	left := tk.Render(theme.BorderFocus, "┌─") + tk.Render(theme.TitleFocus, title)
	if hw := ansi.StringWidth(hint); hint != "" && hw+2 <= fill {
		return left + tk.Render(theme.BorderFocus, strings.Repeat("─", fill-hw-1)) + tk.Render(theme.Dim, hint) + tk.Render(theme.BorderFocus, "─┐")
	}
	return left + tk.Render(theme.BorderFocus, strings.Repeat("─", fill)+"┐")
}

// boxBottom is an overlay's bottom edge with a dim hint on the right
// when it fits.
func (a *App) boxBottom(hint string, inner int) string {
	tk := a.tk
	if hw := ansi.StringWidth(hint); hint != "" && hw+2 <= inner {
		return tk.Render(theme.BorderFocus, "└"+strings.Repeat("─", inner-hw-1)) + tk.Render(theme.Dim, hint) + tk.Render(theme.BorderFocus, "─┘")
	}
	return tk.Render(theme.BorderFocus, "└"+strings.Repeat("─", inner)+"┘")
}
