package tui

import (
	"fmt"
	"slices"
	"strings"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"

	"staticbench/internal/evidence"
	"staticbench/internal/termsafe"
	"staticbench/internal/tui/layout"
	"staticbench/internal/tui/views/inspect"
)

// Matches here. Hex underlines the matches of the
// YARA-X and capa rules that are not selected, and an underline does not
// say whose it is. match.here answers for the byte under the Hex cursor:
// one rule is selected, several are listed to pick from. The selection
// is the answer (the Evidence panel's cursor, the Inspector, the
// breadcrumbs and the highlight all move to it), and the cursor stays on
// the byte that was asked about.

// ruleHere is a rule with a match over a byte.
type ruleHere struct {
	key   string
	kind  evidence.Kind
	name  string
	label string // of the match: "$s1"; often empty for capa
}

// hereNames is how many rules the byte menu's item names before "+N".
const hereNames = 3

// hereName bounds a rule's name in a menu row or the status line.
const hereName = 40

// rulesAt are the YARA-X and capa rules with a match over off: the ones
// markHex underlines or highlights there. A rule is listed once, with
// its first match over the byte.
func (t *sampleTab) rulesAt(off int64) []ruleHere {
	if t == nil || t.ev == nil || off < 0 {
		return nil
	}
	var out []ruleHere
	for _, h := range t.ev.At(off) {
		k := h.Entry.Kind
		if k != evidence.KindYaraRule && k != evidence.KindCapaRule {
			continue
		}
		if slices.ContainsFunc(out, func(r ruleHere) bool { return r.key == h.Entry.Key }) {
			continue
		}
		out = append(out, ruleHere{key: h.Entry.Key, kind: k, name: h.Entry.Value, label: h.Span.Label})
	}
	return out
}

// hereOffset is the byte match.here asks about: the Hex cursor.
func (a *App) hereOffset() (int64, bool) {
	if a.sampleTab == nil || a.hexView == nil || a.buf == nil {
		return 0, false
	}
	off, _, ok := a.hexView.CursorSpan()
	return off, ok
}

// rulesHere are the rules matching the byte under the Hex cursor.
func (a *App) rulesHere() []ruleHere {
	off, ok := a.hereOffset()
	if !ok {
		return nil
	}
	return a.rulesAt(off)
}

// underlinedHere: a rule that is not the selected evidence matches the
// byte under the Hex cursor, which markHex draws as an underline.
func (a *App) underlinedHere() bool {
	return slices.ContainsFunc(a.rulesHere(), func(r ruleHere) bool { return r.key != a.sel.key })
}

// ruleKind is the word for a rule's engine.
func ruleKind(k evidence.Kind) string {
	if k == evidence.KindCapaRule {
		return "capa"
	}
	return "yara"
}

// text is the rule as a row: "SB_Loader · $s1 · yara". The name is the
// rule file's, shown with its hidden characters as escapes all the same.
func (r ruleHere) text() string {
	s := ansi.Truncate(termsafe.Line(r.name), hereName, "…")
	if r.label != "" {
		s += " · " + termsafe.Line(r.label)
	}
	return s + " · " + ruleKind(r.kind)
}

// matchHereTitle is the byte menu's item: it names the rules, so the menu
// answers the question before anything is picked.
func (a *App) matchHereTitle() string {
	rs := a.rulesHere()
	names := make([]string, 0, hereNames)
	for i, r := range rs {
		if i == hereNames {
			names = append(names, fmt.Sprintf("+%d more", len(rs)-hereNames))
			break
		}
		names = append(names, ansi.Truncate(termsafe.Line(r.name), hereName, "…"))
	}
	switch len(rs) {
	case 0:
		return "Matches here"
	case 1:
		return "Matches here: " + names[0] + " · select it"
	}
	return "Matches here: " + strings.Join(names, ", ") + " · pick one…"
}

// hasRulesHere: a rule matches the byte under the Hex cursor (menus).
func hasRulesHere(a *App, _ layout.ID) bool { return len(a.rulesHere()) > 0 }

// canMatchHere: a rule matches the byte under the Hex cursor.
func canMatchHere(a *App, args Args) (bool, string) {
	if ok, why := canSample(a, args); !ok {
		return false, why
	}
	if args.Key == "" && len(a.rulesHere()) == 0 {
		return false, "no rule matches the byte under the cursor"
	}
	return true, ""
}

// cmdMatchHere selects the rule that matches the byte under the Hex
// cursor, or lists them when there are several. With Key it selects that
// one (a row of the list).
func (a *App) cmdMatchHere(args Args) tea.Cmd {
	off, ok := a.hereOffset()
	if !ok {
		a.status = noSample
		return nil
	}
	if args.Key != "" {
		a.selectHere(args.Key, off)
		return nil
	}
	rs := a.rulesAt(off)
	switch len(rs) {
	case 0:
		a.status = fmt.Sprintf("no rule matches the byte at %#x", off)
	case 1:
		a.selectHere(rs[0].key, off)
	default:
		a.openHereMenu(a.target(args), off, rs)
	}
	return nil
}

// selectHere selects rule key with its match over off as the current
// one, so Tab goes on from here. The Hex cursor does not move.
func (a *App) selectHere(key string, off int64) {
	if a.ev == nil {
		return
	}
	e, ok := a.ev.Key(key)
	if !ok {
		a.status = "no evidence " + key
		return
	}
	if a.evPanel != nil {
		a.evPanel.SelectKey(key)
	}
	a.selectKey(key)
	ms := a.selMatches()
	i := slices.IndexFunc(ms, func(m inspect.Match) bool { return m.Span.Offset <= off && off < m.Span.End() })
	name := ruleKind(e.Kind) + " " + ansi.Truncate(termsafe.Line(e.Value), hereName, "…")
	if i < 0 {
		a.status = name + " selected"
		return
	}
	a.sel.match = i
	a.status = name
	if l := ms[i].Label; l != "" {
		a.status += " · " + termsafe.Line(l)
	}
	a.status += fmt.Sprintf(" matches here · match %d/%d", i+1, len(ms))
	if len(ms) > 1 {
		a.status += " · tab: its next match"
	}
}

// openHereMenu lists rs, the rules matching the byte at off, as a menu
// in panel id: a row selects its rule.
func (a *App) openHereMenu(id layout.ID, off int64, rs []ruleHere) {
	r, ok := a.layout.Rect(id)
	if !ok || r.Empty() {
		return
	}
	a.keys.Reset()
	items := make([]menuItem, len(rs))
	for i, rh := range rs {
		items[i] = menuItem{title: rh.text(), cmd: "match.here", args: Args{Panel: id, Key: rh.key}, panel: id}
	}
	x, y := r.X+2, r.Y+2
	if a.menuAt != [2]int{} && r.Contains(a.menuAt[0], a.menuAt[1]) {
		x, y = a.menuAt[0], a.menuAt[1] // it follows a right-click's menu: the same place
	}
	a.menu = &contextMenu{title: fmt.Sprintf("%d rules match the byte at %#x", len(rs), off), head: "MATCHES HERE", items: items, x: x, y: y}
}

// matchHereCommands is match.here.
func matchHereCommands() []Command {
	return []Command{{
		ID: "match.here", Title: "Matches here: which rules match this byte",
		Bindings: []Binding{{Keys: []string{"g I"}, Short: "Which rules match here",
			Title: "Matches here: select the YARA-X or capa rule that matches the byte under the Hex cursor (several: pick one)"}},
		Run: (*App).cmdMatchHere, Keep: true,
	}}
}
