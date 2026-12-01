package tui

import (
	"slices"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"

	"staticbench/internal/bus"
	"staticbench/internal/engine/adapters"
	"staticbench/internal/evidence"
	"staticbench/internal/theme"
)

// feedCapaOver applies a capa rule whose one match covers
// "krnl32.dll", which SB_Loader's $s1 matches too.
func feedCapaOver(a *App) evidence.Span {
	sp := spansOf(a.buf, "krnl32.dll", "")[0]
	k, _ := evidence.CapaKey("resolve imports")
	e := evidence.New(k, "capa", "resolve imports")
	e.Spans = []evidence.Span{sp}
	a.Update(bus.EvidenceBatch{Buffer: a.buf.ID, Engine: adapters.SlotCapa, Impl: "capa", Version: "test", Evidence: []evidence.Evidence{e}})
	a.Update(bus.EvidenceBatch{Buffer: a.buf.ID, Engine: adapters.SlotCapa, Seq: 1, Done: true})
	return sp
}

// TestMatchHereOneRule: on a byte one rule matches, "g I" selects that
// rule and names it, and the cursor stays on the byte.
func TestMatchHereOneRule(t *testing.T) {
	a := newEvidenceApp(t, fixtureSample(), 98, 22, nil)
	cmd := int(spansOf(a.buf, "cmd.exe", "")[0].Offset)
	a.jumpHex(int64(cmd+2), 1)
	press(a, "g", "I")
	if selKey(a) != "yara:prod/SB_Stale" {
		t.Fatalf("sel %q, status %q", selKey(a), a.Status())
	}
	wantCursor(t, a, cmd+2)
	if !strings.Contains(a.Status(), "SB_Stale") || !strings.Contains(a.Status(), "$a") {
		t.Errorf("status %q does not name the rule and its string", a.Status())
	}
	if r, ok := a.Hex().Mark(cmd); !ok || r != theme.Yara {
		t.Errorf("the match is drawn as %v %v, want the selected rule's role", r, ok)
	}
	// Tab goes on from the match the cursor is in, not from the first.
	if a.sel.match != 0 {
		t.Errorf("current match %d, want 0", a.sel.match)
	}
}

// TestMatchHereNone: on a byte no rule matches, it says so and leaves
// the selection alone.
func TestMatchHereNone(t *testing.T) {
	a := newEvidenceApp(t, fixtureSample(), 98, 22, nil)
	press(a, "n", "n") // SB_Loader
	a.jumpHex(0, 1)
	press(a, "g", "I")
	if selKey(a) != "yara:prod/SB_Loader" {
		t.Errorf("sel moved to %q", selKey(a))
	}
	if !strings.Contains(a.Status(), "no rule matches") {
		t.Errorf("status %q", a.Status())
	}
	if open, _ := a.MenuOpen(); open {
		t.Error("a menu opened with nothing to list")
	}
}

// TestMatchHereSeveral: on a byte two rules match, "g I" lists both, and
// the one picked is selected with the match under the cursor current.
func TestMatchHereSeveral(t *testing.T) {
	a := newEvidenceApp(t, fixtureSample(), 98, 22, nil)
	sp := feedCapaOver(a)
	at := int(sp.Offset) + 3
	a.jumpHex(int64(at), 1)
	press(a, "g", "I")
	open, items := a.MenuOpen()
	if !open || len(items) != 2 {
		t.Fatalf("menu %v %q, status %q", open, items, a.Status())
	}
	if !strings.Contains(items[0], "SB_Loader") || !strings.Contains(items[0], "$s1") || !strings.Contains(items[1], "resolve imports") {
		t.Fatalf("items %q", items)
	}
	press(a, "enter") // SB_Loader
	if open, _ := a.MenuOpen(); open {
		t.Error("menu stayed open")
	}
	if selKey(a) != "yara:prod/SB_Loader" {
		t.Fatalf("sel %q", selKey(a))
	}
	wantCursor(t, a, at)
	ms := a.selMatches()
	if a.sel.match < 0 || a.sel.match >= len(ms) || ms[a.sel.match].Span.Offset != sp.Offset {
		t.Errorf("current match %d of %d is not the one under the cursor", a.sel.match, len(ms))
	}
	// The other one, picked from the list again.
	press(a, "g", "I")
	press(a, "j", "enter")
	if selKey(a) != "capa:resolve imports" {
		t.Errorf("sel %q", selKey(a))
	}
	wantCursor(t, a, at)
}

// TestMatchHereMenu: a right-click on a matched byte has an item that
// names the rule and selects it; a byte nothing matches has no such item.
func TestMatchHereMenu(t *testing.T) {
	c := &clock{t: time.Unix(1_000_000, 0)}
	a := newEvidenceApp(t, fixtureSample(), 98, 22, c)
	feedCapaOver(a)
	rclick := func(off int) []string {
		a.jumpHex(int64(off), 1)
		a.Render()
		x, y := hexCell(t, a, off, false)
		c.t = c.t.Add(time.Second)
		a.Update(tea.MouseClickMsg{X: x, Y: y, Button: tea.MouseRight})
		a.Render()
		_, items := a.MenuOpen()
		return items
	}
	here := func(items []string) string {
		for _, it := range items {
			if strings.HasPrefix(it, "Matches here") {
				return it
			}
		}
		return ""
	}
	if it := here(rclick(0)); it != "" {
		t.Errorf("byte 0 has %q", it)
	}
	press(a, "esc")
	cmd := int(spansOf(a.buf, "cmd.exe", "")[0].Offset)
	items := rclick(cmd + 1)
	one := here(items)
	if !strings.Contains(one, "SB_Stale") {
		t.Fatalf("one rule: %q", one)
	}
	for range slices.Index(items, one) { // the row is past the 22-row screen's menu: by keys
		press(a, "j")
	}
	press(a, "enter")
	if selKey(a) != "yara:prod/SB_Stale" {
		t.Errorf("sel %q, status %q", selKey(a), a.Status())
	}
	wantCursor(t, a, cmd+1)
	two := here(rclick(int(spansOf(a.buf, "krnl32.dll", "")[0].Offset)))
	if !strings.Contains(two, "SB_Loader") || !strings.Contains(two, "resolve imports") {
		t.Errorf("two rules: %q", two)
	}
	press(a, "esc")
}

// TestMatchHereHint: the hint row offers "g I" on an underlined byte (a
// rule that is not selected matches it), and not once that rule is the
// selected one, where the breadcrumbs name it already.
func TestMatchHereHint(t *testing.T) {
	a := newEvidenceApp(t, fixtureSample(), 98, 22, nil)
	hinted := func() bool {
		a.Render()
		_, hs := a.hintsFor(a.focus)
		for _, h := range hs {
			if h.cmd == "match.here" {
				return true
			}
		}
		return false
	}
	a.jumpHex(0, 1)
	if hinted() {
		t.Error("hinted on a byte nothing matches")
	}
	a.jumpHex(spansOf(a.buf, "cmd.exe", "")[0].Offset, 1)
	if !hinted() {
		t.Error("not hinted on an underlined byte")
	}
	press(a, "g", "I")
	if hinted() {
		t.Error("still hinted with the rule selected")
	}
}

// TestMatchHereTitleMany: the byte menu's item names three rules and
// counts the rest.
func TestMatchHereTitleMany(t *testing.T) {
	a := newEvidenceApp(t, fixtureSample(), 98, 22, nil)
	sp := spansOf(a.buf, "cmd.exe", "")[0]
	var evs []evidence.Evidence
	for _, n := range []string{"one", "two", "three", "four"} {
		k, _ := evidence.CapaKey(n)
		e := evidence.New(k, "capa", n)
		e.Spans = []evidence.Span{sp}
		evs = append(evs, e)
	}
	a.Update(bus.EvidenceBatch{Buffer: a.buf.ID, Engine: adapters.SlotCapa, Impl: "capa", Version: "test", Evidence: evs})
	a.jumpHex(sp.Offset, 1)
	if got, want := a.matchHereTitle(), "Matches here: SB_Stale, one, two, +2 more · pick one…"; got != want {
		t.Errorf("title %q, want %q", got, want)
	}
}
