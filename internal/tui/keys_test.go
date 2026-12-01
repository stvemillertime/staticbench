package tui

import (
	"os"
	"slices"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"

	"staticbench/internal/config"
	"staticbench/internal/theme"
	setview "staticbench/internal/tui/views/settings"
)

// keyEntry is a [keys] entry: a command (or a command and one of its
// keys) and the keys it is to have.
func keyEntry(name string, keys ...string) config.KeyEntry {
	path := []string{name}
	if cmd, from, ok := strings.Cut(name, "|"); ok {
		path = []string{cmd, from}
	}
	if keys == nil {
		keys = []string{}
	}
	return config.KeyEntry{Path: path, Keys: keys}
}

// TestNormKeys: a key is written as the keymap holds it, however it was
// typed, and every built-in key is already written that way.
func TestNormKeys(t *testing.T) {
	for in, want := range map[string]string{
		"f2": "f2", "F2": "f2", "Ctrl+W": "ctrl+w", "ctrl+W h": "ctrl+w h", "  g   t ": "g t", "G": "G",
		"Return": "enter", "shift+Tab": "shift+tab", "alt+ctrl+x": "ctrl+alt+x", "PageDown": "pgdown",
		"+": "+", "ctrl++": "ctrl++", "g +": "g +", "Control+a": "ctrl+a", "ö": "ö",
	} {
		if got, err := NormKeys(in); err != nil || got != want {
			t.Errorf("NormKeys(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, bad := range []string{"", "  ", "esc", "g esc", "Escape", "ctrl+", "hyperspace", "ctrl+ctrl+a", "foo+a", "shift+a", "a b c d e", "ctrl-w", "\x01", "f99"} {
		if got, err := NormKeys(bad); err == nil {
			t.Errorf("NormKeys(%q) = %q, want an error", bad, got)
		}
	}
	a := newApp(t, 98, 22)
	for _, c := range a.Registry().All() {
		for _, b := range c.Bindings {
			for _, seq := range b.Keys {
				if got, err := NormKeys(seq); err != nil || got != seq {
					t.Errorf("%s: built-in key %q reads as %q, %v", c.ID, seq, got, err)
				}
			}
		}
	}
}

// remapped builds an app with [keys] and returns what became of each
// entry, by its name.
func remapped(t *testing.T, entries ...config.KeyEntry) (*App, map[string]KeyRemap) {
	t.Helper()
	a, err := New(Options{WizardView: unfoldedWizard, Theme: theme.MonoTheme(), Keys: entries})
	if err != nil {
		t.Fatalf("New with [keys]: %v", err)
	}
	a.Update(tea.WindowSizeMsg{Width: 120, Height: 40})
	out := map[string]KeyRemap{}
	for _, kr := range a.KeyRemaps() {
		out[kr.Entry] = kr
	}
	return a, out
}

func lookup(a *App, seq string) string {
	act, ok := a.Keymap().Lookup(seq)
	if !ok {
		return ""
	}
	return string(act.Command)
}

// TestRemap: an entry changes its binding's keys; one that cannot be
// used (no such command, several bindings and none named, a key that is
// not one, a clash) is refused with the reason and changes nothing.
func TestRemap(t *testing.T) {
	a, got := remapped(t,
		keyEntry("cart.note", "F2"),                                              // one binding, a free key
		keyEntry("cart.toggle", "c", "ctrl+l"),                                   // a second key
		keyEntry("history.list"),                                                 // no key
		keyEntry("diff.step|] d", "ctrl+j"),                                      // one binding of two, by its key
		keyEntry("diff.step", "ctrl+l"),                                          // two bindings and none named
		keyEntry("diff.step|] x", "ctrl+l"),                                      // no binding has that key
		keyEntry("wizard.tset", "T"),                                             // no such command
		keyEntry("pivot.open", "y"),                                              // y is the cart's copy
		keyEntry("file.open", "g"),                                               // g starts sixty keys
		keyEntry("panel.zoom", "f2 z"),                                           // goes on from f2, which cart.note has now
		keyEntry("keys.sheet|?", "esc"),                                          // not bindable
		keyEntry("explain.view", "hyperspace"),                                   // not a key
		keyEntry("menu.open", "shift+f10", "g m"),                                // the keys it has
		config.KeyEntry{Path: []string{"rule", "new"}, Keys: []string{"ctrl+b"}}, // a bare dotted name
		config.KeyEntry{Path: []string{"library.open"}, Err: "a key is a string or a list of strings, not 3"},
	)
	type want struct {
		name string
		now  []string
		err  string
	}
	for _, w := range []want{
		{"cart.note", []string{"f2"}, ""},
		{"cart.toggle", []string{"c", "ctrl+l"}, ""},
		{"history.list", []string{}, ""},
		{`diff.step "] d"`, []string{"ctrl+j"}, ""},
		{"rule.new", []string{"ctrl+b"}, ""},
		{"diff.step", nil, "diff.step has 2 bindings (] d, [ d): name one by its key"},
		{`diff.step "] x"`, nil, "diff.step has no binding with the key ] x"},
		{"wizard.tset", nil, "no command has this name"},
		{"pivot.open", []string{"p"}, "y is already Copy as YARA-X (cart.copy)"},
		{"file.open", []string{"o"}, "g is the start of "},
		{"panel.zoom", []string{"z"}, "f2 z starts with f2, which is Edit the item's note (cart.note)"},
		{`keys.sheet "?"`, []string{"?"}, "esc cannot be bound"},
		{"explain.view", []string{"f1"}, `"hyperspace" is not a key`},
		{"library.open", []string{"L"}, "a key is a string or a list of strings"},
	} {
		kr, ok := got[w.name]
		switch {
		case !ok:
			t.Errorf("%s: not reported (have %v)", w.name, a.KeyRemaps())
		case w.err == "" && (kr.Err != "" || !slices.Equal(kr.Now, w.now)):
			t.Errorf("%s: now %v, refused %q; want %v", w.name, kr.Now, kr.Err, w.now)
		case w.err != "" && (!strings.Contains(kr.Err, w.err) || !slices.Equal(kr.Now, kr.Was) || (w.now != nil && !slices.Equal(kr.Now, w.now))):
			t.Errorf("%s: refused %q with %v (was %v); want %q and %v", w.name, kr.Err, kr.Now, kr.Was, w.err, w.now)
		}
	}
	if !strings.Contains(a.Status(), "config.toml [keys]: 9 lines were refused (Settings lists them, under KEYS); the first: diff.step: ") {
		t.Errorf("status at start: %q", a.Status())
	}
	if _, ok := got["menu.open"]; ok {
		t.Error("an entry that gives a binding the keys it has is listed")
	}
	for seq, cmd := range map[string]string{
		"f2": "cart.note", "e": "", "c": "cart.toggle", "ctrl+l": "cart.toggle", "g j": "",
		"ctrl+j": "diff.step", "] d": "", "[ d": "diff.step", "ctrl+b": "rule.new", "ctrl+n": "",
		"y": "cart.copy", "p": "pivot.open", "o": "file.open", "z": "panel.zoom", "?": "keys.sheet", "g t": "tab.select",
	} {
		if got := lookup(a, seq); got != cmd {
			t.Errorf("key %q runs %q, want %q", seq, got, cmd)
		}
	}
	// The label is the binding's, not the command's.
	if kr := got[`diff.step "] d"`]; !strings.Contains(kr.Label, "next changed range") {
		t.Errorf("diff.step's label is %q", kr.Label)
	}
}

// TestRemapSwap: two entries that trade keys both go through; two that
// want one key leave it to the first, and the second keeps its own; and
// a refused entry's own key is not given away.
func TestRemapSwap(t *testing.T) {
	a, got := remapped(t, keyEntry("pivot.open", "e"), keyEntry("cart.note", "p"))
	if lookup(a, "e") != "pivot.open" || lookup(a, "p") != "cart.note" || got["pivot.open"].Err+got["cart.note"].Err != "" {
		t.Errorf("swap: e runs %q, p runs %q, %v", lookup(a, "e"), lookup(a, "p"), a.KeyRemaps())
	}
	a, got = remapped(t, keyEntry("pivot.open", "f2"), keyEntry("cart.note", "f2"))
	if lookup(a, "f2") != "pivot.open" || lookup(a, "e") != "cart.note" || !strings.Contains(got["cart.note"].Err, "f2 is already Pivot on evidence (pivot.open)") {
		t.Errorf("one key twice: f2 runs %q, p runs %q, %v", lookup(a, "f2"), lookup(a, "p"), a.KeyRemaps())
	}
	// cart.note is refused (y is taken), so f stays its key and pivot.open
	// cannot have it.
	a, got = remapped(t, keyEntry("cart.note", "y"), keyEntry("pivot.open", "e"))
	if lookup(a, "e") != "cart.note" || lookup(a, "p") != "pivot.open" || got["cart.note"].Err == "" || !strings.Contains(got["pivot.open"].Err, "e is already") {
		t.Errorf("a refused entry's key: e runs %q, p runs %q, %v", lookup(a, "e"), lookup(a, "p"), a.KeyRemaps())
	}
	// The same binding twice.
	_, got = remapped(t, keyEntry("cart.note", "f2"), config.KeyEntry{Path: []string{"cart", "note"}, Keys: []string{"f3"}})
	n := 0
	for _, kr := range got {
		if kr.Err != "" {
			n++
		}
	}
	if n != 1 {
		t.Errorf("one binding set twice: %v", got)
	}
}

// TestKeysDoneWhen is the branch's done-when: a remapped key works, and
// it is the key the hint line, the cheat sheet, the chord popup, the
// menus, the palette and the tray show.
func TestKeysDoneWhen(t *testing.T) {
	fixtureKeys = []config.KeyEntry{
		keyEntry("cart.note", "f2"), keyEntry("dis.func", "g 0"), keyEntry("palette.open|:", ";"),
		keyEntry("region.step|] r", "ctrl+j"), keyEntry("sel.range|v"),
	}
	t.Cleanup(func() { fixtureKeys = nil })
	a := newSampleApp(t, fixtureSample(), 120, 40, nil)
	for _, kr := range a.KeyRemaps() {
		if kr.Err != "" {
			t.Fatalf("[keys] %s refused: %s", kr.Entry, kr.Err)
		}
	}
	if len(a.KeyRemaps()) != 5 {
		t.Fatalf("remaps: %+v", a.KeyRemaps())
	}

	// The hint line.
	_, hints := a.Hints()
	keys := map[string]string{}
	for _, h := range hints {
		keys[string(h.Command)] = h.Key
	}
	if keys["dis.func"] != "g 0" {
		t.Errorf("hints: %+v", hints)
	}
	if _, ok := keys["sel.range"]; ok {
		t.Errorf("a command with no key has a hint: %+v", hints)
	}
	if row := plain(a)[a.HintRow()]; !strings.Contains(row, "g 0 disassemble") || strings.Contains(row, "g F disassemble") {
		t.Errorf("hint row: %q", row)
	}
	// The tray's palette button.
	if !frameHas(a, "[;] palette") || frameHas(a, "[:] palette") {
		t.Error("the tray does not show the palette's key")
	}

	// The menu.
	press(a, "g", "m")
	items := map[string]string{}
	for _, it := range a.MenuItems() {
		items[it.Title] = it.Key
	}
	for title, key := range map[string]string{"Disassemble function": "g 0", "Next region": "ctrl+j",
		"Previous region": "[ r", "Start or clear a selection": "", "Copy as YARA-X": "y"} {
		if got, ok := items[title]; !ok || got != key {
			t.Errorf("menu item %q has the key %q (listed %v), want %q", title, got, ok, key)
		}
	}
	press(a, "esc")

	// The chord popup.
	press(a, "g")
	if e := whichEntry(t, a, "0"); e.Label != "Disassemble function" {
		t.Errorf("g 0 in the popup: %+v", e)
	}
	for _, e := range a.WhichKey() {
		if e.Keys == "F" {
			t.Errorf("g F is still in the popup: %+v", e)
		}
	}
	press(a, "esc")

	// The cheat sheet.
	press(a, "?")
	_, sheet := a.KeySheet()
	text := strings.Join(sheet, "\n")
	for _, want := range []string{"f2  Edit the item's note", "g 0  Disassemble function", ";  Command palette"} {
		if !strings.Contains(text, want) {
			t.Errorf("the cheat sheet has no %q in:\n%s", want, text)
		}
	}
	if strings.Contains(text, "\ne  Detection cart: edit") || strings.Contains(text, "g F  ") {
		t.Errorf("the cheat sheet lists a key that was replaced:\n%s", text)
	}
	press(a, "esc")

	// The palette.
	for _, e := range a.Registry().Palette() {
		if e.Command == "cart.note" && !slices.Equal(e.Keys, []string{"f2"}) {
			t.Errorf("palette entry for cart.note: %v", e.Keys)
		}
	}

	// The keys themselves.
	withCases(t, a)
	pressDrain(a, "c", "e")
	if _, open := a.EditorOpen(); open {
		t.Error("e still edits the note")
	}
	press(a, "f2")
	if _, open := a.EditorOpen(); !open {
		t.Errorf("f2 did not open the note editor (status %q)", a.Status())
	}
	press(a, "esc", ";")
	if !a.PaletteOpen() {
		t.Error("; did not open the palette")
	}
}

// TestSettingsKeys: the KEYS section lists what was remapped, with the
// key it replaced, and what was refused, with the reason and the key it
// keeps; with no [keys] it says so.
func TestSettingsKeys(t *testing.T) {
	home := t.TempDir()
	paths := config.PathsFor(home)
	text := `[keys]
"cart.note" = "F2"
cart.toggle = ["c", "ctrl+l"]
"history.list" = []
"diff.step" = { "] d" = "ctrl+j" }
"pivot.open" = "y"
"wizard.tset" = "T"
"library.open" = 3
`
	if err := os.WriteFile(paths.Config, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, warn, err := config.ReadFile(paths.Config)
	if err != nil || len(warn) != 0 {
		t.Fatalf("config.toml: %v %v", warn, err)
	}
	open := func(keys []config.KeyEntry) (*App, []string) {
		a, err := New(Options{WizardView: unfoldedWizard, Theme: theme.MonoTheme(), Keys: keys, Settings: SettingsOptions{Home: paths, UIPath: paths.UIPath(), SweepEvery: -1}})
		if err != nil {
			t.Fatal(err)
		}
		a.Update(tea.WindowSizeMsg{Width: 150, Height: 70})
		clickTool(t, a, "⚙")
		settle(a)
		if _, ok := a.Panel(PanelCenter).view().(*setview.View); !ok {
			t.Fatalf("the center view is not Settings (status %q)", a.Status())
		}
		return a, plain(a)
	}
	a, lines := open(cfg.Keys)
	for _, want := range []string{
		"KEYS  your own keys, from [keys] in ",
		"   command          what it does",
		"   cart.note        Edit the item's note",
		"e → f2",
		"   cart.toggle ",
		"c → c, ctrl+l",
		"g j → none",
		`   diff.step "] d"  Diff: next changed range in`,
		"] d → ctrl+j",
		"   pivot.open       Pivot on evidence             p  refused",
		"                    y is already Copy as YARA-X (cart.copy)",
		"   wizard.tset                                    refused",
		"                    no command has this name (staticbench keys list prints them)",
		"   library.open     Open the detection library    L  refused",
		"                    a key is a string or a list of strings, not 3",
		`"cart.toggle" = "f2"`, "staticbench keys list prints every command's name and keys",
	} {
		if !hasLine(lines, want) {
			t.Errorf("no %q in:\n%s", want, strings.Join(lines, "\n"))
		}
	}
	// Hovering the section's words explains them.
	for _, term := range []string{"KEYS", "refused", "→", "none", "command"} {
		y, x := -1, -1
		for i, l := range lines {
			if j := strings.Index(l, term); j >= 0 && (term != "command" || strings.Contains(l, "what it does")) {
				y, x = i, len([]rune(l[:j]))
				break
			}
		}
		if _, tip, ok := a.explainAt(x, y); y < 0 || !ok || tip == "" {
			t.Errorf("no explanation for %q at %d,%d", term, x, y)
		}
	}
	if _, lines = open(nil); !hasLine(lines, "every key is the built-in one") || hasLine(lines, "refused") {
		t.Errorf("Settings with no [keys]:\n%s", strings.Join(lines, "\n"))
	}
}
