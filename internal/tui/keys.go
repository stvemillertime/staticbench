package tui

import (
	"fmt"
	"slices"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	"staticbench/internal/config"
)

// Remapped keys. config.toml's [keys]
// names a command, or one binding of a command by the key it has, and
// the keys it is to have. Remap changes the registry's bindings before
// the keymap is built from them, so the palette, the chord popup and the
// cheat sheet, which all read the registry, list the new key with no
// more said. The context menus and the hint line name a key in their
// own tables (menuSpec.Key): that stays the binding's first key as it
// was built, and Registry.KeyNow turns it into the one it has now.
//
// An entry that cannot be applied changes nothing and is kept with its
// reason: no command of that name, a command with several bindings and
// none named, a key that is not one, a key that another binding has or
// that starts or extends another. The Settings screen lists both kinds
// (KEYS), and "staticbench keys list" prints every command's ID.

// KeyRemap is one [keys] entry as it was applied or refused.
type KeyRemap struct {
	// Entry is the entry as written: cart.toggle, or diff.step "] d".
	Entry string
	// Command is the command it names; "" when there is none.
	Command CommandID
	// Label says what the binding does ("Next changed range").
	Label string
	// Was are the keys the binding was built with, Now the ones it has.
	// A refused entry leaves Now equal to Was.
	Was, Now []string
	// Err is why the entry was refused; "" when it was applied.
	Err string
}

// keyMods are the modifiers, in the order Bubble Tea writes them.
var keyMods = []string{"ctrl", "alt", "shift", "meta", "hyper", "super"}

// keyNames are the keys that have a name and not a character.
var keyNames = func() map[string]bool {
	m := map[string]bool{}
	for _, n := range []string{"enter", "tab", "space", "backspace", "delete", "insert", "home", "end", "pgup", "pgdown", "up", "down", "left", "right"} {
		m[n] = true
	}
	for i := 1; i <= 20; i++ {
		m[fmt.Sprintf("f%d", i)] = true
	}
	return m
}()

// keyAliases are other names people write for a key.
var keyAliases = map[string]string{
	"return": "enter", "pageup": "pgup", "pagedown": "pgdown", "del": "delete", "ins": "insert",
	"escape": "esc", "control": "ctrl", "option": "alt", "opt": "alt", "cmd": "super", "command": "super",
}

// NormKeys writes a key sequence the way the keymap holds it: keys
// parted by one space, modifiers lower-case and in Bubble Tea's order,
// named keys lower-case ("Ctrl+W" is "ctrl+w", "F2" is "f2", "Return"
// is "enter"). A character keeps its case: "G" is Shift-G.
func NormKeys(seq string) (string, error) {
	toks := strings.Fields(seq)
	if len(toks) == 0 {
		return "", fmt.Errorf("no key given")
	}
	if len(toks) > 4 {
		return "", fmt.Errorf("%q: a sequence is four keys at most", seq)
	}
	for i, t := range toks {
		n, err := normKey(t)
		if err != nil {
			return "", err
		}
		toks[i] = n
	}
	return strings.Join(toks, " "), nil
}

func normKey(t string) (string, error) {
	if !utf8.ValidString(t) {
		return "", fmt.Errorf("%q is not a key", t)
	}
	if utf8.RuneCountInString(t) == 1 {
		if r, _ := utf8.DecodeRuneInString(t); !unicode.IsPrint(r) {
			return "", fmt.Errorf("%q is not a key", t)
		}
		return t, nil
	}
	// The last part is the key, which may be "+" itself ("ctrl++").
	parts := strings.Split(t, "+")
	base := parts[len(parts)-1]
	parts = parts[:len(parts)-1]
	if base == "" && len(parts) > 0 && parts[len(parts)-1] == "" {
		base, parts = "+", parts[:len(parts)-1]
	}
	var mods []string
	for _, p := range parts {
		m := strings.ToLower(p)
		if a, ok := keyAliases[m]; ok {
			m = a
		}
		if !slices.Contains(keyMods, m) {
			return "", fmt.Errorf("%q is not a key: %q is not ctrl, alt or shift (write ctrl+w, shift+tab, f2, G; a sequence has spaces: g t)", t, p)
		}
		if slices.Contains(mods, m) {
			return "", fmt.Errorf("%q names %s twice", t, m)
		}
		mods = append(mods, m)
	}
	sort.Slice(mods, func(i, j int) bool { return slices.Index(keyMods, mods[i]) < slices.Index(keyMods, mods[j]) })
	if utf8.RuneCountInString(base) == 1 {
		r, _ := utf8.DecodeRuneInString(base)
		if !unicode.IsPrint(r) {
			return "", fmt.Errorf("%q is not a key", t)
		}
		if len(mods) == 1 && mods[0] == "shift" && unicode.IsLetter(r) {
			return "", fmt.Errorf("%q: write %s for Shift-%s", t, strings.ToUpper(base), strings.ToUpper(base))
		}
		if len(mods) > 0 {
			base = strings.ToLower(base)
		}
	} else {
		base = strings.ToLower(base)
		if a, ok := keyAliases[base]; ok {
			base = a
		}
		if base == "esc" {
			return "", fmt.Errorf("esc cannot be bound: it closes what is open and drops a pending key")
		}
		if !keyNames[base] {
			return "", fmt.Errorf("%q is not a key (write ctrl+w, shift+tab, f2, G; a sequence has spaces: g t)", t)
		}
	}
	return strings.Join(append(mods, base), "+"), nil
}

// keyTarget finds the command an entry names: every part of its path,
// or all but the last, which is then the key of one of its bindings.
func (r *Registry) keyTarget(path []string) (c *Command, from string, ok bool) {
	if c, ok := r.byID[CommandID(strings.Join(path, "."))]; ok {
		return c, "", true
	}
	if n := len(path); n > 1 {
		if c, ok := r.byID[CommandID(strings.Join(path[:n-1], "."))]; ok {
			return c, path[n-1], true
		}
	}
	return nil, "", false
}

// firstKeys lists the first key of each of c's bindings, for a message:
// four at most.
func firstKeys(c *Command) string {
	var ks []string
	for i := range c.Bindings {
		if len(c.Bindings[i].Keys) > 0 {
			ks = append(ks, c.Bindings[i].Keys[0])
		}
	}
	if len(ks) > 4 {
		ks = append(ks[:4], "…")
	}
	return strings.Join(ks, ", ")
}

// remapSlot is an entry that names a binding and well-formed keys.
type remapSlot struct {
	c    *Command
	i    int      // the binding
	want []string // the keys asked for
	out  int      // its KeyRemap
	off  bool     // refused for a clash
}

// Remap applies config.toml's [keys] to the bindings. It is called once,
// after every command is registered and before the keymap is built; the
// bindings it leaves always build one (NewKeymap does not fail on them).
//
// Clashes are settled one entry at a time. The bindings nobody remapped
// keep their keys and come first; then each entry, in name order, takes
// its keys if they are free. One that is not is refused, its binding
// has its own keys back, and the rest are tried again from the start,
// since those keys may be what a later entry wanted. Two entries that
// swap a pair of keys both go through.
func (r *Registry) Remap(entries []config.KeyEntry) []KeyRemap {
	var out []KeyRemap
	var slots []*remapSlot
	taken := map[*Binding]string{}
	for _, e := range entries {
		kr := KeyRemap{Entry: strings.Join(e.Path, ".")}
		refuse := func(format string, args ...any) {
			kr.Err = fmt.Sprintf(format, args...)
			out = append(out, kr)
		}
		c, from, ok := r.keyTarget(e.Path)
		if !ok {
			refuse("no command has this name (staticbench keys list prints them)")
			continue
		}
		kr.Command, kr.Label = c.ID, shortLabel(c.Title)
		if e.Err != "" && (from != "" || len(c.Bindings) != 1) {
			refuse("%s", e.Err)
			continue
		}
		var bi int
		switch {
		case from == "" && len(c.Bindings) == 1:
			bi = 0
		case from == "":
			first := ""
			if len(c.Bindings) > 0 && len(c.Bindings[0].Keys) > 0 {
				first = c.Bindings[0].Keys[0]
			}
			refuse("%s has %d bindings (%s): name one by its key, as %q = { %q = \"…\" }", c.ID, len(c.Bindings), firstKeys(c), string(c.ID), first)
			continue
		default:
			kr.Entry = fmt.Sprintf("%s %q", c.ID, from)
			nf, err := NormKeys(from)
			if err != nil {
				nf = from
			}
			bi = slices.IndexFunc(c.Bindings, func(b Binding) bool { return slices.Contains(b.Keys, nf) })
			if bi < 0 {
				refuse("%s has no binding with the key %s (it has %s)", c.ID, from, firstKeys(c))
				continue
			}
		}
		b := &c.Bindings[bi]
		kr.Label, kr.Was, kr.Now = bindLabel(c, b), slices.Clone(b.Keys), slices.Clone(b.Keys)
		if e.Err != "" {
			refuse("%s", e.Err)
			continue
		}
		if other, dup := taken[b]; dup {
			refuse("this binding is already set by %s", other)
			continue
		}
		var want []string
		bad := ""
		for _, k := range e.Keys {
			n, err := NormKeys(k)
			if err != nil {
				bad = err.Error()
				break
			}
			if !slices.Contains(want, n) {
				want = append(want, n)
			}
		}
		if bad != "" {
			refuse("%s", bad)
			continue
		}
		taken[b] = kr.Entry
		if slices.Equal(want, b.Keys) {
			continue // the keys it has: nothing to say
		}
		slots = append(slots, &remapSlot{c: c, i: bi, want: want, out: len(out)})
		out = append(out, kr)
	}

	// Settle the clashes.
	slotOf := map[*Binding]*remapSlot{}
	for _, s := range slots {
		slotOf[&s.c.Bindings[s.i]] = s
	}
	for again := true; again; {
		again = false
		km := &Keymap{root: &keyNode{next: map[string]*keyNode{}}}
		for _, c := range r.cmds {
			for i := range c.Bindings {
				b := &c.Bindings[i]
				if s := slotOf[b]; s != nil && !s.off {
					continue
				}
				for _, seq := range b.Keys {
					_ = km.Bind(seq, c.ID, b.Args) // the built-in keys do not clash (TestCommandParity)
				}
			}
		}
	try:
		for _, s := range slots {
			if s.off {
				continue
			}
			for _, seq := range s.want {
				if why := r.clash(km, seq); why != "" {
					s.off, again = true, true
					out[s.out].Err = why
					break try
				}
				_ = km.Bind(seq, s.c.ID, s.c.Bindings[s.i].Args)
			}
		}
	}
	if r.now == nil {
		r.now = map[string]string{}
	}
	for _, s := range slots {
		if s.off {
			continue
		}
		b := &s.c.Bindings[s.i]
		for k, was := range b.Keys {
			now := ""
			if len(s.want) > 0 {
				now = s.want[min(k, len(s.want)-1)]
			}
			r.now[was] = now
		}
		b.Keys = s.want
		out[s.out].Now = slices.Clone(s.want)
	}
	return out
}

// clash says why seq cannot be bound in km, or "" when it can: it is
// bound already, it goes on from a bound key, or other keys start with it.
func (r *Registry) clash(km *Keymap, seq string) string {
	toks := strings.Fields(seq)
	n := km.root
	for i, t := range toks {
		if n = n.next[t]; n == nil {
			return ""
		}
		if n.bound == nil {
			continue
		}
		if i == len(toks)-1 {
			return fmt.Sprintf("%s is already %s", seq, r.actionName(*n.bound))
		}
		return fmt.Sprintf("%s starts with %s, which is %s", seq, n.bound.Seq, r.actionName(*n.bound))
	}
	// Other keys start with seq: name the first and count the rest.
	var first *KeyAction
	count := 0
	var walk func(n *keyNode)
	walk = func(n *keyNode) {
		if n.bound != nil {
			if count++; first == nil {
				first = n.bound
			}
			return
		}
		keys := make([]string, 0, len(n.next))
		for k := range n.next {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			walk(n.next[k])
		}
	}
	walk(n)
	if first == nil {
		return ""
	}
	if count == 1 {
		return fmt.Sprintf("%s is the start of %s, which is %s", seq, first.Seq, r.actionName(*first))
	}
	return fmt.Sprintf("%s is the start of %d keys (%s is %s)", seq, count, first.Seq, r.actionName(*first))
}

// actionName names what a key runs: "Add to cart (cart.toggle)".
func (r *Registry) actionName(act KeyAction) string {
	c, ok := r.byID[act.Command]
	if !ok {
		return string(act.Command)
	}
	for i := range c.Bindings {
		if b := &c.Bindings[i]; b.Args == act.Args {
			return fmt.Sprintf("%s (%s)", bindLabel(c, b), c.ID)
		}
	}
	return fmt.Sprintf("%s (%s)", shortLabel(c.Title), c.ID)
}

// KeyNow is the key a binding has now, given one it was built with (the
// key a menu item or a hint names). ok is false when the binding was
// left with no key at all. A key nobody remapped is itself.
func (r *Registry) KeyNow(built string) (now string, ok bool) {
	if s, remapped := r.now[built]; remapped {
		return s, s != ""
	}
	return built, true
}

// KeyRemaps are config.toml's [keys] entries as they were applied or
// refused, for the Settings screen.
func (a *App) KeyRemaps() []KeyRemap { return a.remaps }
