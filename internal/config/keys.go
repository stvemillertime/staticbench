package config

import (
	"fmt"
	"sort"
)

// KeyEntry is one entry of [keys]: a
// command, or one of a command's bindings, and the keys it is to have.
//
//	[keys]
//	"cart.copy" = "f2"                   # a command with one binding
//	cart.toggle = ["c", "ctrl+t"]        # bare dotted keys read the same
//	"keys.sheet" = []                    # no key at all
//	"diff.step" = { "] d" = "ctrl+j", "[ d" = "ctrl+l" }   # by the key it has now
//
// A key is Bubble Tea's name for it ("ctrl+w", "shift+tab", "f2", "G");
// a sequence is keys parted by spaces ("g t"). What the names mean (is
// there such a command, is the key free) is the TUI's to say
// (tui.Registry.Remap): this package only reads the table.
type KeyEntry struct {
	// Path is the entry's name under [keys], part by part. TOML reads
	// a bare cart.copy as two parts and "cart.copy" as one, and the
	// binding's own key, when there is one, is the last part.
	Path []string
	// Keys are the key sequences asked for; none unbinds.
	Keys []string
	// Err is what is wrong with the value, when it is neither a string
	// nor a list of strings.
	Err string
}

// maxKeyDepth bounds the nesting of [keys]: a command ID's parts and a
// binding's key are four at most.
const maxKeyDepth = 6

// keyEntries flattens [keys], in name order.
func keyEntries(m map[string]any) []KeyEntry {
	var out []KeyEntry
	var walk func(path []string, m map[string]any)
	walk = func(path []string, m map[string]any) {
		names := make([]string, 0, len(m))
		for k := range m {
			names = append(names, k)
		}
		sort.Strings(names)
		for _, name := range names {
			p := append(append([]string(nil), path...), name)
			switch v := m[name].(type) {
			case string:
				out = append(out, KeyEntry{Path: p, Keys: []string{v}})
			case []any:
				e := KeyEntry{Path: p, Keys: []string{}}
				for _, x := range v {
					s, ok := x.(string)
					if !ok {
						e.Keys, e.Err = nil, fmt.Sprintf("a key is a string, not %v", x)
						break
					}
					e.Keys = append(e.Keys, s)
				}
				out = append(out, e)
			case map[string]any:
				if len(p) >= maxKeyDepth {
					out = append(out, KeyEntry{Path: p, Err: "nested too deep to be a command's name"})
					continue
				}
				if len(v) == 0 {
					out = append(out, KeyEntry{Path: p, Err: "an empty table: give a key, or [] for none"})
					continue
				}
				walk(p, v)
			default:
				out = append(out, KeyEntry{Path: p, Err: fmt.Sprintf("a key is a string or a list of strings, not %v", v)})
			}
		}
	}
	walk(nil, m)
	return out
}
