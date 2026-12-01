package profile

// Fields a profile, a saved filter or ui.toml may still name from
// when prevalence counted malware families. They are read
// and dropped, so an old file loads as it did; nothing writes them.
var goneFields = map[string]bool{"fam": true, "families": true}

// dropGone takes the terms on a gone field out of an expression: "x and
// gone" is x, "x or gone" is x, "not gone" is gone. Nil: nothing is left
// and the filter matches every entry.
func dropGone(n Node) Node {
	switch n := n.(type) {
	case *Binary:
		l, r := dropGone(n.L), dropGone(n.R)
		switch {
		case l == nil:
			return r
		case r == nil:
			return l
		}
		return &Binary{Op: n.Op, L: l, R: r, at: n.at}
	case *Not:
		x := dropGone(n.X)
		if x == nil {
			return nil
		}
		return &Not{X: x, at: n.at}
	case *Cmp:
		if goneFields[n.Field] {
			return nil
		}
	case *Has:
		if goneFields[n.Field] {
			return nil
		}
	case *In:
		if goneFields[n.Field] {
			return nil
		}
	case *Contains:
		if goneFields[n.Field] {
			return nil
		}
	case *Bare:
		if goneFields[n.Field] {
			return nil
		}
	}
	return n
}
