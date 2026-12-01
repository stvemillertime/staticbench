package wizard

import (
	"fmt"
	"slices"
	"strings"

	"staticbench/internal/cart"
	"staticbench/internal/evidence"
)

// The cluster template: the
// output of the commonality finder as one rule. The finder's rows are in
// the cart as ordinary items; what the template adds is what the finder
// knew about them: which of the selected samples has which row. From that
// it counts every string and hex pattern in one "N of" with the largest N
// that every member still reaches, takes a feature as a condition only
// when every member has it, writes a string "ascii wide" when the members
// hold it both ways, and takes the guard and the size bound from the
// members (Shape).

// Finder is the commonality finder's cluster as the cart knows it. It is
// replaced, never changed, so drafts and their clones share it.
type Finder struct {
	// Members are the samples the cart's finder rows came from, the
	// draft's own sample left out. Items are the rows each has.
	Members []Member
	// Rows are the cart items the finder made.
	Rows map[evidence.CartID]FinderRow
}

// FinderRow is what the finder knew of one row.
type FinderRow struct {
	Of, Cover  int  // samples selected, and how many had the row
	BothWidths bool // a string held as ASCII by one sample and UTF-16LE by another
}

// Has says whether cart item f is a finder row.
func (f *Finder) Has(id evidence.CartID) bool {
	if f == nil {
		return false
	}
	_, ok := f.Rows[id]
	return ok
}

// everyone: every member has row id.
func (f *Finder) everyone(id evidence.CartID) bool {
	if !f.Has(id) {
		return false
	}
	for _, m := range f.Members {
		if !slices.Contains(m.Items, id) {
			return false
		}
	}
	return true
}

// lacking counts the members without row id.
func (f *Finder) lacking(id evidence.CartID) int {
	n := 0
	for _, m := range f.Members {
		if !slices.Contains(m.Items, id) {
			n++
		}
	}
	return n
}

// inCart: one of the items that can be in a rule is a finder row.
func (f *Finder) inCart(items []cart.Item) bool {
	if f == nil {
		return false
	}
	for _, it := range items {
		if it.Snippet != "" && f.Has(it.ID) {
			return true
		}
	}
	return false
}

// SetFinder gives the draft the finder's cluster (nil: none). Until the
// analyst has picked a template, a cart with finder rows makes it
// cluster, and a cart that lost them goes back to what its items
// suggest.
func (d *Draft) SetFinder(f *Finder) {
	d.Finder = f
	if d.TemplateSet {
		return
	}
	switch has := f.inCart(d.Items); {
	case has && d.Template != FinderCluster:
		d.setTemplate(FinderCluster)
	case !has && d.Template == FinderCluster:
		d.setTemplate(Suggest(d.Items))
	}
}

// TemplateList are the templates the draft cycles through: cluster
// is offered once the finder has put rows in the cart.
func (d *Draft) TemplateList() []Template {
	if d.Finder != nil || d.Template == FinderCluster {
		return append(slices.Clone(Templates), FinderCluster)
	}
	return Templates
}

// Cover is how the rule's items sit on the finder's cluster, as far as the
// finder's rows tell: an item the analyst added by hand is in no row, so
// which members have it is not known.
type Cover struct {
	// Members is the cluster: the sample and the pinned samples.
	Members int
	// Counted are the finder rows in the "N of", Unknown the other counted
	// items.
	Counted, Unknown int
	// Tuned is the largest N every member reaches with the finder rows
	// alone (0: no finder row is counted).
	Tuned int
	// Short are the members the finder cannot vouch for: fewer than N of
	// the counted finder rows (an item not from the finder may still make
	// up the count), or a required row or condition missing.
	Short []Lack
	// Off are the finder rows left out of the rule because a member lacks
	// them (features under the template's mapping).
	Off []Lack
}

// Lack is a member the rule misses, or a row a member misses.
type Lack struct {
	SHA256 evidence.BufferID // the member (Short)
	Item   evidence.CartID   // the row (Off)
	// N is how many counted rows the member has (Short) or how many
	// members lack the row (Off).
	N int
	// Missing is the required row or condition the member lacks ("" when
	// it only falls short of the N).
	Missing string
}

// cover measures the cart items counted in the "N of" against the cluster.
func (d *Draft) cover(counted []evidence.CartID) Cover {
	f := d.Finder
	c := Cover{Members: len(f.Members) + 1}
	var known []evidence.CartID
	for _, fl := range counted {
		if f.Has(fl) {
			known = append(known, fl)
		} else {
			c.Unknown++
		}
	}
	c.Counted = len(known)
	if len(known) > 0 {
		c.Tuned = len(known) // the sample has every row
		for _, m := range f.Members {
			c.Tuned = min(c.Tuned, countHas(m, known))
		}
	}
	return c
}

func countHas(m Member, ids []evidence.CartID) int {
	n := 0
	for _, f := range ids {
		if slices.Contains(m.Items, f) {
			n++
		}
	}
	return n
}

// short fills c.Short and c.Off once the N in effect is known.
func (d *Draft) short(r *Rendered, c *Cover) {
	f := d.Finder
	var known []evidence.CartID
	for _, e := range r.Entries {
		if e.Slot == SlotCounted && f.Has(e.Item.ID) {
			known = append(known, e.Item.ID)
		}
	}
	for _, m := range f.Members {
		l := Lack{SHA256: m.SHA256, N: countHas(m, known)}
		for _, e := range r.Entries {
			if (e.Slot == SlotRequired || e.Slot == SlotCondition) && f.Has(e.Item.ID) && !slices.Contains(m.Items, e.Item.ID) {
				l.Missing = entryName(e)
				break
			}
		}
		if l.Missing != "" || len(known) > 0 && l.N < r.N {
			c.Short = append(c.Short, l)
		}
	}
	for _, e := range r.Entries {
		if e.Slot == SlotOff && e.Why == "" && f.Has(e.Item.ID) {
			if n := f.lacking(e.Item.ID); n > 0 {
				c.Off = append(c.Off, Lack{Item: e.Item.ID, N: n})
			}
		}
	}
}

func entryName(e Entry) string {
	if e.Var != "" {
		return e.Var
	}
	return e.Item.ID.String()
}

// FinderHint says how the rule sits on the finder's cluster: "cluster of
// 5 (this sample and 4 pinned): every member has at least 2 of the 3
// counted finder rows", and the rows left out of the rule. "" without a
// cluster. FinderWarning says which members the rule misses.
func (r Rendered) FinderHint() string {
	c := r.Cover
	if c.Members == 0 {
		return ""
	}
	parts := []string{fmt.Sprintf("cluster of %d (this sample and %d pinned)", c.Members, c.Members-1)}
	switch {
	case c.Counted == 0 && r.Counted > 0:
		parts[0] += ": no counted string is a finder row, so which members the N of reaches is not known"
	case c.Counted == 0:
	case c.Tuned == 0:
		parts[0] += fmt.Sprintf(": a member has none of the %d counted finder row%s", c.Counted, plural(c.Counted))
	default:
		parts[0] += fmt.Sprintf(": every member has at least %d of the %d counted finder row%s", c.Tuned, c.Counted, plural(c.Counted))
	}
	if c.Unknown > 0 && c.Counted > 0 {
		parts = append(parts, fmt.Sprintf("%d counted item%s not from the finder", c.Unknown, pluralAre(c.Unknown)))
	}
	if len(c.Off) > 0 {
		var offs []string
		for _, l := range c.Off {
			offs = append(offs, fmt.Sprintf("%v (%d member%s lack%s it)", l.Item, l.N, plural(l.N), thirdS(l.N)))
		}
		parts = append(parts, "off: "+strings.Join(offs, ", "))
	}
	return strings.Join(parts, "; ")
}

// FinderWarning names the members the finder's rows do not carry the
// rule to: "the rule leaves out 1 member (9c1e77ab has 2 of the 3)". ""
// when every member is reached. The wizard shows it on its own line.
func (r Rendered) FinderWarning() string {
	c := r.Cover
	var parts []string
	var sure, unsure []Lack
	for _, l := range c.Short {
		if l.Missing != "" || l.N+c.Unknown < r.N {
			sure = append(sure, l)
		} else {
			unsure = append(unsure, l) // the items not from the finder could make up the count
		}
	}
	if n := len(sure); n > 0 {
		l := sure[0]
		why := fmt.Sprintf("%x has %d of the %d", l.SHA256[:4], l.N, c.Counted)
		if l.Missing != "" {
			why = fmt.Sprintf("%x lacks %s", l.SHA256[:4], l.Missing)
		}
		if n > 1 {
			why += fmt.Sprintf(", and %d more", n-1)
		}
		parts = append(parts, fmt.Sprintf("the rule leaves out %d member%s (%s)", n, plural(n), why))
	}
	if n := len(unsure); n > 0 {
		parts = append(parts, fmt.Sprintf("%d member%s the N only with items not from the finder", n, map[bool]string{true: " reaches", false: "s reach"}[n == 1]))
	}
	return strings.Join(parts, "; ")
}

func thirdS(n int) string {
	if n == 1 {
		return "s"
	}
	return ""
}
