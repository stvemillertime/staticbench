package wizard

import (
	"fmt"
	"strings"
)

// A cluster rule tuned to a homogeneous selection fits exactly
// that selection: "all of" six
// patterns, or an imphash every selected file shares, matched the
// selected files of two real clusters and left 23 and 70 other malware
// files as near-misses, the other builds of the same code. The template does
// what it says; what the corpus test adds is that the selection was one
// build line. Overfit is that reading of a test, for the wizard to show
// next to the near-miss count with the two ways out: widen the
// selection, or leave out the conditions that name one build.

// OverfitMin is the fewest malware near-misses that say anything.
const OverfitMin = 3

// Overfit is a corpus test's verdict on a cluster rule.
type Overfit struct {
	// TP and Near are the malware files the rule matched and the malware
	// near-misses.
	TP, Near int
	// Build are the finder rows the rule takes as conditions: features
	// every selected member has (an imphash, a Rich hash, a PDB path).
	// They hold the rule to the selection's build line.
	Build []Entry
}

// Overfit reads a corpus test of the rule r renders: tp malware files
// matched, near malware near-misses. It is nil unless the draft is a
// cluster rule over a finder cluster and the near-misses are at
// least OverfitMin and at least half the matches.
func (d *Draft) Overfit(r Rendered, tp, near int) *Overfit {
	if d == nil || d.Finder == nil || d.Template != FinderCluster || d.Hand != "" || r.Cover.Members == 0 {
		return nil
	}
	if near < OverfitMin || 2*near < tp {
		return nil
	}
	o := &Overfit{TP: tp, Near: near}
	for _, e := range r.Entries {
		if e.Slot == SlotCondition && d.Finder.Has(e.Item.ID) {
			o.Build = append(o.Build, e)
		}
	}
	return o
}

// Hint is the finding in words.
func (o *Overfit) Hint() string {
	return fmt.Sprintf("%d malware near-miss%s, %d match%s: this may be one build line of several",
		o.Near, pluralEs(o.Near), o.TP, pluralEs(o.TP))
}

// BuildNames are the conditions' labels ("imphash", "rich hash").
func (o *Overfit) BuildNames() string {
	var names []string
	for _, e := range o.Build {
		n := e.Item.Short
		if n == "" {
			n = e.Item.ID.String()
		}
		names = append(names, n)
	}
	return strings.Join(names, ", ")
}

func pluralEs(n int) string {
	if n == 1 {
		return ""
	}
	return "es"
}
