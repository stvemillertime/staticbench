package wizard

import (
	"strings"
	"testing"
)

// A corpus test with as many malware near-misses as half its matches
// reads as an overfit on a cluster draft, and names the finder
// rows the rule takes as conditions.
func TestOverfit(t *testing.T) {
	d, f := finderDraft(t)
	if o := d.Overfit(d.Sync(), 4, 40); o != nil {
		t.Fatalf("a draft with no cluster: %+v", o)
	}
	d.SetFinder(f)
	r := d.Sync()
	if !strings.Contains(r.Cond, "pe.imphash()") {
		t.Fatalf("the fixture's rule has no imphash condition:\n%s", r.Cond)
	}
	for _, c := range []struct {
		tp, near int
		want     bool
	}{
		{12, 70, true}, {15, 23, true}, {4, 3, true}, {6, 3, true},
		{7, 3, false},   // under half the matches
		{2, 2, false},   // under OverfitMin
		{0, 0, false},   // nothing matched, nothing near
		{40, 19, false}, // a few stragglers of a rule that covers its cluster
		{0, 5, true},
	} {
		o := d.Overfit(r, c.tp, c.near)
		if (o != nil) != c.want {
			t.Errorf("TP %d, near %d: overfit %v, want %v", c.tp, c.near, o != nil, c.want)
		}
	}
	o := d.Overfit(r, 12, 70)
	if got := o.Hint(); got != "70 malware near-misses, 12 matches: this may be one build line of several" {
		t.Errorf("hint %q", got)
	}
	if got := d.Overfit(r, 1, 3).Hint(); !strings.HasPrefix(got, "3 malware near-misses, 1 match:") {
		t.Errorf("hint %q", got)
	}
	// The imphash every member has is the one build condition; the
	// feature two members lack is off already and is not named.
	if len(o.Build) != 1 || o.Build[0].Slot != SlotCondition || !strings.Contains(o.Build[0].Item.Snippet, "imphash") || o.BuildNames() == "" {
		t.Fatalf("build conditions %+v (%q)", o.Build, o.BuildNames())
	}
	// Left out, nothing is left to loosen, and the reading stands.
	if err := d.SetSlot(o.Build[0].Item.ID, SlotOff); err != nil {
		t.Fatal(err)
	}
	r = d.Sync()
	if strings.Contains(r.Cond, "pe.imphash()") {
		t.Errorf("the imphash is still a condition:\n%s", r.Cond)
	}
	if o := d.Overfit(r, 12, 70); o == nil || len(o.Build) != 0 {
		t.Errorf("after leaving it out: %+v", o)
	}
	// Another template, or a hand-edited rule, is not the finder's rule.
	d.setTemplate(StringsNofM)
	if o := d.Overfit(d.Sync(), 12, 70); o != nil {
		t.Errorf("strings-n-of-m draft: %+v", o)
	}
}
