package wizard

import (
	"strings"
	"testing"

	"staticbench/internal/cart"
	"staticbench/internal/evidence"
	"staticbench/internal/rulesets"
)

// finderDraft is a draft over two strings, a hex pattern and two features
// the finder put in the cart, and one string the analyst added by hand
// (cart item 7). Four pinned members: all have $s1, $h1 and the imphash; the
// last lacks $s2; only the first two have the second feature.
func finderDraft(t *testing.T) (*Draft, *Finder) {
	t.Helper()
	its := []cart.Item{items()[0], items()[1], items()[2], items()[3],
		{ID: 9, Kind: cart.KindFeature, Snippet: `pe.number_of_sections == 5`}, items()[6]}
	d := New(its, Sample{SHA256: sha, Size: 100 << 10, Format: "pe", DLL: true}, DefaultSetup("sm"), "2026-11-15")
	if d.Template != FeatureAnchor {
		t.Fatalf("before the finder's cluster: template %s", d.Template)
	}
	f := &Finder{
		Rows: map[evidence.CartID]FinderRow{
			1: {Of: 5, Cover: 5}, 2: {Of: 5, Cover: 4, BothWidths: true}, 3: {Of: 5, Cover: 5}, 4: {Of: 5, Cover: 5}, 9: {Of: 5, Cover: 3},
		},
		Members: []Member{
			member(1, "pe", 200<<10, 1, 2, 3, 4, 9),
			member(2, "pe", 300<<10, 1, 2, 3, 4, 9),
			member(3, "pe", 700<<10, 1, 2, 3, 4),
			member(4, "pe", 150<<10, 1, 3, 4),
		},
	}
	return d, f
}

func TestFinderCluster(t *testing.T) {
	d, f := finderDraft(t)
	if got := d.TemplateList(); len(got) != len(Templates) {
		t.Fatalf("cluster offered without a cluster: %v", got)
	}
	d.SetFinder(f)
	if d.Template != FinderCluster || d.TemplateSet {
		t.Fatalf("template %s (set %v), want cluster suggested", d.Template, d.TemplateSet)
	}
	if got := d.TemplateList(); got[len(got)-1] != FinderCluster || len(Templates) != 4 {
		t.Fatalf("templates %v", got)
	}
	d.Meta.Set("description", "the drift builds' shared strings and code")
	r := d.Sync()
	// The name follows the sample, and the rule has no label of its own.
	if !strings.HasPrefix(r.Name, "MAL_Win_10111213") || strings.Contains(r.Text, "famil") {
		t.Errorf("name %s\n%s", r.Name, r.Text)
	}
	// Every string and hex pattern is counted; the N is the most every
	// member reaches with the finder's rows: the last member has two of
	// the three, and the hand-added $s3 is not counted on.
	if r.Counted != 4 || r.N != 2 || !strings.Contains(r.Cond, "2 of ($s1, $s2, $h1, $s3)") {
		t.Errorf("counted %d, N %d:\n%s", r.Counted, r.N, r.Cond)
	}
	if c := r.Cover; c.Members != 5 || c.Counted != 3 || c.Unknown != 1 || c.Tuned != 2 || len(c.Short) != 0 {
		t.Errorf("cover %+v", c)
	}
	// The feature every member has is a condition; the one two members
	// lack is off, and the hint says so.
	if !strings.Contains(r.Cond, "pe.imphash()") || strings.Contains(r.Cond, "number_of_sections") {
		t.Errorf("conditions:\n%s", r.Cond)
	}
	if len(r.Cover.Off) != 1 || r.Cover.Off[0].Item != 9 || r.Cover.Off[0].N != 2 {
		t.Errorf("off rows %+v", r.Cover.Off)
	}
	h := r.FinderHint()
	for _, want := range []string{"cluster of 5 (this sample and 4 pinned)", "every member has at least 2 of the 3 counted finder rows", "1 counted item is not from the finder", "off: F-0009 (2 members lack it)"} {
		if !strings.Contains(h, want) {
			t.Errorf("hint lacks %q: %s", want, h)
		}
	}
	if w := r.FinderWarning(); w != "" {
		t.Errorf("the tuned rule warns: %s", w)
	}
	// A string the members hold both ways is written ascii wide; the
	// others stay as this sample holds them.
	if !strings.Contains(r.Text, `$s2 = "/gate.php?id=%s" ascii wide`) || !strings.Contains(r.Text, `$s1 = "krnl32.dll" ascii`+"\n") {
		t.Errorf("modifiers:\n%s", r.Text)
	}
	// The guard and the size come from the members: is_pe, not this
	// sample's is_pe_dll, and a bound over the largest of them.
	if r.Guard != "is_pe" || r.Size != 2<<20 || r.Shape.Pinned != 4 || !strings.Contains(r.GuardHint(), "guard from 5 cluster members (4 pinned by the finder; pe 5)") {
		t.Errorf("guard %s, size %d, shape %+v, hint %q", r.Guard, r.Size, r.Shape, r.GuardHint())
	}
	chk, err := rulesets.CheckRule(rulesets.DefaultPrelude, r.Text)
	if err != nil || !chk.OK() {
		t.Fatalf("does not compile: %v %v\n%s", err, chk.Errors, r.Text)
	}

	// The analyst's N stands, and the hint names who it leaves out.
	d.N = 3
	r = d.Sync()
	if r.N != 3 || len(r.Cover.Short) != 1 || !strings.Contains(r.FinderWarning(), "1 member reaches the N only with items not from the finder") {
		t.Errorf("3 of 4 with one unknown item: short %+v %q", r.Cover.Short, r.FinderWarning()) // $s3 may make up the third
	}
	d.N = 4
	r = d.Sync()
	if len(r.Cover.Short) != 4 || !strings.Contains(r.FinderWarning(), "the rule leaves out 1 member (04000000 has 2 of the 3); 3 members reach the N only with items not from the finder") {
		t.Errorf("4 of 4: %+v %q", r.Cover.Short, r.FinderWarning())
	}
	d.N = 0
	// A required row a member lacks leaves it out too.
	if err := d.SetSlot(2, SlotRequired); err != nil {
		t.Fatal(err)
	}
	r = d.Sync()
	if len(r.Cover.Short) != 1 || r.Cover.Short[0].Missing != "$s2" || !strings.Contains(r.FinderWarning(), "lacks $s2") {
		t.Errorf("$s2 required: %+v %q", r.Cover.Short, r.FinderWarning())
	}
	if r.N != 2 || r.Cover.Tuned != 2 { // $s1 and $h1, which every member has
		t.Errorf("N %d tuned %d with $s2 required", r.N, r.Cover.Tuned)
	}
	// The feature two members lack can still be put in by hand.
	if err := d.SetSlot(9, SlotCondition); err != nil {
		t.Fatal(err)
	}
	if r = d.Sync(); !strings.Contains(r.Cond, "number_of_sections") || len(r.Cover.Short) != 2 {
		t.Errorf("the off feature as a condition: short %+v\n%s", r.Cover.Short, r.Cond)
	}
}

// The analyst's template stands when the cluster arrives, cluster
// cycles like the others, and a cart that lost its finder rows goes back
// to what its items suggest.
func TestFinderClusterTemplateChoice(t *testing.T) {
	d, f := finderDraft(t)
	d.CycleTemplate(1) // feature-anchor → config-blob, by hand
	d.SetFinder(f)
	if d.Template != ConfigBlob {
		t.Fatalf("the cluster replaced the analyst's template: %s", d.Template)
	}
	for range 2 {
		d.CycleTemplate(1)
	}
	if d.Template != FinderCluster {
		t.Fatalf("two steps on from config-blob: %s", d.Template)
	}
	d.CycleTemplate(1)
	if d.Template != StringsNofM {
		t.Fatalf("after cluster: %s", d.Template)
	}

	d, f = finderDraft(t)
	d.SetFinder(f)
	d.SetItems([]cart.Item{items()[6]}) // only the hand-added string is left
	d.SetFinder(f)
	if d.Template != StringsNofM {
		t.Errorf("no finder row in the cart: template %s", d.Template)
	}
	// Other templates keep their own N and mapping, and still say how the
	// rule sits on the cluster.
	d, f = finderDraft(t)
	d.SetFinder(f)
	d.CycleTemplate(1) // strings-n-of-m
	r := d.Sync()
	if d.Template != StringsNofM || r.N != 2 || r.Cover.Members != 5 || !strings.Contains(r.Text, `$s2 = "/gate.php?id=%s" wide`) {
		t.Errorf("strings-n-of-m over the cluster: N %d cover %+v\n%s", r.N, r.Cover, r.Text)
	}
	if strings.Contains(r.Cond, "number_of_sections") == false || len(r.Cover.Short) != 2 {
		t.Errorf("strings-n-of-m takes every feature as a condition, which two members lack: %+v", r.Cover.Short)
	}
}

// Every member has no counted row in common: the N is 1 and the hint
// warns.
func TestFinderClusterNoCommonRow(t *testing.T) {
	d, f := finderDraft(t)
	f.Members = append(f.Members, member(5, "elf", 90<<10, 4))
	d.SetFinder(f)
	r := d.Sync()
	if r.N != 1 || r.Cover.Tuned != 0 || len(r.Cover.Short) != 1 || !strings.Contains(r.FinderHint(), "a member has none of the 3 counted finder rows") {
		t.Errorf("N %d cover %+v %q", r.N, r.Cover, r.FinderHint())
	}
	if r.Guard != "" || !strings.Contains(r.GuardHint(), "no format guard") {
		t.Errorf("guard %q over pe and elf members: %q", r.Guard, r.GuardHint())
	}
}
