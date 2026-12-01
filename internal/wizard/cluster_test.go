package wizard

import (
	"strings"
	"testing"

	"staticbench/internal/cart"
	"staticbench/internal/evidence"
	"staticbench/internal/rulesets"
)

func member(n byte, format string, size int64, ids ...evidence.CartID) Member {
	var id evidence.BufferID
	id[0] = n
	return Member{SHA256: id, Format: format, Size: size, Items: ids}
}

// clusterDraft is the gate's case: a small DLL whose siblings are
// larger plain PEs. Three strings and a hex pattern, 2 of 4.
func clusterDraft(t *testing.T) *Draft {
	t.Helper()
	var its []cart.Item
	for _, it := range items() {
		if it.ID == 1 || it.ID == 2 || it.ID == 3 || it.ID == 7 {
			its = append(its, it)
		}
	}
	d := New(its, Sample{SHA256: sha, Size: 100 << 10, Format: "pe", DLL: true}, DefaultSetup("sm"), "2026-11-14")
	if d.Template != StringsNofM {
		t.Fatalf("template %s", d.Template)
	}
	return d
}

func TestGuardFromSampleUntilProbes(t *testing.T) {
	d := clusterDraft(t)
	r := d.Sync()
	if r.Guard != "is_pe_dll" || r.Size != 512<<10 || r.GuardHint() != "" {
		t.Fatalf("no cluster: %s %d %q", r.Guard, r.Size, r.GuardHint())
	}
	d.Cluster = &Cluster{Waiting: map[evidence.CartID]bool{1: true, 2: true}}
	r = d.Sync()
	if r.Guard != "is_pe_dll" || !strings.Contains(r.GuardHint(), "guard from this sample; 2 string probes still running") {
		t.Fatalf("waiting: %s %q", r.Guard, r.GuardHint())
	}
	// Probes done, but only the sample matched.
	d.Cluster = &Cluster{Probed: map[evidence.CartID]bool{1: true, 2: true}, Members: []Member{{SHA256: sha, Format: "pe", Size: 100 << 10, Items: []evidence.CartID{1, 2}}}}
	r = d.Sync()
	if r.Shape.FromCluster || r.Guard != "is_pe_dll" || !strings.Contains(r.GuardHint(), "no other malware") {
		t.Fatalf("alone: %+v %q", r.Shape, r.GuardHint())
	}
}

func TestGuardFromCluster(t *testing.T) {
	d := clusterDraft(t)
	d.Cluster = &Cluster{
		Probed: map[evidence.CartID]bool{1: true, 2: true, 7: true}, // the hex pattern has no finished probe
		Members: []Member{
			{SHA256: sha, Format: "pe", Size: 100 << 10, Items: []evidence.CartID{1, 2, 7}}, // the sample: counted once
			member(1, "pe", 64<<10, 1, 2),
			member(2, "pe", 553<<10, 1, 7),
			member(3, "pe", 300<<10, 2),                   // one probed string: with $h1 unprobed, 2 of 4 still possible
			member(4, "elf", 40<<20, evidence.CartID(99)), // matched by an item not in the rule
		},
	}
	r := d.Sync()
	sh := r.Shape
	if !sh.FromCluster || len(sh.Members) != 4 || sh.Need != 1 || sh.Probed != 3 || sh.MaxSize != 553<<10 {
		t.Fatalf("shape %+v", sh)
	}
	// is_pe, not the sample's is_pe_dll; twice the largest member → 2MB.
	if r.Guard != "is_pe" || r.Size != 2<<20 || d.GuardNow() != "is_pe" || d.SizeNow() != 2<<20 {
		t.Fatalf("auto %s %d / %s %d", r.Guard, r.Size, d.GuardNow(), d.SizeNow())
	}
	if !strings.Contains(r.Text, "is_pe\n        and filesize < 2MB") {
		t.Errorf("rule:\n%s", r.Text)
	}
	if h := r.GuardHint(); h != "guard from 4 cluster members (≥ 1 of 3 probed strings; pe 4)" || r.HintWarns() {
		t.Errorf("hint %q warns %v", h, r.HintWarns())
	}
	// Every pattern probed: 2 of 4 needs 2 probed hits, so member 3 drops.
	d.Cluster.Probed[3] = true
	if r = d.Sync(); len(r.Shape.Members) != 3 || r.Shape.Need != 2 {
		t.Fatalf("all probed %+v", r.Shape)
	}
	delete(d.Cluster.Probed, 3)

	// The analyst narrows the size: the hint counts who is left out.
	d.Size, d.SizeSet = 256<<10, true
	r = d.Sync()
	if h := r.GuardHint(); !strings.Contains(h, "2 cluster members are larger than 256KB") || !r.HintWarns() {
		t.Errorf("size hint %q", h)
	}
	d.Guard, d.GuardSet = "is_pe_dll", true
	if h := d.Sync().GuardHint(); !strings.Contains(h, "is_pe_dll is narrower than the cluster's pe") {
		t.Errorf("dll hint %q", h)
	}
	d.Guard = "is_elf"
	if h := d.Sync().GuardHint(); !strings.Contains(h, "4 cluster members are not elf") {
		t.Errorf("elf hint %q", h)
	}
	d.Meta.Set("description", "a test rule for the wizard")
	if chk, err := rulesets.CheckRule(rulesets.DefaultPrelude, d.Sync().Text); err != nil || !chk.OK() {
		t.Fatalf("%v %v", err, chk.Errors)
	}
}

func TestGuardMixedFormats(t *testing.T) {
	d := clusterDraft(t)
	d.Cluster = &Cluster{
		Probed:  map[evidence.CartID]bool{1: true},
		Members: []Member{member(1, "pe", 1<<20, 1), member(2, "", 2<<20, 1), member(3, "macho-fat", 90<<20, 1)},
	}
	r := d.Sync()
	if r.Guard != "" || r.Size != 0 {
		t.Fatalf("mixed: %q %d", r.Guard, r.Size)
	}
	if h := r.GuardHint(); !strings.Contains(h, "macho-fat 1, pe 1, unknown 1") && !strings.Contains(h, "pe 2") ||
		!strings.Contains(h, "no format guard") {
		t.Errorf("hint %q", h)
	}
	if strings.Contains(r.Text, "is_pe") || strings.Contains(r.Text, "filesize") {
		t.Errorf("rule:\n%s", r.Text)
	}
}

func TestGuardRequiredStrings(t *testing.T) {
	d := clusterDraft(t)
	for _, f := range []evidence.CartID{1, 2, 3, 7} {
		d.Tunes[f] = Tune{Slot: SlotOff}
	}
	d.Tunes[1] = Tune{Slot: SlotRequired}
	d.Cluster = &Cluster{
		Probed:  map[evidence.CartID]bool{1: true, 2: true},
		Members: []Member{member(1, "elf", 1<<20, 1), member(2, "pe", 1<<20, 2)},
	}
	r := d.Sync()
	if len(r.Shape.Members) != 2 || r.Shape.Need != 0 || !strings.Contains(r.GuardHint(), "the 1 probed required string") {
		t.Fatalf("%+v %q", r.Shape, r.GuardHint())
	}
	if r.Guard != "" {
		t.Errorf("pe sample + elf member: guard %q", r.Guard)
	}
}
