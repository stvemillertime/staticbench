package adapters

import (
	"slices"
	"testing"

	"staticbench/internal/evidence"
)

// TestFeaturesKeepEveryTime: a timestamp's key holds only its month, and
// every exact value under it is kept on the evidence (features/8): two
// certificates issued in one month are two times of one key, and a
// native parser's mirror of the field is the same field.
func TestFeaturesKeepEveryTime(t *testing.T) {
	b := &featBuilder{idx: map[string]int{}, perPath: map[string]int{}, capped: map[string]bool{}, skippedPaths: map[string]bool{}}
	const p = "pe.signatures.certificates.not_before"
	for _, v := range []string{"1708012345", "1708099999", "1708012345", "1712000000"} {
		b.add(p, p, v, "pe")
	}
	b.add("sb.lnk.write_time", "lnk.write_time", "1708012345", "lnk")
	b.add("pe.checksum", "pe.checksum", "1708012345", "pe")
	if len(b.out) != 4 {
		t.Fatalf("%d evidence, want 4: %+v", len(b.out), b.out)
	}
	feb := b.out[0]
	if feb.Key != "feature:"+p+"=2024-02" || !slices.Equal(feb.Times(), []int64{1708012345, 1708099999}) || feb.Value != "1708012345" {
		t.Errorf("february: %s %v %q", feb.Key, feb.Times(), feb.Value)
	}
	if apr := b.out[1]; !slices.Equal(apr.Times(), []int64{1712000000}) {
		t.Errorf("april: %v", apr.Times())
	}
	lnk := b.out[2]
	if id, ok := lnk.StampField(); !ok || evidence.StampPath(id) != "lnk.write_time" || !slices.Equal(lnk.Times(), []int64{1708012345}) {
		t.Errorf("the mirror: %v %v", lnk.Times(), ok)
	}
	if b.out[3].Times() != nil || b.out[3].Meta[evidence.MetaTimes] != "" {
		t.Errorf("a checksum has times: %+v", b.out[3])
	}
}
