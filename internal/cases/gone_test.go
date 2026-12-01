package cases

import (
	"crypto/sha256"
	"strings"
	"testing"

	"staticbench/internal/evidence"
)

// TestOldClusterMemberLoads: a case saved when samples had families lists
// "families" on each cluster member. It still loads, the member is whole,
// and the case is written back without them.
func TestOldClusterMemberLoads(t *testing.T) {
	other := evidence.BufferID(sha256.Sum256([]byte("other")))
	c := fullCase()
	c.Cluster = &Cluster{
		Members: []ClusterMember{{ID: other, Format: "pe", Size: 4096}},
		Rows:    []ClusterRow{{Item: c.Items[0].ID, Members: []evidence.BufferID{other}, Of: 2, Cover: 2}},
	}
	b, err := Encode(c)
	if err != nil {
		t.Fatal(err)
	}
	const at = `"format": "pe",`
	if strings.Count(string(b), at) != 1 {
		t.Fatalf("the member is not written as expected:\n%s", b)
	}
	old := strings.Replace(string(b), at, `"families": ["qakbot", "pikabot"], `+at, 1)
	got, err := Decode([]byte(old))
	if err != nil {
		t.Fatalf("an old case: %v", err)
	}
	if got.Cluster == nil || len(got.Cluster.Members) != 1 || got.Cluster.Members[0] != c.Cluster.Members[0] ||
		len(got.Cluster.Rows) != 1 || got.Cluster.Rows[0].Cover != 2 || len(got.Items) != len(c.Items) {
		t.Fatalf("decoded cluster %+v", got.Cluster)
	}
	again, err := Encode(got)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(again), "famil") || string(again) != string(b) {
		t.Errorf("written back:\n%s", again)
	}
}
