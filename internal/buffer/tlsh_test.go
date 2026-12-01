package buffer

import (
	"context"
	"math/rand/v2"
	"testing"
)

func TestTLSHDistance(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	a := make([]byte, 4096)
	for i := range a {
		a[i] = byte(r.IntN(256))
	}
	b := append([]byte(nil), a...)
	for i := 0; i < 200; i++ {
		b[r.IntN(len(b))] ^= 0xff
	}
	da, _ := ComputeDigests(context.Background(), a, false)
	db, _ := ComputeDigests(context.Background(), b, false)
	if d, ok := TLSHDistance(da.TLSH, da.TLSH); !ok || d != 0 {
		t.Errorf("self distance %d %v", d, ok)
	}
	d, ok := TLSHDistance(da.TLSH, db.TLSH)
	if !ok || d <= 0 {
		t.Errorf("distance %d %v", d, ok)
	}
	if d2, _ := TLSHDistance(db.TLSH, da.TLSH); d2 != d {
		t.Errorf("not symmetric: %d %d", d, d2)
	}
	for _, bad := range []string{"", "T1", "T1zz", "T2" + da.TLSH[2:], da.TLSH[:40], "T1" + string(make([]byte, 70))} {
		if _, ok := TLSHDistance(da.TLSH, bad); ok {
			t.Errorf("accepted %q", bad)
		}
	}
}
