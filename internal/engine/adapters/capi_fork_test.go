//go:build yrx_fork

package adapters

import (
	"reflect"
	"testing"

	"staticbench/internal/engine/yarax"
	"staticbench/testdata/gen"
)

// TestFeaturesCAPIMatchesDump: the capi and dump module outputs give the
// same evidence through the features adapter, on every wellformed and
// malformed fixture plus dex and lnk.
func TestFeaturesCAPIMatchesDump(t *testing.T) {
	d := dump(t)
	c, err := yarax.NewCAPI()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	if in := NewFeatures(c).Info(); in.Name != ModuleEngineName {
		t.Fatalf("Info = %+v", in)
	}
	vs := append(gen.Wellformed(), gen.Malformed()...)
	vs = append(vs, gen.Variant{Name: "dex", Data: gen.DEX("Lsb/A;")}, gen.Variant{Name: "lnk", Data: gen.LNK("sb", 1_700_000_000)})
	for _, v := range vs {
		buf := memBuf(v.Data)
		a := runAll(t, NewFeatures(c), buf, "")
		b := runAll(t, NewFeatures(d), buf, writeTemp(t, v.Name, v.Data))
		if !reflect.DeepEqual(a.Evidence, b.Evidence) {
			t.Errorf("%s: capi and dump evidence differ (%d vs %d)", v.Name, len(a.Evidence), len(b.Evidence))
		}
	}
}
