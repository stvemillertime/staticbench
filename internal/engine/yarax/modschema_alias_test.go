package yarax

import "testing"

// TestFeatureModulesInSchema: every module the features adapter dumps has
// a schema (modschema).
func TestFeatureModulesInSchema(t *testing.T) {
	s, err := ModuleSchema()
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range FeatureModules {
		if s.Modules[m] == nil {
			t.Errorf("module %s missing", m)
		}
	}
}
