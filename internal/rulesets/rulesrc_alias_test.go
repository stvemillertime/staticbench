package rulesets

import (
	"testing"

	"staticbench/internal/index"
	"staticbench/internal/rulesets/rulesrc"
)

// TestIndexConstants: rulesrc keeps its own copies of the index's rule
// set roles and rule statuses (it is a leaf, ADR 0003); they stay equal.
func TestIndexConstants(t *testing.T) {
	for _, c := range [][2]string{
		{rulesrc.RoleProd, index.RoleProd}, {rulesrc.RoleDrafts, index.RoleDrafts},
		{rulesrc.StatusPublished, index.StatusPublished}, {rulesrc.StatusDraft, index.StatusDraft},
	} {
		if c[0] != c[1] {
			t.Errorf("rulesrc has %q where index has %q", c[0], c[1])
		}
	}
}
