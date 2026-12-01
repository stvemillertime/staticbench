//go:build !darwin

package bench

import "errors"

const cloneNoFollow = 0

// clonefile is darwin-only (clonefile(2)): elsewhere cloneTree copies, and
// the tests that need a clone of a real home's file do not run (they are
// the maintainer's, on a Mac).
func clonefile(_, _ string, _ int) error { return errors.ErrUnsupported }
