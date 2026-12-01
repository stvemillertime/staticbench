//go:build !darwin

package corpus

import "errors"

// cloneFile is darwin-only (clonefile(2)); elsewhere Put always copies.
func cloneFile(_, _ string) error { return errors.ErrUnsupported }
