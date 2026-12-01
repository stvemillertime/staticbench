//go:build !unix

package corpus

import "errors"

func deviceOf(string) (uint64, error) { return 0, errors.ErrUnsupported }
