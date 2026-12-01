//go:build !darwin

package cpus

// performance is 0 off macOS: every CPU counts.
func performance() int { return 0 }
