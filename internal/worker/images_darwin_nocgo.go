//go:build darwin && !cgo

package worker

// loadedImages is empty without cgo: such a build links no C library.
func loadedImages() []string { return nil }
