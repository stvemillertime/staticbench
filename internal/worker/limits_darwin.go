//go:build darwin

package worker

// limitSelf sets the rlimits. RLIMIT_AS is left alone: macOS does not
// enforce it the way Linux does, and the polled memory limit holds the
// worker's footprint instead.
func limitSelf() error { return commonLimits() }
