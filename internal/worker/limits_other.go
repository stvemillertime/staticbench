//go:build unix && !darwin && !linux

package worker

const (
	sandboxNameOS = "rlimits only"
	sandboxOS     = false
)

func limitSelf() error { return commonLimits() }
