//go:build !unix

package worker

const (
	sandboxNameOS = "none"
	sandboxOS     = false
)

func limitSelf() error { return nil }
