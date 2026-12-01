//go:build !unix

package agentcli

import "os/exec"

// ownGroup: elsewhere cancellation kills the CLI alone.
func ownGroup(*exec.Cmd) {}
