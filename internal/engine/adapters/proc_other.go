//go:build !unix

package adapters

import "os/exec"

// setProcessGroup leaves cmd as is: CommandContext kills the process.
func setProcessGroup(*exec.Cmd) {}
