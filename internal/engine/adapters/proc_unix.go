//go:build unix

package adapters

import (
	"os/exec"
	"syscall"
)

// setProcessGroup runs cmd in its own process group and makes context
// cancellation kill the whole group, so helpers FLOSS spawns die with it.
func setProcessGroup(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return nil
		}
		return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	}
}
