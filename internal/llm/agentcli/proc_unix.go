//go:build unix

package agentcli

import (
	"os/exec"
	"syscall"
)

// ownGroup runs cmd in its own process group and makes its cancellation
// kill the whole group, so whatever the CLI started dies with it.
func ownGroup(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return nil
		}
		return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	}
}
