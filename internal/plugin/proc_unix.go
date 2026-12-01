//go:build unix

package plugin

import (
	"os/exec"
	"syscall"
)

// ownGroup runs cmd in a process group of its own, so that what the
// plugin starts can be killed with it.
func ownGroup(cmd *exec.Cmd) { cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true} }

// killGroup kills cmd's process group. The caller holds the lock that
// says the process has not been waited for yet (or is doing the wait).
func killGroup(cmd *exec.Cmd) {
	if cmd.Process != nil {
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	}
}
