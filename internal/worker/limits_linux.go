//go:build linux

package worker

import (
	"syscall"

	"golang.org/x/sys/unix"
)

const (
	sandboxNameOS = "rlimits and no new privileges (no sandbox-exec off macOS)"
	sandboxOS     = true
)

// maxAddress bounds the worker's address space: far above what a scan
// needs (a 4 GiB sample mapped, a 4 GiB heap), and below what would
// drive the machine into swap.
const maxAddress = 64 << 30

// limitSelf sets the rlimits and PR_SET_NO_NEW_PRIVS: nothing the worker
// runs (yr dump) can gain privileges by a set-uid program.
func limitSelf() error {
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		return err
	}
	if err := lower(syscall.RLIMIT_AS, maxAddress); err != nil {
		return err
	}
	return commonLimits()
}
