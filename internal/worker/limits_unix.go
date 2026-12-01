//go:build unix

package worker

import "syscall"

// Limits the worker sets on itself before it reads anything.
const (
	// maxFiles: a sample, a rules file, the pipes and yr dump's.
	maxFiles = 256
	// maxFileSize bounds a file the worker writes (yr dump's copy of a
	// sample, in its own folder).
	maxFileSize = 4 << 30
)

// No RLIMIT_CPU: it counts a process's whole life, and a pooled worker
// that analyzed ten thousand samples would be killed for it. A call is
// bounded by the sample's deadline instead: the host kills the worker
// when it runs past it.

func commonLimits() error {
	for _, l := range []struct {
		res int
		v   uint64
	}{
		{syscall.RLIMIT_CORE, 0}, // no core file of a process full of a sample
		{syscall.RLIMIT_NOFILE, maxFiles},
		{syscall.RLIMIT_FSIZE, maxFileSize},
	} {
		if err := lower(l.res, l.v); err != nil {
			return err
		}
	}
	return nil
}

// lower sets both limits of res to v, or keeps them where they are below.
func lower(res int, v uint64) error {
	var cur syscall.Rlimit
	if err := syscall.Getrlimit(res, &cur); err != nil {
		return err
	}
	cur.Cur = min(cur.Cur, v)
	cur.Max = min(cur.Max, v)
	return syscall.Setrlimit(res, &cur)
}
