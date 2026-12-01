//go:build darwin

package cpus

import "golang.org/x/sys/unix"

// performance is hw.perflevel0.physicalcpu: the cores of the fastest
// kind. There is no such name on an Intel Mac, and the answer is 0.
func performance() int {
	n, err := unix.SysctlUint32("hw.perflevel0.physicalcpu")
	if err != nil {
		return 0
	}
	return int(n)
}
