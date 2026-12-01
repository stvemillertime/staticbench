// Package cpus says how many of this machine's CPUs are worth a worker
// each. On Apple Silicon the CPUs are of two kinds, and a pool that gives
// the efficiency cores a worker too gains nothing by it: corpus analyze
// over 2,342 real samples ran 380 samples/s with 12 workers (the
// performance cores of the build machine) and 366 to 386 with 16 (all of
// its CPUs). Measured on macOS 27.2.1, Nov 30 2026.
package cpus

import "runtime"

// Performance is how many performance cores there are: every CPU on a
// machine with one kind (an Intel Mac, Linux), and never more than
// runtime.NumCPU or less than 1.
func Performance() int {
	n := runtime.NumCPU()
	if p := performance(); p > 0 && p < n {
		return p
	}
	return max(n, 1)
}
