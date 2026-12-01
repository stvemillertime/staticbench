//go:build darwin && cgo

package plugin

/*
#include <libproc.h>
#include <sys/resource.h>

static long long sb_footprint(int pid) {
	struct rusage_info_v2 ri;
	if (proc_pid_rusage(pid, RUSAGE_INFO_V2, (rusage_info_t *)&ri) != 0) {
		return -1;
	}
	return (long long)ri.ri_phys_footprint;
}
*/
import "C"

// MemoryCapped reports whether a manifest's memory_mb is enforced on
// this system.
const MemoryCapped = true

// processMemory is the memory the process holds, in bytes: its physical
// footprint, the number Activity Monitor shows.
func processMemory(pid int) (int64, bool) {
	n := int64(C.sb_footprint(C.int(pid)))
	return n, n >= 0
}
