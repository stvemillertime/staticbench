//go:build !linux && !(darwin && cgo)

package plugin

// MemoryCapped reports whether a manifest's memory_mb is enforced on
// this system: here a process's memory cannot be measured, so it is not.
const MemoryCapped = false

func processMemory(int) (int64, bool) { return 0, false }
