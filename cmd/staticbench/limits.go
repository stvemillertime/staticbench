package main

import (
	"os"
	"runtime/debug"

	"staticbench/internal/config"
)

// applyMemoryLimit sets the Go runtime's soft memory limit from ui.toml's
// [limits] memory_mb, before any command runs. Near the
// limit the collector works harder, so the heap a hostile sample grows
// goes back sooner and the machine is not driven into swap. It is soft:
// a run that needs more still gets it. No home or no ui.toml, or 0, is
// the runtime's default (none); GOMEMLIMIT in the environment wins.
func applyMemoryLimit() {
	if _, set := os.LookupEnv("GOMEMLIMIT"); set {
		return
	}
	paths, err := config.Load()
	if err != nil {
		return
	}
	ui, err := config.ReadUI(paths.UIPath())
	if err != nil {
		return
	}
	if n := ui.MemoryLimit(); n > 0 {
		debug.SetMemoryLimit(n)
	}
}
