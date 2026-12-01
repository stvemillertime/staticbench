//go:build perfprobe

// The R3 profiling probe, built only with
// `-tags perfprobe`. With STATICBENCH_PPROF naming a folder, the process
// profiles its CPU from the start; SIGUSR1 writes heap, allocs, goroutine,
// block and mutex profiles (numbered), and SIGUSR2 ends the CPU profile
// running (cpu.pprof, then cpu-2.pprof, …) or starts the next one.
// The shipped binary has none of this.

package main

import (
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"runtime/pprof"
	"syscall"
)

func init() {
	dir := os.Getenv("STATICBENCH_PPROF")
	if dir == "" {
		return
	}
	if err := os.MkdirAll(dir, 0o700); err != nil { //nolint:gosec // the developer names the folder
		return
	}
	runtime.SetBlockProfileRate(int(1e6)) // a sample per ms blocked
	runtime.SetMutexProfileFraction(10)
	cpu, err := os.Create(filepath.Join(dir, "cpu.pprof")) //nolint:gosec // the developer names the folder
	if err == nil {
		_ = pprof.StartCPUProfile(cpu)
	}
	ch := make(chan os.Signal, 4)
	signal.Notify(ch, syscall.SIGUSR1, syscall.SIGUSR2)
	go func() {
		n, ncpu := 0, 1
		for s := range ch {
			if s == syscall.SIGUSR2 {
				if cpu != nil {
					pprof.StopCPUProfile()
					_ = cpu.Close()
					cpu = nil
					continue
				}
				ncpu++
				if cpu, err = os.Create(filepath.Join(dir, fmt.Sprintf("cpu-%d.pprof", ncpu))); err == nil { //nolint:gosec // the developer names the folder
					_ = pprof.StartCPUProfile(cpu)
				}
				continue
			}
			n++
			runtime.GC()
			for _, p := range []string{"heap", "allocs", "goroutine", "block", "mutex"} {
				if f, err := os.Create(filepath.Join(dir, fmt.Sprintf("%s-%d.pprof", p, n))); err == nil { //nolint:gosec // the developer names the folder
					_ = pprof.Lookup(p).WriteTo(f, 0)
					_ = f.Close()
				}
			}
		}
	}()
}
