package main

import (
	"fmt"

	"github.com/spf13/cobra"

	"staticbench/internal/config"
	"staticbench/internal/worker"
)

// newWorkerCmd is `staticbench worker`, the scan worker the batch
// commands start (internal/worker). It is hidden: it
// speaks JSON-RPC on its standard input and output, to its parent only.
func newWorkerCmd() *cobra.Command {
	return &cobra.Command{
		Use:    worker.SubCommand,
		Short:  "Serve as a scan worker (started by staticbench, not by hand)",
		Hidden: true,
		Args:   cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return worker.Serve(cmd.Context())
		},
	}
}

// workerPool is a batch command's scan worker pool, size workers at
// once, with ui.toml's [limits]: the sample deadline and the worker's
// memory. nil when [limits] in_process is set: the run parses and scans
// in this process.
func workerPool(ui config.UI, size int) *worker.Pool {
	if ui.Limits.InProcess {
		return nil
	}
	return worker.New(worker.Config{Size: size, MemoryMB: ui.Limits.WorkerMemoryMB, Timeout: ui.SampleTimeout()})
}

// batchPool is workerPool for a command that prints: with no sandbox to
// run the workers under, it says so on the command's standard error
// before the run, once.
func batchPool(cmd *cobra.Command, ui config.UI, size int) *worker.Pool {
	wp := workerPool(ui, size)
	if wp != nil {
		noSandbox(worker.Sandbox, func(what, why string) {
			fmt.Fprintf(cmd.ErrOrStderr(), "warning: %s: %s\n", what, why)
		})
	}
	return wp
}

// noSandbox warns when the scan workers have nothing to confine them:
// how is worker.Sandbox. The TUI and the headless open keep it as a
// startup notice, so the Status ledger's startup step shows it.
func noSandbox(how func() (string, bool), warn func(what, why string)) {
	if why, ok := how(); !ok {
		warn("sandbox", "the scan workers run without one, so a file that takes over a worker has this account's reach: "+why)
	}
}

// readUI is ui.toml, or its zero value when it cannot be read (the
// defaults: scan workers on).
func readUI(paths config.Paths) config.UI {
	ui, _ := config.ReadUI(paths.UIPath())
	return ui
}
