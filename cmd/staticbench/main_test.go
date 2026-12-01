package main

import (
	"context"
	"fmt"
	"os"
	"testing"

	"staticbench/internal/worker"
)

// TestMain serves as the scan worker when the batch commands under test
// start this binary as one (os.Executable with the worker subcommand), as
// the real binary does: the commands' tests run their workers for real.
func TestMain(m *testing.M) {
	if len(os.Args) > 1 && os.Args[1] == worker.SubCommand {
		if err := worker.Serve(context.Background()); err != nil {
			fmt.Fprintln(os.Stderr, "worker:", err)
			os.Exit(1)
		}
		os.Exit(0)
	}
	analyzeWorkers = func() int { return 4 }
	os.Exit(m.Run())
}

// TestRootWarning: as root (euid 0) main warns once; not as a user, and
// not in the scan worker, which its parent already warned for.
func TestRootWarning(t *testing.T) {
	if rootWarning(0, []string{"triage", "x"}) == "" || rootWarning(0, nil) == "" {
		t.Error("no warning as root")
	}
	if rootWarning(501, nil) != "" || rootWarning(0, []string{worker.SubCommand}) != "" {
		t.Error("a warning that should not be")
	}
}
