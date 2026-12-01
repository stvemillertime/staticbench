package yarax

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

// TestDumpOutputCapped: a yr dump that prints without end is killed at
// MaxDumpOutput and is an error, not a buffer that grows.
func TestDumpOutputCapped(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell script")
	}
	yr := filepath.Join(t.TempDir(), "yr")
	// yes prints forever; the stand-in for a module tree with no end.
	if err := os.WriteFile(yr, []byte("#!/bin/sh\nexec yes '{\"pe\":{}}'\n"), 0o700); err != nil { //nolint:gosec // test script
		t.Fatal(err)
	}
	old := MaxDumpOutput
	MaxDumpOutput = 1 << 20
	t.Cleanup(func() { MaxDumpOutput = old })
	d := &Dump{yr: yr}
	start := time.Now()
	_, err := d.Outputs(context.Background(), Input{Data: []byte("MZ")})
	if !errors.Is(err, ErrDumpTooLarge) {
		t.Fatalf("err = %v, want ErrDumpTooLarge", err)
	}
	if el := time.Since(start); el > 10*time.Second {
		t.Fatalf("took %s", el)
	}
}
