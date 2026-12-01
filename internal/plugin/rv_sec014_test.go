package plugin_test

import (
	"context"
	"crypto/sha256"
	"fmt"
	"os"
	"testing"
	"time"

	"staticbench/internal/plugin"
)

// TestRVSEC014EntryRunsFromItsCopy: the
// entry was checked by path and then run by path, so a swap between the
// two ran another file. Start now runs a private copy of the file it
// opened and checked: its sha256 is Proc.Build, an entry changed after
// the start changes nothing that runs, and the copy's folder is gone once
// the plugin is.
func TestRVSEC014EntryRunsFromItsCopy(t *testing.T) {
	m := install(t, "copied", "engine", "ok") // builds the fake in the temporary folder first
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)
	b, err := os.ReadFile(m.EntryPath())
	if err != nil {
		t.Fatal(err)
	}
	want := fmt.Sprintf("%x", sha256.Sum256(b))
	if got, err := m.EntryBuild(); err != nil || got != want {
		t.Errorf("EntryBuild %q, %v; want %q", got, err, want)
	}
	var p *plugin.Proc
	soon(t, 10*time.Second, "Start", func() { p, err = plugin.Start(context.Background(), m, plugin.Options{HostVersion: "test"}) })
	if err != nil {
		t.Fatal(err)
	}
	if p.Build() != want {
		t.Errorf("Build %q, want %q", p.Build(), want)
	}
	if es, _ := os.ReadDir(tmp); len(es) != 1 {
		t.Errorf("the private copy's folder: %v", es)
	}
	// The entry swapped for another program while it runs.
	if err := os.Remove(m.EntryPath()); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(m.EntryPath(), []byte("#!/bin/sh\necho swapped\n"), 0o700); err != nil { //nolint:gosec // the test's own plugin
		t.Fatal(err)
	}
	var echoed any
	if err := p.Call(context.Background(), "echo", map[string]any{"x": 1}, &echoed); err != nil {
		t.Errorf("the copy stopped answering after the entry was swapped: %v", err)
	}
	soon(t, 5*time.Second, "Close", func() { _ = p.Close() })
	deadline := time.Now().Add(3 * time.Second)
	for {
		es, _ := os.ReadDir(tmp)
		if len(es) == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the private copy's folder outlived the plugin: %v", es)
		}
		time.Sleep(10 * time.Millisecond)
	}
}
