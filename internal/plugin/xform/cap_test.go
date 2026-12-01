package xform

import (
	"testing"

	"staticbench/internal/plugin"
)

// TestRVSEC014WASMMemoryCap: a wasm module
// runs inside staticbench's own process, so its manifest's memory_mb (up
// to 4096) is held to the Set's cap, 512 MB unless the analyst raises it
// in Settings; a step's error says which of the two held it.
func TestRVSEC014WASMMemoryCap(t *testing.T) {
	m := &plugin.Manifest{Name: "big", Runtime: plugin.WASM, Kind: plugin.Transform}
	m.Limits.MemoryMB = 4096
	small := &plugin.Manifest{Name: "small", Runtime: plugin.WASM, Kind: plugin.Transform}
	small.Limits.MemoryMB = 64
	s := New(Options{})
	defer s.Close()
	if mb, capped := s.memoryMB(m); mb != DefaultWASMMemoryMB || !capped {
		t.Errorf("default: %d MB, capped %v", mb, capped)
	}
	if mb, capped := s.memoryMB(small); mb != 64 || capped {
		t.Errorf("a module under the cap: %d MB, capped %v", mb, capped)
	}
	if got := s.capText(m); got != "its memory is capped at 512 MB by Settings, below its memory_mb of 4096" {
		t.Errorf("capText %q", got)
	}
	s.SetWASMMemory(2048)
	if mb, _ := s.memoryMB(m); mb != 2048 {
		t.Errorf("raised to 2048: %d MB", mb)
	}
	s.SetWASMMemory(3000) // not a step: the default
	if mb, _ := s.memoryMB(m); mb != DefaultWASMMemoryMB {
		t.Errorf("3000: %d MB", mb)
	}
	if mb, _ := New(Options{WASMMemoryMB: 4096}).memoryMB(m); mb != 4096 {
		t.Errorf("Options 4096: %d MB", mb)
	}
}
