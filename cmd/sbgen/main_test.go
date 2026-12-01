package main

import (
	"bytes"
	"debug/pe"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSbgenPE(t *testing.T) {
	out := filepath.Join(t.TempDir(), "x.exe")
	var so, se bytes.Buffer
	if err := run([]string{"pe", "-size", "65536", "-arch", "arm64", "-dll", out}, &so, &se); err != nil {
		t.Fatal(err, se.String())
	}
	b, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	if len(b) != 65536 {
		t.Errorf("size %d", len(b))
	}
	f, err := pe.NewFile(bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	if f.Machine != pe.IMAGE_FILE_MACHINE_ARM64 || f.Characteristics&pe.IMAGE_FILE_DLL == 0 {
		t.Errorf("machine %#x chars %#x", f.Machine, f.Characteristics)
	}
	if err := run([]string{"pe", out}, &so, &se); err == nil {
		t.Error("overwrote an existing file")
	}
}

func TestSbgenCorpus(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "c")
	var so, se bytes.Buffer
	if err := run([]string{"corpus", "-seed", "5", dir}, &so, &se); err != nil {
		t.Fatal(err)
	}
	for _, sub := range []string{"mal", "good"} {
		if es, err := os.ReadDir(filepath.Join(dir, sub)); err != nil || len(es) == 0 {
			t.Fatalf("%s: %d entries, %v", sub, len(es), err)
		}
	}
	if !strings.Contains(so.String(), "wrote ") {
		t.Errorf("output %q", so.String())
	}
	if err := run([]string{"bogus"}, &so, &se); err == nil {
		t.Error("unknown command accepted")
	}
}
