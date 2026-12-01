package inflight

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"testing"
)

func TestMarks(t *testing.T) {
	cache := t.TempDir()
	m, err := Open(cache, "analyze")
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Set(0, "abc", "yara"); err != nil {
		t.Fatal(err)
	}
	if err := m.Set(1, "def"); err != nil {
		t.Fatal(err)
	}
	m.Clear(1)
	// This process is alive but its marker is listed: the command reads
	// markers only at its start, before it writes any of its own.
	got, err := Leftover(cache, "analyze")
	if err != nil || len(got) != 1 || !slices.Equal(got[0].Lines, []string{"abc", "yara"}) {
		t.Fatalf("leftover %+v, %v", got, err)
	}
	if other, _ := Leftover(cache, "ingest"); len(other) != 0 {
		t.Fatalf("ingest sees analyze's markers: %+v", other)
	}
	if err := got[0].Remove(); err != nil {
		t.Fatal(err)
	}
	if got, _ := Leftover(cache, "analyze"); len(got) != 0 {
		t.Fatalf("after Remove: %+v", got)
	}
}

// TestLiveProcessKeepsItsMarkers: another running process's marker is
// not a crash.
func TestLiveProcessKeepsItsMarkers(t *testing.T) {
	cache := t.TempDir()
	cmd := exec.Command("sleep", "30")
	if err := cmd.Start(); err != nil {
		t.Skip(err)
	}
	defer func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }()
	if err := os.MkdirAll(Dir(cache), 0o700); err != nil {
		t.Fatal(err)
	}
	live := filepath.Join(Dir(cache), "analyze-"+strconv.Itoa(cmd.Process.Pid)+"-0")
	if err := os.WriteFile(live, []byte("abc\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, _ := Leftover(cache, "analyze"); len(got) != 0 {
		t.Fatalf("a live process's marker listed: %+v", got)
	}
	_ = cmd.Process.Kill()
	_ = cmd.Wait()
	if got, _ := Leftover(cache, "analyze"); len(got) != 1 {
		t.Fatalf("a dead process's marker not listed: %+v", got)
	}
}

func TestNoCache(t *testing.T) {
	m, err := Open("", "analyze")
	if err != nil || m.Set(0, "x") != nil {
		t.Fatal(err)
	}
	m.Clear(0)
	if got, err := Leftover("", "analyze"); got != nil || err != nil {
		t.Fatal(got, err)
	}
}
