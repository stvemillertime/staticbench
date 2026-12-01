package fsutil

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

func entries(t *testing.T, dir string) []string {
	t.Helper()
	des, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, d := range des {
		out = append(out, d.Name())
	}
	return out
}

func TestWriteAtomic(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "a.toml")
	for _, opt := range [][]Option{nil, {NoSync}} {
		if err := WriteAtomic(p, []byte("one"), 0o600, opt...); err != nil {
			t.Fatal(err)
		}
		if err := WriteAtomic(p, []byte("two"), 0o600, opt...); err != nil {
			t.Fatal(err)
		}
		b, _ := os.ReadFile(p)
		if string(b) != "two" {
			t.Fatalf("read %q", b)
		}
		fi, _ := os.Stat(p)
		if fi.Mode().Perm() != 0o600 {
			t.Fatalf("mode %v", fi.Mode())
		}
		if got := entries(t, dir); len(got) != 1 {
			t.Fatalf("left %v", got)
		}
	}
}

func TestFailedWriteLeavesTarget(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "a")
	if err := WriteAtomic(p, []byte("kept"), 0o644); err != nil {
		t.Fatal(err)
	}
	boom := errors.New("boom")
	err := WriteAtomicFunc(p, 0o644, func(w io.Writer) error {
		_, _ = w.Write([]byte("partial"))
		return boom
	})
	if !errors.Is(err, boom) {
		t.Fatalf("err %v", err)
	}
	b, _ := os.ReadFile(p)
	if string(b) != "kept" {
		t.Fatalf("target %q", b)
	}
	if got := entries(t, dir); len(got) != 1 {
		t.Fatalf("left %v", got)
	}
	f, err := Create(p, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	f.Abort()
	f.Abort()
	if got := entries(t, dir); len(got) != 1 {
		t.Fatalf("abort left %v", got)
	}
}

// Two writers at once never share a temporary file (the TUI and a CLI
// command writing ui.toml): each write lands whole.
func TestConcurrentWritersDoNotShareTemp(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "ui.toml")
	var wg sync.WaitGroup
	for i := range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			data := make([]byte, 64<<10)
			for j := range data {
				data[j] = byte('a' + i)
			}
			if err := WriteAtomic(p, data, 0o600, NoSync); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	b, _ := os.ReadFile(p)
	for _, c := range b {
		if c != b[0] {
			t.Fatal("two writes were mixed in one file")
		}
	}
	if got := entries(t, dir); len(got) != 1 {
		t.Fatalf("left %v", got)
	}
}

func TestWriteAtomicInStaysInRoot(t *testing.T) {
	set := t.TempDir()
	out := t.TempDir()
	if err := os.Symlink(out, filepath.Join(set, "loaderx")); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(set)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	if err := WriteAtomicIn(root, "loaderx/R.yar", []byte("rule"), 0o644); err == nil {
		t.Fatal("a write followed a link out of the root")
	}
	if got := entries(t, out); len(got) != 0 {
		t.Fatalf("written outside: %v", got)
	}
	if err := root.Mkdir("loadery", 0o755); err != nil {
		t.Fatal(err)
	}
	if err := WriteAtomicIn(root, "loadery/R.yar", []byte("rule"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := MoveIn(root, "loadery/R.yar", "loadery/R.yar.off"); err != nil {
		t.Fatal(err)
	}
	if got := entries(t, filepath.Join(set, "loadery")); len(got) != 1 || got[0] != "R.yar.off" {
		t.Fatalf("loadery holds %v", got)
	}
}

func TestInstallAndMove(t *testing.T) {
	dir := t.TempDir()
	tmp := filepath.Join(dir, ".x")
	if err := os.WriteFile(tmp, []byte("x"), 0o400); err != nil {
		t.Fatal(err)
	}
	if err := Install(tmp, filepath.Join(dir, "x"), 0o400); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, "build"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := Move(filepath.Join(dir, "build"), filepath.Join(dir, "0001")); err != nil {
		t.Fatal(err)
	}
	if got := entries(t, dir); len(got) != 2 {
		t.Fatalf("dir %v", got)
	}
}
