package yarax

import (
	"context"
	"os"
	"os/exec"
	"testing"
)

// TestRVSEC010DumpWritesNoFile: a derived
// buffer's bytes (a decoded payload) are written to a file in $TMPDIR for
// yr dump to read, where antivirus and backup tools see them, and where a
// kill leaves them. yr dump reads standard input.
func TestRVSEC010DumpWritesNoFile(t *testing.T) {
	if _, err := exec.LookPath("yr"); err != nil {
		t.Skip("no yr")
	}
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)
	d, err := NewDump("")
	if err != nil {
		t.Fatal(err)
	}
	seen := make(chan int, 1)
	go func() {
		n := 0
		for range 2000 {
			if ents, _ := os.ReadDir(tmp); len(ents) > n {
				n = len(ents)
			}
		}
		seen <- n
	}()
	if _, err := d.Outputs(context.Background(), Input{Data: make([]byte, 64<<20)}); err != nil {
		t.Fatal(err)
	}
	if n := <-seen; n > 0 {
		t.Errorf("%d files were written in TMPDIR", n)
	}
}
