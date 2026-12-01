package recent

import (
	"os"
	"path/filepath"
	"testing"
)

// FuzzLoad: the recent-files list as anything may
// have left it.
func FuzzLoad(f *testing.F) {
	f.Add([]byte("[[file]]\npath = \"/a\"\nsha256 = \"00\"\n"))
	f.Fuzz(func(t *testing.T, b []byte) {
		p := filepath.Join(t.TempDir(), "recent.toml")
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
		_, _ = Open(p).Load()
	})
}
