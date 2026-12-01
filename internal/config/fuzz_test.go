package config

import (
	"os"
	"path/filepath"
	"testing"
)

// FuzzReadFiles: ui.toml and config.toml as anything
// may have left them. Either reads to a value or to an error.
func FuzzReadFiles(f *testing.F) {
	f.Add([]byte("theme = \"mocha\"\nplugins = [\"a\"]\n[layout]\n"))
	f.Add([]byte("[llm.claude]\npath = \"claude\"\ntimeout = \"1h\"\n"))
	f.Add([]byte("a = [[[[[[[[[[1]]]]]]]]]]\n"))
	f.Fuzz(func(t *testing.T, b []byte) {
		p := filepath.Join(t.TempDir(), "f.toml")
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
		_, _ = ReadUI(p)
		_, _, _ = ReadFile(p)
	})
}
