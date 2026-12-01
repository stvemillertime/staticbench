package llmstore

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"staticbench/internal/fsutil"
)

// writeJSON writes v to path through a temporary file and a rename, so a
// reader never sees half a file. Folders are 0700, files 0600.
func writeJSON(path string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if err := fsutil.WriteAtomic(path, append(b, '\n'), 0o600); err != nil {
		return fmt.Errorf("llmstore: %w", err)
	}
	return nil
}

// maxFile bounds what is read back: a cached turn or a kept thread far
// past this was not written by staticbench.
const maxFile = 16 << 20

func readJSON(path string, v any) error {
	fi, err := os.Stat(path)
	if err != nil {
		return err
	}
	if fi.Size() > maxFile {
		return fmt.Errorf("llmstore: %s is %d bytes, over %d", path, fi.Size(), maxFile)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(b, v); err != nil {
		return fmt.Errorf("llmstore: %s: %w", path, err)
	}
	return nil
}
