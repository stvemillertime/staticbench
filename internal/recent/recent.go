// Package recent keeps the list of files opened in the TUI, newest
// first, for the Open… picker. It is
// recent.toml under the staticbench home and holds a path, the sha256
// when it is known, the sniffed format and the time, never file bytes.
package recent

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/BurntSushi/toml"

	"staticbench/internal/fsutil"
	"staticbench/internal/tomlsafe"
)

// Max is how many files the list keeps.
const Max = 50

// File is one opened file.
type File struct {
	Path   string    `toml:"path"`
	SHA256 string    `toml:"sha256,omitempty"`
	Format string    `toml:"format,omitempty"`
	Opened time.Time `toml:"opened"`
}

type doc struct {
	File []File `toml:"file"`
}

// Store reads and writes one recent.toml. Its methods may be called from
// several goroutines.
type Store struct {
	path string
	mu   sync.Mutex
}

// Open names the list's file; nothing is read until Load.
func Open(path string) *Store { return &Store{path: path} }

// Load reads the list, newest first. A missing file is an empty list.
func (s *Store) Load() ([]File, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.load()
}

func (s *Store) load() ([]File, error) {
	b, err := os.ReadFile(s.path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var d doc
	if err := tomlsafe.Unmarshal(b, &d); err != nil {
		return nil, err
	}
	out := d.File[:0]
	for _, f := range d.File {
		if f.Path != "" && len(out) < Max {
			out = append(out, f)
		}
	}
	return out, nil
}

// Add puts f first, dropping an older entry of the same path, writes the
// list and returns it. A list that cannot be read is started over.
func (s *Store) Add(f File) ([]File, error) {
	return s.AddAll([]File{f})
}

// AddAll adds several files in one write; the last one ends up first.
func (s *Store) AddAll(files []File) ([]File, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	list, _ := s.load()
	for _, f := range files {
		if f.Path == "" {
			continue
		}
		out := []File{f}
		for _, o := range list {
			if o.Path != f.Path && len(out) < Max {
				out = append(out, o)
			}
		}
		list = out
	}
	var buf bytes.Buffer
	if err := toml.NewEncoder(&buf).Encode(doc{File: list}); err != nil {
		return list, err
	}
	if err := os.MkdirAll(filepath.Dir(s.path), 0o700); err != nil {
		return list, err
	}
	return list, fsutil.WriteAtomic(s.path, buf.Bytes(), 0o600)
}
