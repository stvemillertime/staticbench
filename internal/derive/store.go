package derive

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"staticbench/internal/evidence"
	"staticbench/internal/fsutil"
)

// sidecarFormat is the "format" field of a derived.json.
const sidecarFormat = "staticbench.derived/1"

// maxSidecar bounds what Load reads; a sidecar is a few hundred bytes a
// node.
const maxSidecar = 8 << 20

// Node records one derived buffer: enough to make it again from its
// parent and to show it in the lineage without making it.
type Node struct {
	ID      evidence.BufferID `json:"id"`
	Parent  evidence.Span     `json:"parent"` // the source span; Parent.BufferID is the parent
	Recipe  string            `json:"recipe"`
	Size    int64             `json:"size"`
	Format  string            `json:"format,omitempty"` // evidence.FormatInfo.Format
	Created time.Time         `json:"created"`
}

// NodeOf is b's record. b must be a derived buffer.
func NodeOf(b *evidence.Buffer, now time.Time) Node {
	n := Node{ID: b.ID, Size: b.Size, Format: b.Format.Format, Created: now}
	if b.Parent != nil {
		n.Parent = *b.Parent
	}
	if b.Lineage != nil {
		n.Recipe = b.Lineage.Recipe
	}
	return n
}

type sidecar struct {
	Format string            `json:"format"`
	Buffer evidence.BufferID `json:"buffer"`
	Nodes  []Node            `json:"derived"`
}

// Store keeps each buffer's derived children in a sidecar next to its
// cached engine results: <cache>/<ab>/<sha256>/derived.json. It holds no
// sample bytes. A sidecar is a cache: losing it loses only the list.
type Store struct {
	dir string
	mu  sync.Mutex
}

// Open is the store under the cache directory dir.
func Open(dir string) *Store { return &Store{dir: dir} }

// Path is where parent's sidecar lives.
func (s *Store) Path(parent evidence.BufferID) string {
	h := parent.String()
	return filepath.Join(s.dir, h[:2], h, "derived.json")
}

// Load lists parent's recorded derived buffers, oldest first. A missing
// sidecar is an empty list.
func (s *Store) Load(parent evidence.BufferID) ([]Node, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.load(parent)
}

func (s *Store) load(parent evidence.BufferID) ([]Node, error) {
	p := s.Path(parent)
	fi, err := os.Stat(p)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if fi.Size() > maxSidecar {
		return nil, fmt.Errorf("derive: %s is too large to be a sidecar", p)
	}
	b, err := os.ReadFile(p) //nolint:gosec // the store's own file
	if err != nil {
		return nil, err
	}
	var sc sidecar
	if err := json.Unmarshal(b, &sc); err != nil {
		return nil, fmt.Errorf("derive: %s: %w", p, err)
	}
	if sc.Format != sidecarFormat || sc.Buffer != parent {
		return nil, fmt.Errorf("derive: %s is not a derived-buffer sidecar for %s", p, parent)
	}
	out := sc.Nodes[:0]
	for _, n := range sc.Nodes { // keep only records that name this parent
		if n.Parent.BufferID == parent && n.Parent.Length > 0 && n.Parent.Offset >= 0 {
			out = append(out, n)
		}
	}
	return out, nil
}

// Add records n under its parent and returns the parent's list. A node
// already recorded (the same ID) keeps its first record.
func (s *Store) Add(n Node) ([]Node, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	parent := n.Parent.BufferID
	nodes, err := s.load(parent)
	if err != nil {
		nodes = nil // an unreadable sidecar is replaced: it is a cache
	}
	if slices.ContainsFunc(nodes, func(o Node) bool { return o.ID == n.ID }) {
		return nodes, nil
	}
	nodes = append(nodes, n)
	b, err := json.MarshalIndent(sidecar{Format: sidecarFormat, Buffer: parent, Nodes: nodes}, "", "  ")
	if err != nil {
		return nil, err
	}
	p := s.Path(parent)
	dir := filepath.Dir(p)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	if err := fsutil.WriteAtomic(p, append(b, '\n'), 0o600); err != nil {
		return nil, err
	}
	return nodes, nil
}
