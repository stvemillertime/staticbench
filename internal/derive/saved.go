package derive

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/BurntSushi/toml"

	"staticbench/internal/fsutil"
	"staticbench/internal/tomlsafe"
)

// Saved recipes: recipes/<id>.toml under the
// staticbench home. A saved recipe holds the steps after the leading
// slice, so it applies to whatever span is picked; one that does start
// with a slice always reads that span.
//
//	recipe      = "base64 | rc4(key=@0x8f00+16) | zlib"
//	description = "config blob"
//	autoscan    = true       # scan the derived buffer at once (the default)

// Saved is one saved recipe.
type Saved struct {
	ID          string
	Recipe      string // canonical text
	Description string
	// AutoScan is whether a buffer made by this recipe is scanned by the
	// engines at once (configurable per recipe).
	AutoScan bool
	Path     string // the file it was read from, "" until saved
}

type savedFile struct {
	Recipe      string `toml:"recipe"`
	Description string `toml:"description,omitempty"`
	AutoScan    *bool  `toml:"autoscan,omitempty"`
	// Gone is the key "family" of a recipe saved when samples had families:
	// read so the file still loads, dropped, and never written.
	Gone string `toml:"family,omitempty"`
}

var savedIDRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

// ValidID reports whether id can name a saved recipe (and its file).
func ValidID(id string) bool { return savedIDRE.MatchString(id) && !strings.HasSuffix(id, ".toml") }

// maxSaved bounds a recipe file.
const maxSaved = 64 << 10

// Validate checks s and puts its recipe in canonical form.
func (s *Saved) Validate() error {
	if !ValidID(s.ID) {
		return fmt.Errorf("recipe %q: use letters, digits, . _ - for the name", s.ID)
	}
	r, err := Parse(s.Recipe)
	if err != nil {
		return fmt.Errorf("recipe %s: %w", s.ID, err)
	}
	s.Recipe = r.String()
	s.Description = strings.TrimSpace(s.Description)
	if strings.ContainsAny(s.Description, "\r\n") {
		return fmt.Errorf("recipe %s: the description is one line", s.ID)
	}
	return nil
}

// For is the recipe s makes of the span [off, off+n): the span's slice
// and then s's steps, or s's own recipe when it names its span itself.
func (s *Saved) For(off, n int64) string {
	if r, err := Parse(s.Recipe); err == nil && len(r.Steps) > 0 && r.Steps[0].Spec.Name == "slice" {
		return r.String()
	}
	return Join(off, n, s.Recipe)
}

// Fixed reports whether s names its own span (it starts with a slice),
// so it needs no selection.
func (s *Saved) Fixed() bool {
	r, err := Parse(s.Recipe)
	return err == nil && len(r.Steps) > 0 && r.Steps[0].Spec.Name == "slice"
}

// Decode reads a recipe file's text.
func Decode(id string, data []byte) (*Saved, error) {
	var f savedFile
	md, err := tomlsafe.Decode(data, &f)
	if err != nil {
		return nil, fmt.Errorf("recipes/%s.toml: %w", id, err)
	}
	if u := md.Undecoded(); len(u) > 0 {
		return nil, fmt.Errorf("recipes/%s.toml: unknown key %s (recipe, description, autoscan)", id, u[0])
	}
	s := &Saved{ID: id, Recipe: f.Recipe, Description: f.Description, AutoScan: f.AutoScan == nil || *f.AutoScan}
	if err := s.Validate(); err != nil {
		return nil, fmt.Errorf("recipes/%s.toml: %w", id, err)
	}
	return s, nil
}

// Encode is s as a recipe file.
func Encode(s *Saved) ([]byte, error) {
	f := savedFile{Recipe: s.Recipe, Description: s.Description}
	if !s.AutoScan {
		f.AutoScan = new(bool)
	}
	var b bytes.Buffer
	if err := toml.NewEncoder(&b).Encode(f); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

// Set is the saved recipes, by ID.
type Set struct {
	byID map[string]*Saved
	// Problems are the files that could not be read, for the status bar.
	Problems []string
}

// NewSet is an empty set.
func NewSet() *Set { return &Set{byID: map[string]*Saved{}} }

// Get looks a recipe up.
func (s *Set) Get(id string) (*Saved, bool) {
	r, ok := s.byID[id]
	return r, ok
}

// Put adds or replaces a recipe.
func (s *Set) Put(r *Saved) { s.byID[r.ID] = r }

// Len is the number of recipes.
func (s *Set) Len() int { return len(s.byID) }

// List is the recipes ordered by ID.
func (s *Set) List() []*Saved {
	out := make([]*Saved, 0, len(s.byID))
	for _, r := range s.byID {
		out = append(out, r)
	}
	slices.SortFunc(out, func(a, b *Saved) int { return strings.Compare(a.ID, b.ID) })
	return out
}

// LoadDir reads dir/*.toml. A file that does not read is a Problem, not
// an error: the others still load.
func LoadDir(dir string) *Set {
	s := NewSet()
	if dir == "" {
		return s
	}
	ents, err := os.ReadDir(dir)
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			s.Problems = append(s.Problems, fmt.Sprintf("recipes: %v", err))
		}
		return s
	}
	for _, de := range ents {
		name := de.Name()
		id, ok := strings.CutSuffix(name, ".toml")
		if !ok || strings.HasPrefix(name, ".") || !de.Type().IsRegular() {
			continue
		}
		if !ValidID(id) {
			s.Problems = append(s.Problems, fmt.Sprintf("recipes/%s: not a valid recipe name (letters, digits, . _ -)", name))
			continue
		}
		path := filepath.Join(dir, name)
		fi, err := de.Info()
		if err != nil || fi.Size() > maxSaved {
			s.Problems = append(s.Problems, fmt.Sprintf("recipes/%s: unreadable or over %d KiB", name, maxSaved>>10))
			continue
		}
		data, err := os.ReadFile(path) //nolint:gosec // a recipe under the staticbench home
		if err != nil {
			s.Problems = append(s.Problems, fmt.Sprintf("recipes/%s: %v", name, err))
			continue
		}
		r, err := Decode(id, data)
		if err != nil {
			s.Problems = append(s.Problems, err.Error())
			continue
		}
		r.Path = path
		s.Put(r)
	}
	return s
}

// Save writes r to dir/<ID>.toml atomically (temporary file, fsync,
// rename), 0600 in a 0700 dir, and returns the path.
func Save(dir string, r *Saved) (string, error) {
	if err := r.Validate(); err != nil {
		return "", err
	}
	data, err := Encode(r)
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	path := filepath.Join(dir, r.ID+".toml")
	if err := fsutil.WriteAtomic(path, data, 0o600); err != nil {
		return "", err
	}
	return path, nil
}
