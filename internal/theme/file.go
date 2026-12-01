package theme

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/BurntSushi/toml"

	"staticbench/internal/tomlsafe"
)

// Theme files: ~/.staticbench/themes/<name>.toml
// is a theme beside the built-in ones. A file sets any of the roles; the
// ones it leaves out are mocha's. A file cannot take a built-in's name.

// maxFileSize is far over any theme file; a larger one is not a theme.
const maxFileSize = 64 << 10

// fileName is a theme file's name without ".toml": it is the theme's name
// in ui.toml, on --theme and on the Settings screen.
var fileName = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,31}$`)

// IsBuiltin reports whether name is a built-in theme.
func IsBuiltin(name string) bool { return slices.Contains(Names(), name) }

// Parse reads a theme file's text. name is the theme's name (the file's,
// without ".toml"); a name key in the file must agree with it.
func Parse(name string, text []byte) (*Theme, error) {
	if len(text) > maxFileSize {
		return nil, fmt.Errorf("larger than %d bytes", maxFileSize)
	}
	// mono = true starts from no colour at all; anything else from mocha.
	var probe struct {
		Mono bool `toml:"mono"`
	}
	if _, err := tomlsafe.Decode(text, &probe); err != nil {
		return nil, err
	}
	t := Mocha()
	if probe.Mono {
		t = MonoTheme()
	}
	t.Name = ""
	md, err := tomlsafe.Decode(text, t)
	if err != nil {
		return nil, err
	}
	if un := md.Undecoded(); len(un) > 0 {
		var keys []string
		for _, k := range un {
			if !goneKeys[k.String()] {
				keys = append(keys, k.String())
			}
		}
		if len(keys) > 0 {
			return nil, fmt.Errorf("unknown key %s (the keys are in `staticbench theme export mocha`)", strings.Join(keys, ", "))
		}
	}
	if t.Name != "" && t.Name != name {
		return nil, fmt.Errorf("name = %q, but the file is %s.toml", t.Name, name)
	}
	t.Name = name
	if err := t.Validate(); err != nil {
		return nil, errors.New(strings.TrimPrefix(err.Error(), "theme "+name+": "))
	}
	return t, nil
}

// Load returns the theme called name: a built-in ("" is mocha), or the
// file <dir>/<name>.toml. dir may be "" (no home): built-ins only.
func Load(dir, name string) (*Theme, error) {
	if name == "" || IsBuiltin(name) {
		return Builtin(name)
	}
	if dir == "" || !fileName.MatchString(name) {
		return Builtin(name) // its error lists the built-ins
	}
	path := filepath.Join(dir, name+".toml")
	b, err := readCapped(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("theme: no theme %q: it is not built in (%s) and there is no %s", name, strings.Join(Names(), ", "), path)
	}
	if err != nil {
		return nil, fmt.Errorf("theme: %w", err)
	}
	t, err := Parse(name, b)
	if err != nil {
		return nil, fmt.Errorf("theme: %s: %w", path, err)
	}
	return t, nil
}

func readCapped(path string) ([]byte, error) {
	st, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a file", path)
	}
	if st.Size() > maxFileSize {
		return nil, fmt.Errorf("%s is larger than %d bytes", path, maxFileSize)
	}
	return os.ReadFile(path)
}

// Entry is one theme as the Settings screen lists it.
type Entry struct {
	Name  string
	About string
	// File: the theme is a file in themes/, not built in.
	File bool
	// Theme is the theme, ready to put on; nil when Err is set.
	Theme *Theme
	// Err is why a theme file cannot be used.
	Err error
}

// List returns the built-in themes, the default first, then the theme
// files in dir by name. A file that cannot be used is listed with its
// error. dir may be "".
func List(dir string) []Entry {
	var out []Entry
	for _, n := range Names() {
		t, _ := Builtin(n)
		out = append(out, Entry{Name: n, About: About(n), Theme: t})
	}
	if dir == "" {
		return out
	}
	des, err := os.ReadDir(dir)
	if err != nil {
		return out
	}
	var files []Entry
	for _, de := range des {
		stem, ok := strings.CutSuffix(de.Name(), ".toml")
		if !ok || de.IsDir() || strings.HasPrefix(stem, ".") {
			continue
		}
		e := Entry{Name: stem, File: true}
		switch {
		case IsBuiltin(stem):
			e.Err = errors.New("a built-in theme has this name; rename the file")
		case !fileName.MatchString(stem):
			e.Err = errors.New("a theme file's name is lower-case letters, digits, - and _ (32 at most)")
		default:
			b, err := readCapped(filepath.Join(dir, de.Name()))
			if err == nil {
				e.Theme, err = Parse(stem, b)
			}
			e.Err = err
		}
		if e.Theme != nil {
			e.About = e.Theme.About
		}
		files = append(files, e)
	}
	sort.Slice(files, func(i, j int) bool { return files[i].Name < files[j].Name })
	return append(out, files...)
}

// TOML is t as a theme file: every role it colours, in its
// tables. It is what `staticbench theme export` writes, to
// start a theme file from.
func (t *Theme) TOML() ([]byte, error) {
	var b strings.Builder
	if err := toml.NewEncoder(&b).Encode(t); err != nil {
		return nil, fmt.Errorf("theme: %w", err)
	}
	return []byte(b.String()), nil
}

// ValidFileName reports whether name can be a theme file's name.
func ValidFileName(name string) bool { return fileName.MatchString(name) && !IsBuiltin(name) }
