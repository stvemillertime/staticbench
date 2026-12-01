package plugin

import (
	"bytes"
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"text/template"
)

//go:embed scaffold/*.tmpl
var scaffoldFS embed.FS

// Scaffold writes a new Go plugin of kind into dir, which must not
// exist: a plugin.toml, a main.go and a go.mod with no dependencies. For
// exec, main.go has the JSON-RPC boilerplate and the handshake (and a
// transform's transform.apply); for wasm, which is for transforms, it is
// a WASI command. The plugin's name is dir's last element. It returns
// the files written.
func Scaffold(dir string, kind Kind, rt Runtime) ([]string, error) {
	name := filepath.Base(dir)
	switch {
	case !ValidName(name):
		return nil, fmt.Errorf("%q: a plugin's name is lower-case letters, digits, - and _ (32 at most)", name)
	case !slices.Contains(Kinds(), kind):
		return nil, fmt.Errorf("%q: the kinds are view, engine and transform", kind)
	case rt != Exec && rt != WASM:
		return nil, fmt.Errorf("%q: a plugin runs as exec or wasm", rt)
	case rt == WASM && kind != Transform:
		return nil, fmt.Errorf("a wasm plugin is a transform; a %s plugin is a program", kind)
	}
	if _, err := os.Lstat(dir); err == nil {
		return nil, fmt.Errorf("%s is already there; nothing is overwritten", dir)
	} else if !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	texts, err := ScaffoldFiles(name, kind, rt)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	var written []string
	for _, f := range []string{"plugin.toml", "main.go", "go.mod"} {
		path := filepath.Join(dir, f)
		if err := os.WriteFile(path, texts[f], 0o600); err != nil {
			return written, err
		}
		written = append(written, path)
	}
	return written, nil
}

// ScaffoldFiles is what Scaffold writes for a plugin called name, by file
// name, writing nothing: the agent's plugin help is given it as the
// template to start from.
func ScaffoldFiles(name string, kind Kind, rt Runtime) (map[string][]byte, error) {
	tmpl, err := template.ParseFS(scaffoldFS, "scaffold/*.tmpl")
	if err != nil {
		return nil, err
	}
	if kind == Engine && name[0] >= '0' && name[0] <= '9' {
		return nil, fmt.Errorf("%q: an engine's name is written in its evidence keys, and a part of a key cannot start with a digit", name)
	}
	data := struct {
		Name     string
		Kind     Kind
		WASM     bool
		KeySpace string
	}{name, kind, rt == WASM, KeySpace(name)}
	source := "main.go.tmpl"
	if rt == WASM {
		source = "main_wasm.go.tmpl"
	}
	texts := map[string][]byte{}
	for _, f := range []string{"plugin.toml", "main.go", "go.mod"} {
		var b bytes.Buffer
		t := f + ".tmpl"
		if f == "main.go" {
			t = source
		}
		if err := tmpl.ExecuteTemplate(&b, t, data); err != nil {
			return nil, err
		}
		texts[f] = b.Bytes()
	}
	// The manifest must read back before anything is written.
	if _, err := Parse(name, texts["plugin.toml"]); err != nil {
		return nil, fmt.Errorf("the scaffold's plugin.toml: %w", err)
	}
	return texts, nil
}
