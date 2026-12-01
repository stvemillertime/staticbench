package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"staticbench/internal/buffer"
	"staticbench/internal/config"
)

// The TUI itself needs a terminal; these cover the paths that fail before
// the program starts.
func TestOpenCommandErrors(t *testing.T) {
	hermeticHome(t)
	dir := t.TempDir()
	target := filepath.Join(dir, "x")
	if err := os.WriteFile(target, []byte("MZ"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		args []string
		want error
	}{
		{[]string{"open", filepath.Join(dir, "missing")}, os.ErrNotExist},
		{[]string{"open", dir}, buffer.ErrNotRegular},
		{[]string{"open", link}, buffer.ErrSymlink},
		{[]string{"open", "--theme", "nope", target}, nil},
	} {
		root := newRoot()
		root.SetOut(&bytes.Buffer{})
		root.SetErr(&bytes.Buffer{})
		root.SetArgs(tc.args)
		err := root.ExecuteContext(context.Background())
		if err == nil || tc.want != nil && !errors.Is(err, tc.want) {
			t.Errorf("%v: err = %v, want %v", tc.args, err, tc.want)
		}
	}
}

// hermeticHome points the staticbench home and git's config at temporary
// files: open starts the engines, which open index.db and init prod.
func hermeticHome(t *testing.T) {
	t.Helper()
	empty := filepath.Join(t.TempDir(), "gitconfig")
	if err := os.WriteFile(empty, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GIT_CONFIG_GLOBAL", empty)
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	t.Setenv(config.EnvHome, t.TempDir())
}
