// Package config locates the staticbench home directory and the paths
// inside it.
//
// Home honours $STATICBENCH_HOME. Tests always point it at t.TempDir, so no
// test ever touches the real ~/.staticbench or its corpora.
package config

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// EnvHome overrides the home directory.
const EnvHome = "STATICBENCH_HOME"

// ErrRelativeHome: $STATICBENCH_HOME must be an absolute path, so a command
// run from another directory cannot silently create a second home.
var ErrRelativeHome = errors.New("config: " + EnvHome + " must be an absolute path")

// Home returns $STATICBENCH_HOME when set, otherwise ~/.staticbench. The
// result is cleaned; the directory is not created (see Ensure).
func Home() (string, error) {
	if h := os.Getenv(EnvHome); h != "" {
		if !filepath.IsAbs(h) {
			return "", ErrRelativeHome
		}
		return filepath.Clean(h), nil
	}
	u, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("config: locating home: %w", err)
	}
	return filepath.Join(u, ".staticbench"), nil
}

// Paths are the well-known locations under a home directory.
type Paths struct {
	Home     string
	Config   string // config.toml
	Index    string // index.db
	Store    string // store/ab/cd/<sha256>
	Corpora  string // corpora/<corpus>/
	Cache    string // cache/<ab>/<sha256>/
	Chaff    string // chaff/<build-id>/
	Rulesets string // rulesets/<name>/
	Compiled string // cache/rules/<ruleset>/<compiled_hash>.yrx
	Profiles string
	Themes   string
	Cases    string
	Recent   string // recent.toml: the files opened in the TUI
	Recipes  string // recipes/<name>.toml: saved transform recipes
	Plugins  string // plugins/<name>/plugin.toml: installed plugins
	Prompts  string // prompts/<name>.md: the analyst's edited LLM prompts
	LLMCache string // cache/llm/<ab>/<key>.json: the agent's replay cache
	Answers  string // llm/answers/<subject hash>/<thread>.json: kept answers
}

// PathsFor lays out home.
func PathsFor(home string) Paths {
	j := func(p string) string { return filepath.Join(home, p) }
	return Paths{
		Home:     home,
		Config:   j("config.toml"),
		Index:    j("index.db"),
		Store:    j("store"),
		Corpora:  j("corpora"),
		Cache:    j("cache"),
		Chaff:    j("chaff"),
		Rulesets: j("rulesets"),
		Compiled: j(filepath.Join("cache", "rules")),
		Profiles: j("profiles"),
		Themes:   j("themes"),
		Cases:    j("cases"),
		Recent:   j("recent.toml"),
		Recipes:  j("recipes"),
		Plugins:  j("plugins"),
		Prompts:  j("prompts"),
		LLMCache: j(filepath.Join("cache", "llm")),
		Answers:  j(filepath.Join("llm", "answers")),
	}
}

// Load resolves Home and returns its Paths.
func Load() (Paths, error) {
	h, err := Home()
	if err != nil {
		return Paths{}, err
	}
	return PathsFor(h), nil
}

// WideMode is the home folder's mode when other users may reach it (any
// group or other bit set), and false when it is private or not there. A
// home staticbench creates is 0700; one the analyst made first keeps its
// mode, and Settings says so.
func (p Paths) WideMode() (os.FileMode, bool) {
	if p.Home == "" {
		return 0, false
	}
	st, err := os.Stat(p.Home)
	if err != nil || st.Mode().Perm()&0o077 == 0 {
		return 0, false
	}
	return st.Mode().Perm(), true
}

// Ensure creates the home directory and its top-level directories, 0700.
// Existing directories are left as they are.
func (p Paths) Ensure() error {
	for _, d := range []string{p.Home, p.Store, p.Corpora, p.Cache, p.Chaff, p.Rulesets, p.Profiles, p.Themes, p.Cases, p.Plugins} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return fmt.Errorf("config: %w", err)
		}
	}
	return nil
}
