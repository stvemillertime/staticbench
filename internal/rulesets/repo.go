package rulesets

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"staticbench/internal/fsutil"
	"strings"
)

// ProdInit reports what EnsureProd created.
type ProdInit struct {
	Dir          string `json:"dir"`
	RepoCreated  bool   `json:"repo_created"`  // git init ran
	WrotePrelude bool   `json:"wrote_prelude"` // the default prelude was written and committed
}

// EnsureProd makes dir (rulesets/prod) a git repo holding _global/prelude.yar,
// on first use. An existing repo and an existing prelude are left alone;
// a missing prelude gets the default, committed on its own.
func EnsureProd(ctx context.Context, dir string) (ProdInit, error) {
	st := ProdInit{Dir: dir}
	if err := os.MkdirAll(filepath.Join(dir, "_global"), 0o700); err != nil {
		return st, fmt.Errorf("rulesets: %w", err)
	}
	if _, err := os.Stat(filepath.Join(dir, ".git")); errors.Is(err, fs.ErrNotExist) {
		if _, err := git(ctx, dir, "init", "-q", "--initial-branch=main"); err != nil {
			return st, err
		}
		st.RepoCreated = true
	} else if err != nil {
		return st, fmt.Errorf("rulesets: %w", err)
	}
	prelude := filepath.Join(dir, PreludeRel)
	if _, err := os.Stat(prelude); err == nil {
		return st, nil
	} else if !errors.Is(err, fs.ErrNotExist) {
		return st, fmt.Errorf("rulesets: %w", err)
	}
	if err := fsutil.WriteAtomic(prelude, []byte(DefaultPrelude), 0o600); err != nil { // an empty prelude after a crash would fail every rule
		return st, fmt.Errorf("rulesets: %w", err)
	}
	st.WrotePrelude = true
	if _, err := git(ctx, dir, "add", "--", PreludeRel); err != nil {
		return st, err
	}
	args := []string{"commit", "-q", "--no-verify", "-m", "prelude: the default global prelude", "--", PreludeRel}
	// A machine with no git identity still gets its first commit; signing
	// is off for this one automatic commit so a locked key cannot block it.
	pre := []string{"-c", "commit.gpgsign=false"}
	if out, _ := git(ctx, dir, "config", "user.email"); strings.TrimSpace(out) == "" {
		pre = append(pre, "-c", "user.name=staticbench", "-c", "user.email=staticbench@localhost")
	}
	if _, err := git(ctx, dir, append(pre, args...)...); err != nil {
		return st, err
	}
	return st, nil
}

func git(ctx context.Context, dir string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, "git", append([]string{"-C", dir}, args...)...) //nolint:gosec // fixed binary; args are constants and the rule set dir
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		return out.String(), fmt.Errorf("rulesets: git %s: %w: %s", args[len(args)-1], err, strings.TrimSpace(errb.String()))
	}
	return out.String(), nil
}

// Git runs git in the rule set directory dir and returns its stdout.
func Git(ctx context.Context, dir string, args ...string) (string, error) {
	return git(ctx, dir, args...)
}

// Commit commits exactly the given paths (relative to dir; additions,
// edits and deletions) with msg, leaving anything else in the work tree or
// the index alone, and returns the new commit's short hash. The user's
// git identity and signing settings apply; a machine with no identity
// commits as staticbench, as EnsureProd does.
func Commit(ctx context.Context, dir, msg string, paths ...string) (string, error) {
	if len(paths) == 0 {
		return "", fmt.Errorf("rulesets: commit: no paths")
	}
	if _, err := git(ctx, dir, append([]string{"add", "-A", "--"}, paths...)...); err != nil {
		return "", err
	}
	var pre []string
	if out, _ := git(ctx, dir, "config", "user.email"); strings.TrimSpace(out) == "" {
		pre = append(pre, "-c", "user.name=staticbench", "-c", "user.email=staticbench@localhost")
	}
	args := append(append(pre[:len(pre):len(pre)], "commit", "-q", "--no-verify", "-F", "-", "--"), paths...)
	cmd := exec.CommandContext(ctx, "git", append([]string{"-C", dir}, args...)...) //nolint:gosec // fixed binary; paths are the rule's files
	cmd.Stdin = strings.NewReader(msg)
	var errb bytes.Buffer
	cmd.Stderr = &errb
	if err := cmd.Run(); err != nil {
		// Leave the index as it was for these paths.
		_, _ = git(ctx, dir, append([]string{"reset", "-q", "--"}, paths...)...)
		return "", fmt.Errorf("rulesets: git commit: %w: %s", err, strings.TrimSpace(errb.String()))
	}
	out, err := git(ctx, dir, "rev-parse", "--short", "HEAD")
	return strings.TrimSpace(out), err
}

// GitVersion is the git on PATH and what its --version says: the rule
// sets are git repositories, so `staticbench doctor` asks before a
// publish finds out. path is "" when there is no git on PATH.
func GitVersion(ctx context.Context) (path, version string, err error) {
	path, err = exec.LookPath("git")
	if err != nil {
		return "", "", err
	}
	out, err := exec.CommandContext(ctx, path, "--version").Output() //nolint:gosec // the git on PATH, one fixed argument
	return path, strings.TrimSpace(string(out)), err
}
