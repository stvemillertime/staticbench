package agentcli

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"
)

// Found is what Settings says of one CLI: where it is and its version.
type Found struct {
	Kind     string
	Path     string // as config.toml names it
	Resolved string // the program run ("": not found)
	Version  string // its --version's first line
	Err      string // why it was not found or did not say its version
	Verified bool   // Verified[Kind]
}

// probeTimeout bounds one --version.
const probeTimeout = 10 * time.Second

// Probe looks for the CLI and asks its version (`<path> --version`, in an
// empty temporary folder; nothing is sent to a model). It runs in a job.
//
//nolint:gosec // the program is the one the analyst named in config.toml
func Probe(ctx context.Context, kind, path string) Found {
	if path == "" {
		path = DefaultPath(kind)
	}
	f := Found{Kind: kind, Path: path, Verified: Verified[kind]}
	prog, err := exec.LookPath(path)
	if err != nil {
		f.Err = "not found"
		return f
	}
	f.Resolved = prog
	dir, err := os.MkdirTemp("", "staticbench-agent-")
	if err != nil {
		f.Err = err.Error()
		return f
	}
	defer func() { _ = os.RemoveAll(dir) }()
	ctx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, prog, "--version")
	ownGroup(cmd)
	cmd.WaitDelay = time.Second
	cmd.Dir = dir
	cmd.Env = keptEnv(os.Environ(), dir)
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		f.Err = clip(fmt.Sprintf("--version failed: %v %s", err, errb.String()))
		return f
	}
	first, _, _ := strings.Cut(strings.TrimSpace(out.String()), "\n")
	f.Version = clip(first)
	return f
}

// CommandLine is inv as a shell line, with the long arguments named
// rather than printed (for `llm ask --dry-run`).
func (inv *Invocation) CommandLine() string {
	parts := []string{quote(inv.Path)}
	for i, a := range inv.Args {
		if what, ok := inv.Long[i]; ok {
			parts = append(parts, what)
			continue
		}
		if a == schemaArg {
			parts = append(parts, "<the answer schema file, beside the working folder>")
			continue
		}
		parts = append(parts, quote(a))
	}
	return strings.Join(parts, " ")
}

// quote is a for a POSIX shell.
func quote(a string) string {
	if a == "" {
		return `""`
	}
	if strings.IndexFunc(a, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("-_./=:,+@%", r))
	}) < 0 {
		return a
	}
	return "'" + strings.ReplaceAll(a, "'", `'\''`) + "'"
}
