package agentcli

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"staticbench/internal/llm"
)

// reader reads one CLI's standard output, a line at a time.
type reader interface {
	// line is one line of output. An error stops the run at once (a
	// tool was used, say) and is the turn's sentence.
	line(b []byte) error
	// result is the answer once the CLI has ended: done is false when no
	// final event came; err is an error the CLI reported in it.
	result() (resp *llm.Response, done bool, err error)
}

// schemaArg stands for the schema file's path in Invocation.Args.
const schemaArg = "{schema}"

// keptEnv is the environment a run gets: an allowlist of
// what a CLI needs to run and log in (the home, the path, the user, the
// temporary folder, the shell and terminal, the locale, the proxy and
// certificate variables, and each CLI's own prefixes), with the working
// folder as PWD. Nothing else of the analyst's shell is passed on (cloud
// keys, tokens, STATICBENCH_HOME), nor what says staticbench runs inside
// another agent.
func keptEnv(base []string, work string) []string {
	out := make([]string, 0, 16)
	for _, kv := range base {
		k, _, _ := strings.Cut(kv, "=")
		if envKept(k) {
			out = append(out, kv)
		}
	}
	return append(out, "PWD="+work)
}

// keptEnvNames are the variables kept by name.
var keptEnvNames = map[string]bool{
	"HOME": true, "PATH": true, "USER": true, "LOGNAME": true, "TMPDIR": true,
	"SHELL": true, "TERM": true, "LANG": true, "LANGUAGE": true,
	"HTTP_PROXY": true, "HTTPS_PROXY": true, "NO_PROXY": true, "ALL_PROXY": true,
	"http_proxy": true, "https_proxy": true, "no_proxy": true, "all_proxy": true,
	"SSL_CERT_FILE": true, "SSL_CERT_DIR": true, "NODE_EXTRA_CA_CERTS": true,
	"REQUESTS_CA_BUNDLE": true, "CURL_CA_BUNDLE": true,
}

// keptEnvPrefixes are the prefixes kept: the locale and each CLI's own.
// (agy signed in with HOME and PATH alone on the build machine; its own
// variables are AGY_*, ANTIGRAVITY_* and GEMINI_API_KEY.)
var keptEnvPrefixes = []string{"LC_", "ANTHROPIC_", "CLAUDE_", "OPENAI_", "CODEX_", "AGY_", "ANTIGRAVITY_", "GEMINI_"}

// envKept says whether the variable k goes to the agent CLI.
func envKept(k string) bool {
	switch k {
	case "CLAUDECODE", "CLAUDE_CODE_ENTRYPOINT":
		return false // staticbench itself runs inside Claude Code
	}
	if keptEnvNames[k] {
		return true
	}
	for _, p := range keptEnvPrefixes {
		if strings.HasPrefix(k, p) {
			return true
		}
	}
	return false
}

// run runs inv once and reads its answer with rd.
//
//nolint:gosec // the program is the one the analyst named in config.toml
func run(ctx context.Context, cfg Config, inv *Invocation, rd reader) (*llm.Response, error) {
	kind := cfg.Kind
	prog, err := exec.LookPath(inv.Path)
	if err != nil {
		return nil, notFound(kind, inv.Path)
	}
	dir, err := os.MkdirTemp(cfg.TempDir, "staticbench-agent-")
	if err != nil {
		return nil, fmt.Errorf("%s was not run: no temporary folder: %w", kind, err)
	}
	defer func() { _ = os.RemoveAll(dir) }()
	work := filepath.Join(dir, "work")
	if err := os.Mkdir(work, 0o700); err != nil {
		return nil, fmt.Errorf("%s was not run: %w", kind, err)
	}
	for name, b := range inv.Files {
		if err := os.WriteFile(filepath.Join(dir, name), b, 0o600); err != nil {
			return nil, fmt.Errorf("%s was not run: %w", kind, err)
		}
	}
	for name, b := range inv.Work {
		p := filepath.Join(work, filepath.FromSlash(name))
		if !filepath.IsLocal(filepath.FromSlash(name)) {
			return nil, fmt.Errorf("%s was not run: %q is not inside its folder", kind, name)
		}
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			return nil, fmt.Errorf("%s was not run: %w", kind, err)
		}
		if err := os.WriteFile(p, b, 0o600); err != nil {
			return nil, fmt.Errorf("%s was not run: %w", kind, err)
		}
	}
	args := make([]string, len(inv.Args))
	for i, a := range inv.Args {
		args[i] = strings.ReplaceAll(a, schemaArg, filepath.Join(dir, "schema.json"))
	}

	rctx, cancel := context.WithTimeout(ctx, cfg.Timeout)
	defer cancel()
	cmd := exec.CommandContext(rctx, prog, args...)
	ownGroup(cmd)
	cmd.WaitDelay = 2 * time.Second
	cmd.Dir = work
	base := cfg.Env
	if base == nil {
		base = os.Environ()
	}
	cmd.Env = keptEnv(base, work)
	cmd.Stdin = strings.NewReader(inv.Stdin)
	var errTail tail
	cmd.Stderr = &errTail
	out, err := cmd.StdoutPipe()
	if err != nil {
		return nil, fmt.Errorf("%s was not run: %w", kind, err)
	}
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("%s could not be started: %s", kind, clip(err.Error()))
	}

	var trace io.Writer
	if cfg.TraceDir != "" {
		if err := os.MkdirAll(cfg.TraceDir, 0o700); err == nil {
			name := filepath.Join(cfg.TraceDir, fmt.Sprintf("%s-%s.jsonl", kind, time.Now().UTC().Format("20060102T150405.000000000")))
			if f, err := os.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600); err == nil { //nolint:gosec // the caller's own folder
				defer func() { _ = f.Close() }()
				trace = f
			}
		}
	}
	stop, readErr := error(nil), error(nil)
	br := bufio.NewReaderSize(out, 64<<10)
	var total int64
	var line []byte
	garbage := ""
	for {
		chunk, err := br.ReadSlice('\n')
		total += int64(len(chunk))
		if total > cfg.OutputCap {
			stop = fmt.Errorf("%s wrote more than %s on its standard output and was stopped", kind, size(cfg.OutputCap))
			break
		}
		line = append(line, chunk...)
		if trace != nil {
			_, _ = trace.Write(chunk)
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		if l := bytes.TrimSpace(line); len(l) > 0 {
			if l[0] != '{' {
				if garbage == "" {
					garbage = clip(string(l))
				}
			} else if e := rd.line(l); e != nil {
				stop = e
				break
			}
		}
		line = line[:0]
		if err != nil {
			if !errors.Is(err, io.EOF) {
				readErr = err
			}
			break
		}
	}
	if stop != nil {
		cancel() // the group is killed
		_, _ = io.Copy(io.Discard, out)
	}
	werr := cmd.Wait()

	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if stop != nil {
		return nil, stop
	}
	if errors.Is(rctx.Err(), context.DeadlineExceeded) {
		return nil, fmt.Errorf("%s did not answer within %s and was stopped", kind, cfg.Timeout)
	}
	resp, done, rerr := rd.result()
	if rerr != nil {
		return nil, rerr
	}
	if werr != nil {
		return nil, exited(kind, werr, errTail.last())
	}
	if readErr != nil {
		return nil, fmt.Errorf("%s's output could not be read: %s", kind, clip(readErr.Error()))
	}
	if !done || resp == nil {
		if garbage != "" {
			return nil, fmt.Errorf("%s wrote what staticbench cannot read (not its JSON event stream): %q", kind, garbage)
		}
		return nil, fmt.Errorf("%s ended without an answer", kind)
	}
	return resp, nil
}

func notFound(kind, path string) error {
	return fmt.Errorf("%s is not installed, or not where config.toml says: no program %q (set path under [llm.%s] in config.toml)", kind, path, kind)
}

// exited is a CLI that ended with an error.
func exited(kind string, err error, last string) error {
	var ee *exec.ExitError
	what := clip(err.Error())
	if errors.As(err, &ee) {
		if ws, ok := ee.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
			what = "it was killed by signal " + ws.Signal().String()
		} else {
			what = fmt.Sprintf("it ended with exit status %d", ee.ExitCode())
		}
	}
	if last != "" {
		return fmt.Errorf("%s failed: %s; it last wrote: %s", kind, what, last)
	}
	return fmt.Errorf("%s failed: %s", kind, what)
}

// tail keeps the end of standard error.
type tail struct{ b []byte }

const tailMax = 8 << 10

func (t *tail) Write(p []byte) (int, error) {
	t.b = append(t.b, p...)
	if len(t.b) > tailMax {
		t.b = append(t.b[:0], t.b[len(t.b)-tailMax:]...)
	}
	return len(p), nil
}

// last is the last line that is not empty.
func (t *tail) last() string {
	lines := strings.Split(strings.TrimSpace(string(t.b)), "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		if l := strings.TrimSpace(lines[i]); l != "" {
			return clip(l)
		}
	}
	return ""
}

// clip makes s one line of at most 200 characters.
func clip(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	if r := []rune(s); len(r) > 200 {
		return string(r[:199]) + "…"
	}
	return s
}

func size(n int64) string {
	if n >= 1<<20 && n%(1<<20) == 0 {
		return fmt.Sprintf("%d MiB", n>>20)
	}
	if n >= 1<<10 && n%(1<<10) == 0 {
		return fmt.Sprintf("%d KiB", n>>10)
	}
	return fmt.Sprintf("%d bytes", n)
}
