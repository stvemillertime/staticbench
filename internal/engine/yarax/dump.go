package yarax

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os/exec"
	"sort"
	"staticbench/internal/buffer"
	"strings"
	"time"
)

// DumpTimeout bounds one `yr dump` run.
const DumpTimeout = 30 * time.Second

// MaxDumpOutput caps what one `yr dump` run may print.
// A hostile file whose module tree is huge (millions of resources or
// symbols) would otherwise be held whole in memory, then parsed as
// JSON. Over the cap the run is killed and is an error.
var MaxDumpOutput int64 = 256 << 20

// ErrDumpTooLarge is a yr dump whose output passed MaxDumpOutput.
var ErrDumpTooLarge = errors.New("yarax: yr dump output too large")

// capWriter keeps up to max bytes and then cancels the run.
type capWriter struct {
	buf    bytes.Buffer
	max    int64
	over   bool
	cancel context.CancelFunc
}

func (w *capWriter) Write(p []byte) (int, error) {
	if w.over || int64(w.buf.Len())+int64(len(p)) > w.max {
		w.over = true
		w.cancel()
		return 0, ErrDumpTooLarge
	}
	return w.buf.Write(p)
}

// Dump is the fallback ModuleOutput: `yr dump --output-format json` as a
// subprocess, one process per file. yr only parses the file; nothing is
// executed. Results are cached by sha256 at the engine layer,
// not here.
type Dump struct {
	yr string
}

// YrVersionError is a yr that is not the pinned YARA-X version: its
// module outputs may not be the fields the features are read from.
type YrVersionError struct {
	Path, Got string
}

func (e *YrVersionError) Error() string {
	return fmt.Sprintf("yarax: %s is %q, want yara-x-cli %s", e.Path, e.Got, Version)
}

// UserHint is the error as a sentence with a next step (usererr.Hinter).
func (e *YrVersionError) UserHint() string {
	return fmt.Sprintf("the yr at %s is %q and this staticbench was built against YARA-X %s, so its module outputs are not read: install yr %s, or build with make bootstrap and make install, which needs no yr", e.Path, e.Got, Version, Version)
}

// NewDump checks that yr at path (or on PATH when empty) is the pinned
// YARA-X version.
func NewDump(path string) (*Dump, error) {
	if path == "" {
		p, err := exec.LookPath("yr")
		if err != nil {
			return nil, fmt.Errorf("yarax: yr not found on PATH: %w", err)
		}
		path = p
	}
	out, err := exec.Command(path, "--version").Output()
	if err != nil {
		return nil, fmt.Errorf("yarax: %s --version: %w", path, err)
	}
	if v := strings.TrimSpace(string(out)); !strings.HasSuffix(v, " "+Version) {
		return nil, &YrVersionError{Path: path, Got: v}
	}
	return &Dump{yr: path}, nil
}

// Name implements ModuleOutput.
func (*Dump) Name() string { return "dump" }

// Outputs implements ModuleOutput. Without in.Path (a derived buffer),
// in.Data is piped to yr dump's standard input, named /dev/stdin: a
// decoded payload is never
// written to a file in $TMPDIR, where antivirus, an EDR agent or a backup
// would see it and a kill would leave it. yr only parses it.
// With the C API fork (yrx_fork) there is no subprocess at all.
func (d *Dump) Outputs(ctx context.Context, in Input) ([]Output, error) {
	if in.Path == "" && in.Data == nil {
		return nil, errors.New("yarax: dump adapter needs a file path or data")
	}
	ctx, cancel := context.WithTimeout(ctx, DumpTimeout)
	defer cancel()
	args := []string{"dump", "--output-format", "json"}
	for _, m := range FeatureModules {
		args = append(args, "--module", m)
	}
	if in.Path != "" {
		args = append(args, "--", in.Path)
	} else {
		// yr 1.23.0's help says it reads stdin when given no file, but it
		// refuses to run without one; /dev/stdin, a pipe, it reads.
		args = append(args, "--", "/dev/stdin")
	}
	cmd := exec.CommandContext(ctx, d.yr, args...) //nolint:gosec // fixed binary, path is an argument
	stdout := &capWriter{max: MaxDumpOutput, cancel: cancel}
	var stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = stdout, &stderr
	var stdin io.WriteCloser
	if in.Path == "" {
		var err error
		if stdin, err = cmd.StdinPipe(); err != nil {
			return nil, fmt.Errorf("yarax: yr dump: %w", err)
		}
	}
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("yarax: yr dump: %w", err)
	}
	var werr error
	if stdin != nil {
		werr = feed(stdin, in.Data)
	}
	if err := cmd.Wait(); err != nil {
		if stdout.over {
			return nil, fmt.Errorf("%w (over %d MiB)", ErrDumpTooLarge, MaxDumpOutput>>20)
		}
		if werr != nil {
			err = errors.Join(err, werr)
		}
		return nil, fmt.Errorf("yarax: yr dump: %w: %s", err, strings.TrimSpace(stderr.String()))
	}
	if werr != nil {
		return nil, fmt.Errorf("yarax: yr dump: writing its input: %w", werr)
	}
	return ParseDumpJSON(stdout.buf.Bytes())
}

// feed writes data (it may be mapped memory: a fault is an error, not a
// crash) to w and closes it.
func feed(w io.WriteCloser, data []byte) error {
	var err error
	if gerr := buffer.Guard(func() {
		for len(data) > 0 && err == nil {
			n := min(len(data), 1<<20)
			_, err = w.Write(data[:n])
			data = data[n:]
		}
	}); gerr != nil {
		err = gerr
	}
	return errors.Join(err, w.Close())
}

// ParseDumpJSON decodes yr dump's legacy JSON ({"pe": {...}, "elf": {...}})
// into Outputs sorted by module.
func ParseDumpJSON(b []byte) ([]Output, error) {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	var top map[string]any
	if err := dec.Decode(&top); err != nil {
		return nil, fmt.Errorf("yarax: yr dump json: %w", err)
	}
	outs := make([]Output, 0, len(top))
	for mod, v := range top {
		m, ok := v.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("yarax: yr dump json: module %q is %T", mod, v)
		}
		t, err := jsonTree(m)
		if err != nil {
			return nil, fmt.Errorf("yarax: yr dump json: %s: %w", mod, err)
		}
		if len(t) == 0 {
			continue // module did not recognize the file at all
		}
		outs = append(outs, Output{Module: mod, Tree: t})
	}
	sort.Slice(outs, func(i, j int) bool { return outs[i].Module < outs[j].Module })
	return outs, nil
}

func jsonTree(m map[string]any) (Tree, error) {
	t := make(Tree, len(m))
	for k, v := range m {
		x, err := jsonValue(v)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", k, err)
		}
		t[k] = x
	}
	return t, nil
}

// jsonValue maps one legacy-JSON value onto the Tree value types. The legacy
// format wraps bytes as {"encoding":"base64","value":"..."} and timestamps as
// {"encoding":"timestamp","value":N}; both are unwrapped. (A map field whose
// only keys are "encoding" and "value" would be misread; no feature module
// has one.)
func jsonValue(v any) (any, error) {
	switch x := v.(type) {
	case json.Number:
		return number(x)
	case string, bool:
		return x, nil
	case []any:
		out := make([]any, len(x))
		for i, e := range x {
			y, err := jsonValue(e)
			if err != nil {
				return nil, err
			}
			out[i] = y
		}
		return out, nil
	case map[string]any:
		if enc, ok := x["encoding"].(string); ok && len(x) == 2 {
			switch enc {
			case "base64":
				s, _ := x["value"].(string)
				return base64.StdEncoding.DecodeString(s)
			case "timestamp":
				if n, ok := x["value"].(json.Number); ok {
					return number(n)
				}
			}
		}
		return jsonTree(x)
	case nil:
		return nil, errors.New("unexpected null")
	}
	return nil, fmt.Errorf("unexpected %T", v)
}

// number returns int64 when n is an integer that fits, else float64. The
// capi decoder applies the same rule to floats (integralToInt), because the
// JSON cannot tell 0.0 from 0.
func number(n json.Number) (any, error) {
	if i, err := n.Int64(); err == nil {
		return i, nil
	}
	f, err := n.Float64()
	if err != nil {
		return nil, err
	}
	return integralToInt(f), nil
}

func integralToInt(f float64) any {
	if f == math.Trunc(f) && f >= math.MinInt64 && f < math.MaxInt64 {
		return int64(f)
	}
	return f
}
