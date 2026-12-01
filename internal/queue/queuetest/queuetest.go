// Package queuetest is what the Queue's tests share (internal/queue, the
// TUI's Queue page, cmd/staticbench, bench/): a stand-in YARA-X slot that
// reads its matches from the file's text, an index that knows what it is
// told, and a synthetic folder with every kind of row. It never touches a
// real sample, corpus or index.
package queuetest

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"staticbench/internal/engine"
	"staticbench/internal/engine/adapters"
	"staticbench/internal/evidence"
	"staticbench/internal/index"
)

// Engine is a YARA-X slot that matches a rule for every line "HIT:<set>/<rule>"
// of the file and gives a feature for every line "FEAT:<path>=<value>".
// Delay, when set, is how long each run takes (a cancel ends it).
type Engine struct{ Delay time.Duration }

func (Engine) Info() engine.Info {
	return engine.Info{Slot: adapters.SlotYara, Name: "queuetest", Version: "1"}
}
func (Engine) Config() string { return "" }

func (e Engine) Run(ctx context.Context, buf *evidence.Buffer, _ engine.Hints, emit engine.Emit) error {
	if e.Delay > 0 {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(e.Delay):
		}
	}
	var ev []evidence.Evidence
	sc := bufio.NewScanner(bytes.NewReader(buf.Data))
	for sc.Scan() {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		line := sc.Text()
		if r, ok := strings.CutPrefix(line, "HIT:"); ok {
			set, name, _ := strings.Cut(r, "/")
			k := evidence.Key{Kind: evidence.KindYaraRule, Ruleset: set, Name: name}
			ev = append(ev, evidence.New(k, set, name))
		}
		if r, ok := strings.CutPrefix(line, "FEAT:"); ok {
			p, v, _ := strings.Cut(r, "=")
			k := evidence.Key{Kind: evidence.KindFeature, Path: p, Value: v}
			ev = append(ev, evidence.New(k, "test", v))
		}
	}
	if len(ev) == 0 {
		return nil
	}
	return emit(engine.Batch{Evidence: ev})
}

// Router is a router with Engine in the YARA-X slot and nothing else.
func Router(t testing.TB) *engine.Router {
	t.Helper()
	return RouterWith(t, Engine{})
}

// RouterWith is Router with e in the slot.
func RouterWith(t testing.TB, e Engine) *engine.Router {
	t.Helper()
	r := engine.NewRouter()
	for _, s := range []string{adapters.SlotFeatures, adapters.SlotCapa, adapters.SlotStrings} {
		if err := r.Disable(s); err != nil {
			t.Fatal(err)
		}
	}
	if err := r.Register(e); err != nil {
		t.Fatal(err)
	}
	return r
}

// Lookup answers prevalence from a table; a key it lacks has zero counts.
type Lookup map[string]evidence.Prevalence

func (l Lookup) Prevalence(_ context.Context, keys []string) (map[string]evidence.Prevalence, error) {
	out := map[string]evidence.Prevalence{}
	for _, k := range keys {
		if p, ok := l[k]; ok {
			out[k] = p
		} else if !strings.HasPrefix(k, "string:") {
			out[k] = evidence.Prevalence{MalTotal: 100, GoodTotal: 100}
		}
	}
	return out, nil
}

// Index knows the samples it holds.
type Index struct {
	mu    sync.Mutex
	Known map[evidence.BufferID]index.KnownSample
	Calls int
}

func (x *Index) KnownSamples(_ context.Context, shas []evidence.BufferID) (map[evidence.BufferID]index.KnownSample, error) {
	x.mu.Lock()
	defer x.mu.Unlock()
	x.Calls++
	out := map[evidence.BufferID]index.KnownSample{}
	for _, s := range shas {
		if k, ok := x.Known[s]; ok {
			out[s] = k
		}
	}
	return out, nil
}

// File is a file's text: the lines the Engine reads, and a line that
// makes its bytes its own.
func File(n int, lines ...string) []byte {
	return []byte(fmt.Sprintf("queuetest file %d\n%s\n", n, strings.Join(lines, "\n")))
}

// Odd are the rows Folder makes besides its n plain files, by name, with
// what the row says.
var Odd = map[string]string{
	"empty.bin":        "empty file",
	"huge.bin":         "over 1 MB",
	"pipe":             "not a regular file (named pipe)",
	"to-file.lnk":      "a link to a file: not followed",
	"to-dir.lnk":       "a link to a folder: not followed",
	"broken.lnk":       "broken link",
	"locked.bin":       "permission denied",
	"sub/deep/hit.exe": "",
}

// Folder writes n plain files (every third matches prod/Alpha, every
// fifth prod/Beta and lab/Gamma, each has a feature of its own and one
// shared) and the Odd rows under dir. Tests run it with a MaxSize of
// 1 MB. It is not run as root, or "locked.bin" could be read.
func Folder(t testing.TB, dir string, n int) {
	t.Helper()
	w := func(name string, data []byte, mode os.FileMode) {
		p := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, data, mode); err != nil {
			t.Fatal(err)
		}
	}
	for i := range n {
		lines := []string{fmt.Sprintf("FEAT:test.own=%d", i), "FEAT:test.shared=1"}
		if i%3 == 0 {
			lines = append(lines, "HIT:prod/Alpha")
		}
		if i%5 == 0 {
			lines = append(lines, "HIT:prod/Beta", "HIT:lab/Gamma")
		}
		w(fmt.Sprintf("f%04d.bin", i), File(i, lines...), 0o600)
	}
	w("empty.bin", nil, 0o600)
	w("sub/deep/hit.exe", File(-1, "HIT:prod/Alpha"), 0o600)
	w("locked.bin", File(-2), 0o000)
	f, err := os.Create(filepath.Join(dir, "huge.bin"))
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(2 << 20); err != nil { // sparse: nothing is written
		t.Fatal(err)
	}
	_ = f.Close()
	if err := syscall.Mkfifo(filepath.Join(dir, "pipe"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "target-dir"), 0o750); err != nil {
		t.Fatal(err)
	}
	for name, to := range map[string]string{"to-file.lnk": "f0000.bin", "to-dir.lnk": "target-dir", "broken.lnk": "nowhere"} {
		if err := os.Symlink(to, filepath.Join(dir, name)); err != nil {
			t.Fatal(err)
		}
	}
}
