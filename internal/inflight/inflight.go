// Package inflight marks the sample each batch worker is working on, so a
// sample that kills the process (a cgo fault, a SIGBUS, the OOM killer:
// what no recover catches) is known on the next run and skipped there
// instead of killing that run too.
//
// A worker writes cache/inflight/<cmd>-<pid>-<worker> before it starts a
// sample and removes it once the sample is done. A marker whose process
// is no longer running was left by a crash: Leftover lists those, the
// command records each one's sample as crashed and then removes the
// marker. A process that is still running (another analyze on the same
// home) keeps its markers.
package inflight

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"staticbench/internal/fsutil"
)

// Dir is the markers' folder under the cache folder.
func Dir(cache string) string { return filepath.Join(cache, "inflight") }

// Marks are one process's markers for command cmd ("analyze", "ingest").
type Marks struct {
	dir, cmd string
	pid      int
}

// Open makes the markers' folder. cache "" is no markers: Set and Clear
// do nothing.
func Open(cache, cmd string) (*Marks, error) {
	if cache == "" {
		return &Marks{}, nil
	}
	dir := Dir(cache)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	return &Marks{dir: dir, cmd: cmd, pid: os.Getpid()}, nil
}

func (m *Marks) path(worker int) string {
	return filepath.Join(m.dir, fmt.Sprintf("%s-%d-%d", m.cmd, m.pid, worker))
}

// Set says worker is now working on what lines name (a sha256, a path):
// one value per line. It is not synced: it has to outlive the process,
// not the machine.
func (m *Marks) Set(worker int, lines ...string) error {
	if m.dir == "" {
		return nil
	}
	return fsutil.WriteAtomic(m.path(worker), []byte(strings.Join(lines, "\n")+"\n"), 0o600, fsutil.NoSync)
}

// Clear says worker finished its sample.
func (m *Marks) Clear(worker int) {
	if m.dir != "" {
		_ = os.Remove(m.path(worker))
	}
}

// Mark is a marker a crashed process left.
type Mark struct {
	Path  string   // the marker file
	PID   int      // the process that wrote it
	Lines []string // what Set was given
}

// Remove deletes the marker once its sample is recorded.
func (k Mark) Remove() error {
	err := os.Remove(k.Path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	return err
}

// Leftover lists cmd's markers under cache whose process is gone.
func Leftover(cache, cmd string) ([]Mark, error) {
	if cache == "" {
		return nil, nil
	}
	ents, err := os.ReadDir(Dir(cache))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []Mark
	for _, e := range ents {
		name := e.Name()
		if fsutil.IsTemp(name) || !e.Type().IsRegular() {
			continue
		}
		rest, ok := strings.CutPrefix(name, cmd+"-")
		if !ok {
			continue
		}
		pidText, _, ok := strings.Cut(rest, "-")
		pid, err := strconv.Atoi(pidText)
		if !ok || err != nil || pid <= 0 {
			continue
		}
		if pid != os.Getpid() && alive(pid) {
			continue
		}
		p := filepath.Join(Dir(cache), name)
		data, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		var lines []string
		for l := range strings.SplitSeq(strings.TrimRight(string(data), "\n"), "\n") {
			lines = append(lines, l)
		}
		out = append(out, Mark{Path: p, PID: pid, Lines: lines})
	}
	return out, nil
}

// alive is whether a process pid exists. EPERM is one that exists but
// is not ours: alive.
func alive(pid int) bool {
	err := syscall.Kill(pid, 0)
	return err == nil || errors.Is(err, syscall.EPERM)
}
