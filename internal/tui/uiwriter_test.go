package tui

import (
	"errors"
	"slices"
	"sync"
	"testing"

	"go.uber.org/goleak"

	"staticbench/internal/config"
)

// fakeUIFiles is ui.toml in memory; a write waits for gate when it is set
// and fails with fail.
type fakeUIFiles struct {
	mu     sync.Mutex
	disk   config.UI
	writes []config.UI
	gate   chan struct{}
	fail   error
}

func (f *fakeUIFiles) Read(string) (config.UI, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.disk.Clone(), nil
}

func (f *fakeUIFiles) Write(_ string, u config.UI) error {
	if f.gate != nil {
		<-f.gate
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.fail != nil {
		return f.fail
	}
	f.disk = u.Clone()
	f.writes = append(f.writes, u.Clone())
	return nil
}

func testWriter(files uiFiles, diskOn []string) *uiWriter {
	w := &uiWriter{path: "test", files: files, diskOn: diskOn}
	w.cond = sync.NewCond(&w.mu)
	return w
}

// TestUIWriterCoalesces: versions handed in while a write is under way
// are written once, the newest (a layout drag writes once at its end),
// and every save's wait is answered by the write that covers it. An idle
// writer holds no goroutine.
func TestUIWriterCoalesces(t *testing.T) {
	defer goleak.VerifyNone(t)
	f := &fakeUIFiles{gate: make(chan struct{})}
	w := testWriter(f, nil)
	first := w.submit(config.UI{LibraryDrawer: 1})
	var last uint64
	for i := 2; i <= 50; i++ {
		last = w.submit(config.UI{LibraryDrawer: i})
	}
	close(f.gate)
	if m := w.wait(first); m.Err != nil || m.Seq < first {
		t.Fatalf("first: %+v", m)
	}
	if m := w.wait(last); m.Seq != last {
		t.Fatalf("last: %+v", m)
	}
	w.flush()
	if len(f.writes) > 2 || f.writes[len(f.writes)-1].LibraryDrawer != 50 {
		t.Fatalf("%d writes, the last %+v", len(f.writes), f.writes[len(f.writes)-1])
	}
}

// TestUIWriterFailsAndKeepsOff: a failed write comes back as its error;
// a plugin switched off on disk since the writer last wrote stays off,
// and one switched on here since is written.
func TestUIWriterFailsAndKeepsOff(t *testing.T) {
	defer goleak.VerifyNone(t)
	boom := errors.New("disk full")
	f := &fakeUIFiles{fail: boom}
	w := testWriter(f, []string{"foo"})
	if m := w.wait(w.submit(config.UI{Theme: "mono"})); !errors.Is(m.Err, boom) {
		t.Fatalf("failure: %+v", m)
	}
	f.fail = nil
	f.disk = config.UI{} // another program switched foo off
	m := w.wait(w.submit(config.UI{Plugins: []string{"foo", "bar"}}))
	if m.Err != nil || !slices.Equal(m.Dropped, []string{"foo"}) || !slices.Equal(f.disk.Plugins, []string{"bar"}) {
		t.Fatalf("merge: %+v, disk %v", m, f.disk.Plugins)
	}
	m = w.wait(w.submit(config.UI{Plugins: []string{"foo", "bar"}})) // switched on here again: the analyst's own switch
	if len(m.Dropped) != 0 || !slices.Equal(f.disk.Plugins, []string{"foo", "bar"}) {
		t.Fatalf("switched on again: %+v, disk %v", m, f.disk.Plugins)
	}
}

// TestUIWriterVersionIsACopy: the slices saveUI's callers change in place
// after a save are not the ones written.
func TestUIWriterVersionIsACopy(t *testing.T) {
	f := &fakeUIFiles{gate: make(chan struct{})}
	w := testWriter(f, nil)
	u := config.UI{Watch: []string{"a"}}
	seq := w.submit(u)
	u.Watch[0] = "changed"
	close(f.gate)
	w.wait(seq)
	if f.disk.Watch[0] != "a" {
		t.Fatalf("written %v", f.disk.Watch)
	}
}
