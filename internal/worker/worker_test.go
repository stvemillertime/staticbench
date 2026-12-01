package worker_test

import (
	"bytes"
	"context"
	"encoding/gob"
	"errors"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"

	"staticbench/internal/engine"
	"staticbench/internal/engine/adapters"
	"staticbench/internal/engine/yarax"
	"staticbench/internal/evidence"
	"staticbench/internal/format"
	"staticbench/internal/rulesets"
	"staticbench/internal/worker"
	"staticbench/internal/worker/workertest"
	"staticbench/testdata/gen"
)

func TestMain(m *testing.M) {
	workertest.Main()
	os.Exit(m.Run())
}

const testRule = `rule has_mz { strings: $mz = "MZ" condition: $mz at 0 }
rule has_marker { strings: $m = "SBWORKER" condition: $m }`

func compile(t *testing.T) *rulesets.Pool {
	t.Helper()
	c, err := rulesets.CompileText(rulesets.DraftsName, rulesets.DefaultPrelude, testRule)
	if err != nil {
		t.Fatal(err)
	}
	p := rulesets.NewPoolWith(c.Yara, rulesets.PoolOptions{Size: 1, Timeout: 10 * time.Second})
	t.Cleanup(p.Close)
	return p
}

func write(t *testing.T, name string, data []byte) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func pool(t *testing.T, mut func(*worker.Config)) *worker.Pool {
	t.Helper()
	cfg := workertest.Config()
	cfg.Size = 2
	if mut != nil {
		mut(&cfg)
	}
	pl := worker.New(cfg)
	t.Cleanup(pl.Close)
	return pl
}

// The worker sniffs as format.Sniff does, from a descriptor.
func TestSniff(t *testing.T) {
	pl := pool(t, nil)
	data := gen.PE()
	got, err := pl.Sniff(context.Background(), write(t, "a.exe", data))
	if err != nil {
		t.Fatal(err)
	}
	if want := format.Sniff(data); got != want {
		t.Fatalf("Sniff = %+v, want %+v", got, want)
	}
	// A link is refused by the host: the worker is never given one.
	dir := t.TempDir()
	link := filepath.Join(dir, "link")
	if err := os.Symlink(write(t, "b.exe", data), link); err != nil {
		t.Fatal(err)
	}
	if _, err := pl.Sniff(context.Background(), link); err == nil {
		t.Fatal("Sniff followed a link")
	}
}

// A rules run and a features run in the worker give what they give in
// process, batch for batch.
func TestEngineParity(t *testing.T) {
	pl := pool(t, nil)
	data := gen.PE()
	path := write(t, "a.exe", data)
	id := evidence.BufferID{1, 2, 3}
	buf := evidence.NewBuffer(id, data, nil)
	buf.Format = format.Sniff(data)
	hints := engine.Hints{Format: buf.Format, Path: path}

	rsDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(rsDir, rulesets.ProdName), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(rsDir, rulesets.ProdName, "t.yar"), []byte(testRule), 0o600); err != nil {
		t.Fatal(err)
	}
	rs := engine.NewRuleSets(rsDir, t.TempDir(), 0, 10*time.Second)
	t.Cleanup(rs.Close)
	locals := []engine.Engine{adapters.NewRules(rs), adapters.NewFeatures(nil)}
	if mo, err := yarax.New(); err == nil {
		t.Cleanup(func() {
			if c, ok := mo.(interface{ Close() error }); ok {
				_ = c.Close()
			}
		})
		locals = append(locals, adapters.NewFeatures(mo))
	} else {
		t.Logf("no YARA-X module outputs here (%v): the features run is native only", err)
	}
	for _, local := range locals {
		remote := pl.Engine(local)
		if !worker.Remote(remote) {
			t.Fatalf("%s: not run in the worker", local.Info().Slot)
		}
		want := collect(t, local, buf, hints)
		got := collect(t, remote, buf, hints)
		if len(want) == 0 {
			t.Fatalf("%s: no evidence in process", local.Info().Slot)
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("%s: worker run differs from the in-process run:\n got %d batches\nwant %d", local.Info().Slot, len(got), len(want))
		}
	}
	// A rule scan in the worker matches as the pool does here.
	p := compile(t)
	want, err := p.ScanMatches(context.Background(), data)
	if err != nil {
		t.Fatal(err)
	}
	res, err := pl.ScanFile(context.Background(), p, rulesets.FileScan{Path: path})
	if err != nil {
		t.Fatal(err)
	}
	// gob keeps no empty slice apart from nil (Tags: []): every reader
	// asks len.
	if !reflect.DeepEqual(res.Matches, roundTrip(t, want)) || len(want) == 0 {
		t.Fatalf("ScanFile matches = %+v, want %+v", res.Matches, want)
	}
	names, err := pl.ScanFile(context.Background(), p, rulesets.FileScan{Path: path, NamesOnly: true})
	if err != nil || len(names.Names) != len(want) || names.Elapsed <= 0 {
		t.Fatalf("ScanFile names = %+v, %v", names, err)
	}
	// The guard is applied in the worker.
	g := rulesets.Guard{Formats: []string{"elf"}, MaxSize: 1 << 40}
	if res, err := pl.ScanFile(context.Background(), p, rulesets.FileScan{Path: path, Guard: &g}); err != nil || !res.Skipped {
		t.Fatalf("a guard that does not admit the file: %+v, %v", res, err)
	}
}

func roundTrip(t *testing.T, ms []rulesets.Match) []rulesets.Match {
	t.Helper()
	var b bytes.Buffer
	if err := gob.NewEncoder(&b).Encode(ms); err != nil {
		t.Fatal(err)
	}
	var out []rulesets.Match
	if err := gob.NewDecoder(&b).Decode(&out); err != nil {
		t.Fatal(err)
	}
	return out
}

func collect(t *testing.T, e engine.Engine, buf *evidence.Buffer, hints engine.Hints) []engine.Batch {
	t.Helper()
	var out []engine.Batch
	err := e.Run(context.Background(), buf, hints, func(b engine.Batch) error {
		if len(b.Evidence) > 0 || b.Gap != nil { // engine.Run drops the others
			out = append(out, b)
		}
		return nil
	})
	if _, gap := engine.AsGap(err); err != nil && !gap {
		t.Fatalf("%s: %v", e.Info().Slot, err)
	}
	return out
}

// A crash, an exit, a hang and a runaway each cost the call they were
// in: the caller gets a Fault with the sample's status, and the next
// call is answered by a new worker.
func TestFaultsCostOneSample(t *testing.T) {
	pl := pool(t, func(c *worker.Config) {
		c.Timeout, c.Grace, c.MemoryMB = 2*time.Second, 500*time.Millisecond, 256
	})
	p := compile(t)
	good := write(t, "good.exe", gen.PE())
	for _, c := range []struct {
		marker, status string
	}{
		{gen.WorkerCrash, "crashed"},
		{gen.WorkerExit, "crashed"},
		{gen.WorkerHang, "timeout"},
		{gen.WorkerOOM, "crashed"},
	} {
		t.Run(strings.TrimPrefix(c.marker, "SBWORKER:"), func(t *testing.T) {
			bad := write(t, "bad", gen.WorkerHostile(c.marker, 1))
			start := time.Now()
			_, err := pl.ScanFile(context.Background(), p, rulesets.FileScan{Path: bad})
			var f *worker.Fault
			if !errors.As(err, &f) {
				t.Fatalf("ScanFile = %v, want a worker fault", err)
			}
			if f.Status() != c.status {
				t.Fatalf("status %q (%v), want %q", f.Status(), err, c.status)
			}
			if c.status == "timeout" && !errors.Is(err, rulesets.ErrTimeout) {
				t.Fatalf("a killed scan is not a timeout to the scan: %v", err)
			}
			if took := time.Since(start); took > 20*time.Second {
				t.Fatalf("the fault took %v", took)
			}
			if res, err := pl.ScanFile(context.Background(), p, rulesets.FileScan{Path: good}); err != nil || len(res.Matches) != 1 {
				t.Fatalf("the next sample: %+v, %v", res, err)
			}
		})
	}
	if st := pl.Stats(); st.Faults != 4 {
		t.Fatalf("Stats = %+v, want 4 faults", st)
	}
}

// Under the sandbox the worker can neither connect, nor write or read
// outside its own folder, nor run a program; it can write inside it.
func TestSandbox(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("sandbox-exec is macOS's; elsewhere the worker has rlimits")
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	// Outside the worker's own folder: a folder of the test's.
	outside := filepath.Join(t.TempDir(), "outside")
	if err := os.WriteFile(outside+".read", []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	probe := write(t, "probe", gen.WorkerHostile(gen.WorkerProbe, 1))

	run := func(sandbox bool) string {
		pl := pool(t, func(c *worker.Config) {
			*c = workertest.Probe(*c, l.Addr().String(), outside)
			c.NoSandbox = !sandbox
		})
		_, err := pl.Sniff(context.Background(), probe)
		if err == nil || !strings.Contains(err.Error(), "probe:") {
			t.Fatalf("probe: %v", err)
		}
		return err.Error()
	}
	// Without the sandbox all of it works: the probe itself is sound.
	if got := run(false); !strings.Contains(got, "net=<nil>") || !strings.Contains(got, "write=<nil>") ||
		!strings.Contains(got, "read=<nil>") || !strings.Contains(got, "exec=<nil>") {
		t.Fatalf("unsandboxed probe: %s", got)
	}
	_ = os.Remove(outside)
	got := run(true)
	if strings.Contains(got, "net=<nil>") {
		t.Errorf("the sandboxed worker connected: %s", got)
	}
	if strings.Contains(got, "write=<nil>") {
		t.Errorf("the sandboxed worker wrote outside its folder: %s", got)
	}
	if strings.Contains(got, "read=<nil>") {
		t.Errorf("the sandboxed worker read a file outside its folder: %s", got)
	}
	if strings.Contains(got, "exec=<nil>") {
		t.Errorf("the sandboxed worker ran a program: %s", got)
	}
	if !strings.Contains(got, "tmp=<nil>") {
		t.Errorf("the sandboxed worker could not write in its folder: %s", got)
	}
	if _, err := os.Stat(outside); err == nil {
		t.Error("the file outside the folder exists")
	}
}

// A worker that cannot be started is the pool's trouble, not a sample's:
// Check says so, and a call's error is no Fault (a pass would otherwise
// record every sample crashed).
func TestStartFailureIsNotASamplesFault(t *testing.T) {
	pl := worker.New(worker.Config{Program: []string{filepath.Join(t.TempDir(), "no-such-worker")}})
	t.Cleanup(pl.Close)
	var se *worker.StartError
	if err := pl.Check(context.Background()); !errors.As(err, &se) {
		t.Fatalf("Check = %v, want a StartError", err)
	}
	_, err := pl.Sniff(context.Background(), write(t, "a.exe", gen.PE()))
	if worker.IsFault(err) || !errors.As(err, &se) {
		t.Fatalf("Sniff = %v, want a StartError and no Fault", err)
	}
}
