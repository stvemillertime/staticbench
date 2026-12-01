// Package workertest makes a test binary its own scan worker: TestMain
// calls Main, and Config starts the test binary as the worker, with
// hooks that act on testdata/gen's worker markers (gen.WorkerHostile) as
// a hostile sample would act on the real one.
package workertest

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"time"

	"staticbench/internal/worker"
	"staticbench/testdata/gen"
)

const envServe = "STATICBENCH_WORKERTEST_SERVE"

// envProbe names the address and the path the probe marker tries.
const (
	envProbeAddr = "STATICBENCH_WORKERTEST_ADDR"
	envProbePath = "STATICBENCH_WORKERTEST_PATH"
)

// Main serves as the worker, and exits, when the test binary was started
// as one; otherwise it returns at once. Call it first in TestMain.
func Main() {
	if os.Getenv(envServe) != "1" {
		return
	}
	worker.Hooks.Sample = hostile
	if err := worker.Serve(context.Background()); err != nil {
		fmt.Fprintln(os.Stderr, "worker:", err)
		os.Exit(1)
	}
	os.Exit(0)
}

// Config is a pool config that runs this test binary as the worker.
func Config() worker.Config {
	exe, err := os.Executable()
	if err != nil {
		panic(err)
	}
	return worker.Config{Program: []string{exe, "-test.run=^$"}, Env: []string{envServe + "=1"}}
}

// Probe is Config with the probe marker aimed at addr and path.
func Probe(cfg worker.Config, addr, path string) worker.Config {
	cfg.Env = append(cfg.Env, envProbeAddr+"="+addr, envProbePath+"="+path)
	return cfg
}

var sink [][]byte

// marked reports whether data holds marker for method: the marker alone
// acts in every method, marker@method in that one ("parse", "engine",
// "scan").
func marked(data []byte, marker, method string) bool {
	for rest := data; ; {
		i := bytes.Index(rest, []byte(marker))
		if i < 0 {
			return false
		}
		rest = rest[i+len(marker):]
		if len(rest) == 0 || rest[0] != '@' {
			return true
		}
		end := bytes.IndexByte(rest, '\n')
		if end < 0 {
			end = len(rest)
		}
		if string(rest[1:end]) == method {
			return true
		}
	}
}

func hostile(method string, data []byte) {
	switch {
	case marked(data, gen.WorkerCrash, method):
		_ = syscall.Kill(os.Getpid(), syscall.SIGSEGV)
		time.Sleep(time.Minute)
	case marked(data, gen.WorkerExit, method):
		os.Exit(3)
	case marked(data, gen.WorkerHang, method):
		for {
			time.Sleep(time.Hour)
		}
	case marked(data, gen.WorkerOOM, method):
		for {
			b := make([]byte, 16<<20)
			for i := 0; i < len(b); i += 4096 {
				b[i] = 1
			}
			sink = append(sink, b)
			time.Sleep(time.Millisecond)
		}
	case marked(data, gen.WorkerProbe, method):
		var netErr, writeErr error
		c, err := net.DialTimeout("tcp", os.Getenv(envProbeAddr), 2*time.Second) //nolint:gosec // the sandbox probe: the test's own listener
		if err == nil {
			_ = c.Close()
		}
		netErr = err
		p := os.Getenv(envProbePath)
		writeErr = os.WriteFile(p, []byte("x"), 0o600)                                   //nolint:gosec // the sandbox probe: a write outside the folder must fail
		tmpErr := os.WriteFile(filepath.Join(os.TempDir(), "probe"), []byte("x"), 0o600) //nolint:gosec // the worker's own folder (TMPDIR), which it may write
		_, readErr := os.ReadFile(p + ".read")                                           //nolint:gosec // the sandbox probe: a file of the test's, outside the folder
		execErr := exec.Command("/bin/echo").Run()                                       //nolint:gosec // the sandbox probe: a program that is not the worker's
		panic(fmt.Sprintf("probe: net=%v; write=%v; tmp=%v; read=%v; exec=%v", netErr, writeErr, tmpErr, readErr, execErr))
	}
}
