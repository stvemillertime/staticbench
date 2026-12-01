package plugin_test

import (
	"bytes"
	"context"
	"errors"
	"go/format"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"staticbench/internal/plugin"
)

// TestScaffold: for each kind, what `plugin new` writes is gofmt'd Go
// that builds with no dependencies, loads as a plugin once built, shakes
// hands, logs through the host and shuts down when asked. Nothing is
// overwritten.
func TestScaffold(t *testing.T) {
	if testing.Short() {
		t.Skip("builds three programs")
	}
	for _, kind := range plugin.Kinds() {
		t.Run(string(kind), func(t *testing.T) {
			t.Parallel()
			dir := filepath.Join(t.TempDir(), "my-"+string(kind))
			files, err := plugin.Scaffold(dir, kind, plugin.Exec)
			if err != nil || len(files) != 3 {
				t.Fatalf("Scaffold: %v %v", files, err)
			}
			src, err := os.ReadFile(filepath.Join(dir, "main.go"))
			if err != nil {
				t.Fatal(err)
			}
			if fmted, err := format.Source(src); err != nil || !bytes.Equal(fmted, src) {
				t.Errorf("main.go is not gofmt'd (%v)", err)
			}
			if _, err := plugin.Load(dir); err == nil || !strings.Contains(err.Error(), "is not there yet (a program has to be built first)") {
				t.Errorf("before it is built: %v", err)
			}
			for _, args := range [][]string{{"vet", "."}, {"build", "."}} {
				cmd := exec.Command("go", args...)
				cmd.Dir = dir
				cmd.Env = append(os.Environ(), "GOWORK=off", "GOFLAGS=-mod=mod")
				if out, err := cmd.CombinedOutput(); err != nil {
					t.Fatalf("go %s: %v\n%s", args[0], err, out)
				}
			}
			m, err := plugin.Load(dir)
			if err != nil {
				t.Fatal(err)
			}
			p, err := plugin.Start(context.Background(), m, plugin.Options{})
			if err != nil {
				t.Fatal(err)
			}
			if h := p.Hello(); h.Name != "my-"+string(kind) || h.Kind != kind || h.Version != "0.1.0" {
				t.Errorf("it said %+v", h)
			}
			if kind == plugin.Transform {
				// The wire method of docs/PLUGINS.md, as the scaffold answers it.
				var res struct {
					Data []byte `json:"data"`
				}
				err := p.Call(context.Background(), "transform.apply", map[string]any{"data": []byte("abc"), "params": map[string]any{"key": 1}}, &res)
				if err != nil || string(res.Data) != "`cb" {
					t.Errorf("transform.apply: %q, %v", res.Data, err)
				}
				err = p.Call(context.Background(), "transform.apply", map[string]any{"data": []byte{}, "params": map[string]any{"key": 1}}, &res)
				if !errors.As(err, new(*plugin.CallError)) || !strings.Contains(err.Error(), "nothing to transform") {
					t.Errorf("transform.apply of nothing: %v", err)
				}
			}
			var ce *plugin.CallError
			if err := p.Call(context.Background(), "anything", nil, nil); err == nil || !strings.Contains(err.Error(), "no method anything") {
				t.Errorf("a method it does not have: %v (%v)", err, ce)
			}
			took := soon(t, 5e9, "Close", func() { _ = p.Close() })
			if took > 8e8 {
				t.Errorf("Close took %s: the scaffold does not exit on shutdown", took)
			}
			if _, err := plugin.Scaffold(dir, kind, plugin.Exec); err == nil || !strings.Contains(err.Error(), "nothing is overwritten") {
				t.Errorf("a second Scaffold: %v", err)
			}
		})
	}
	if _, err := plugin.Scaffold(filepath.Join(t.TempDir(), "Bad Name"), plugin.View, plugin.Exec); err == nil {
		t.Error("a bad name was scaffolded")
	}
	if _, err := plugin.Scaffold(filepath.Join(t.TempDir(), "x"), "exporter", plugin.Exec); err == nil {
		t.Error("an exporter was scaffolded")
	}
	if _, err := plugin.Scaffold(filepath.Join(t.TempDir(), "x"), plugin.View, plugin.WASM); err == nil {
		t.Error("a wasm view was scaffolded")
	}
}
