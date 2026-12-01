//go:build yrx_fork

package yarax

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"sync"
	"testing"

	"staticbench/testdata/gen"
)

func newCAPI(t *testing.T) *CAPI {
	t.Helper()
	c, err := NewCAPI()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

// TestCAPIMatchesDump pins the two ModuleOutput implementations to the same
// Tree for every synthetic fixture, well-formed and malformed.
func TestCAPIMatchesDump(t *testing.T) {
	c := newCAPI(t)
	d := newDumpOrSkip(t)
	dir := t.TempDir()
	inputs := map[string][]byte{}
	for name, b := range fixtures() {
		inputs[name] = b
	}
	for i, v := range gen.Malformed() {
		inputs[fmt.Sprintf("malformed-%03d %s", i, v.Name)] = v.Data
	}
	ctx := context.Background()
	i := 0
	for name, b := range inputs {
		i++
		p := filepath.Join(dir, fmt.Sprintf("f%03d.bin", i))
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
		got, err := c.Outputs(ctx, Input{Data: b})
		if err != nil {
			t.Fatalf("%s: capi: %v", name, err)
		}
		want, err := d.Outputs(ctx, Input{Path: p})
		if err != nil {
			t.Fatalf("%s: dump: %v", name, err)
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s: capi != dump: %s", name, diffValue("", toAny(got), toAny(want)))
		}
		// A derived buffer goes to yr on its standard input:
		// the same outputs as from the file.
		if len(b) == 0 {
			continue // no data is no input: the adapter needs a path
		}
		piped, err := d.Outputs(ctx, Input{Data: b})
		if err != nil {
			t.Fatalf("%s: dump from stdin: %v", name, err)
		}
		if !reflect.DeepEqual(piped, want) {
			t.Errorf("%s: dump from stdin != dump from the file: %s", name, diffValue("", toAny(piped), toAny(want)))
		}
	}
}

func TestCAPIConcurrent(t *testing.T) {
	c := newCAPI(t)
	b := fixtures()["pe64"]
	want, err := c.Outputs(context.Background(), Input{Data: b})
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 20 {
				got, err := c.Outputs(context.Background(), Input{Data: b})
				if err != nil || !reflect.DeepEqual(got, want) {
					t.Errorf("concurrent Outputs differ: %v", err)
					return
				}
			}
		}()
	}
	wg.Wait()
}

func BenchmarkCAPIOutputsPE(b *testing.B) {
	c, err := NewCAPI()
	if err != nil {
		b.Fatal(err)
	}
	defer c.Close()
	buf := gen.PE(gen.Imports("KERNEL32.dll", "VirtualAlloc"), gen.Overlay(2<<20))
	b.SetBytes(int64(len(buf)))
	for b.Loop() {
		if _, err := c.Outputs(context.Background(), Input{Data: buf}); err != nil {
			b.Fatal(err)
		}
	}
}

func toAny(outs []Output) any {
	m := map[string]any{}
	for _, o := range outs {
		m[o.Module] = o.Tree
	}
	return m
}

// diffValue names the first path where a and b differ.
func diffValue(path string, a, b any) string {
	if at, ok := a.(Tree); ok {
		a = map[string]any(at)
	}
	if bt, ok := b.(Tree); ok {
		b = map[string]any(bt)
	}
	switch x := a.(type) {
	case map[string]any:
		y, ok := b.(map[string]any)
		if !ok {
			return fmt.Sprintf("%s: %T vs %T", path, a, b)
		}
		for k := range x {
			if _, ok := y[k]; !ok {
				return fmt.Sprintf("%s.%s only in capi (%#v)", path, k, x[k])
			}
			if d := diffValue(path+"."+k, x[k], y[k]); d != "" {
				return d
			}
		}
		for k := range y {
			if _, ok := x[k]; !ok {
				return fmt.Sprintf("%s.%s only in dump (%#v)", path, k, y[k])
			}
		}
		return ""
	case []any:
		y, ok := b.([]any)
		if !ok || len(x) != len(y) {
			return fmt.Sprintf("%s: list %d vs %v", path, len(x), b)
		}
		for i := range x {
			if d := diffValue(fmt.Sprintf("%s[%d]", path, i), x[i], y[i]); d != "" {
				return d
			}
		}
		return ""
	}
	if !reflect.DeepEqual(a, b) {
		return fmt.Sprintf("%s: %#v vs %#v", path, a, b)
	}
	return ""
}
