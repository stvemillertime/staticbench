// Package parsetest holds the checks every native parser's tests and
// fuzzers share: gen.Wellformed parses cleanly, gen.Malformed is rejected,
// and any input yields in-bounds locations and valid evidence.
package parsetest

import (
	"bytes"
	"errors"
	"runtime"
	"slices"
	"testing"
	"time"

	"staticbench/internal/evidence"
	"staticbench/internal/parsers/obj"
	"staticbench/testdata/gen"
)

// ParseFunc is a parser entry point.
type ParseFunc func([]byte) (*obj.File, error)

// Wellformed parses every gen.Wellformed variant of the given formats and
// requires no error and valid output. It returns the parsed files by name.
func Wellformed(t *testing.T, parse ParseFunc, formats ...string) map[string]*obj.File {
	t.Helper()
	out := map[string]*obj.File{}
	for _, v := range gen.Wellformed() {
		if !slices.Contains(formats, v.Format) {
			continue
		}
		f, err := parse(v.Data)
		if err != nil {
			t.Errorf("%s: %v", v.Name, err)
			continue
		}
		if f.Format != v.Format {
			t.Errorf("%s: Format %q", v.Name, f.Format)
		}
		Check(t, v.Name, f, v.Data)
		out[v.Name] = f
	}
	if len(out) == 0 {
		t.Fatalf("no wellformed %v fixtures", formats)
	}
	return out
}

// Malformed requires every gen.Malformed variant of the given formats to
// be rejected with an error wrapping obj.ErrMalformed (each planted defect
// is a structural violation), and any partial File to be valid.
func Malformed(t *testing.T, parse ParseFunc, formats ...string) {
	t.Helper()
	n := 0
	for _, v := range gen.Malformed() {
		if !slices.Contains(formats, v.Format) {
			continue
		}
		n++
		f, err := parse(v.Data)
		var me *obj.MalformedError
		if !errors.Is(err, obj.ErrMalformed) || !errors.As(err, &me) || len(me.Anomalies) == 0 {
			t.Errorf("%s: accepted (err %v)", v.Name, err)
		}
		if f != nil {
			Check(t, v.Name, f, v.Data)
		}
	}
	if n == 0 {
		t.Fatalf("no malformed %v fixtures", formats)
	}
}

// Check asserts f's invariants against the buffer it came from.
func Check(t testing.TB, name string, f *obj.File, data []byte) {
	t.Helper()
	if err := f.Validate(int64(len(data))); err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	// What a parse makes is in proportion to the bytes it was given: a
	// malformed table must not make it work in proportion to the numbers
	// it holds (obj/cost.go).
	if c, most := f.Cost(), obj.MaxCost(int64(len(data))); c.Over(most) {
		t.Fatalf("%s: the parse made %d items and %d bytes of text from %d bytes, over %d and %d", name, c.Items, c.Bytes, len(data), most.Items, most.Bytes)
	}
	id := evidence.BufferID{1}
	ev, _ := f.Evidence(id)
	seen := map[string]bool{}
	for _, e := range ev {
		if seen[e.Key] {
			t.Fatalf("%s: duplicate evidence key %s", name, e.Key)
		}
		seen[e.Key] = true
		k, err := evidence.ParseKey(e.Key)
		if err != nil || k.Kind != evidence.KindFeature {
			t.Fatalf("%s: bad key %q: %v", name, e.Key, err)
		}
		for _, s := range e.Spans {
			if !s.Valid(int64(len(data))) {
				t.Fatalf("%s: %s span %+v outside %d bytes", name, e.Key, s, len(data))
			}
		}
	}
	rev, err := f.RegionEvidence(id, data)
	if err != nil {
		t.Fatalf("%s: regions: %v", name, err)
	}
	for _, e := range rev {
		if _, err := evidence.ParseKey(e.Key); err != nil {
			t.Fatalf("%s: bad region key %q: %v", name, e.Key, err)
		}
	}
}

// Seed adds every gen.Wellformed and gen.Malformed variant to a fuzzer.
func Seed(f *testing.F) {
	for _, v := range gen.Wellformed() {
		f.Add(v.Data)
	}
	for _, v := range gen.Malformed() {
		f.Add(v.Data)
	}
}

// SeedDocuments adds every gen.Documents and gen.MalformedDocuments
// variant to a fuzzer.
func SeedDocuments(f *testing.F) {
	for _, v := range gen.Documents() {
		f.Add(v.Data)
	}
	for _, v := range gen.MalformedDocuments() {
		f.Add(v.Data)
	}
}

// Recipes requires every part's recipe to parse (the caller passes
// derive.Parse, which this package cannot import without a cycle in the
// carver's tests) and returns how many there are.
func Recipes(t testing.TB, name string, ps []obj.Part, parse func(string) error) int {
	t.Helper()
	n := 0
	for _, p := range ps {
		if p.Recipe != "" {
			n++
			if err := parse(p.Recipe); err != nil {
				t.Fatalf("%s: part %q: recipe %q: %v", name, p.Label, p.Recipe, err)
			}
		}
		n += Recipes(t, name, p.Children, parse)
	}
	return n
}

// Fuzz is the fuzz body: parse must not panic, must not modify its input,
// and any File it returns must pass Check (in bounds, and within
// obj.MaxCost).
func Fuzz(t *testing.T, parse ParseFunc, data []byte) {
	orig := bytes.Clone(data)
	f, err := parse(data)
	if !bytes.Equal(orig, data) {
		t.Fatal("parser modified its input")
	}
	if f == nil {
		if err == nil {
			t.Fatal("nil File without an error")
		}
		return
	}
	Check(t, "fuzz", f, data)
}

// Feature returns the values of path in f, in order.
func Feature(f *obj.File, path string) []string {
	var out []string
	for _, ft := range f.Features {
		if ft.Path == path {
			out = append(out, ft.Value)
		}
	}
	return out
}

// Spans returns the spans of the first feature path=value.
func Spans(f *obj.File, path, value string) []obj.Loc {
	for _, ft := range f.Features {
		if ft.Path == path && ft.Value == value {
			return ft.Spans
		}
	}
	return nil
}

// Alloc is the bytes fn allocates and how long it takes: the measure of
// a hostile shape's test.
func Alloc(fn func()) (uint64, time.Duration) {
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	start := time.Now()
	fn()
	d := time.Since(start)
	runtime.ReadMemStats(&after)
	return after.TotalAlloc - before.TotalAlloc, d
}

// HasAnomaly reports whether f has an anomaly of code.
func HasAnomaly(f *obj.File, code string) bool {
	for _, a := range f.Anomalies {
		if a.Code == code {
			return true
		}
	}
	return false
}
