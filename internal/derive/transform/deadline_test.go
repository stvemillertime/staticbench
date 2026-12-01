package transform

import (
	"bytes"
	"compress/zlib"
	"context"
	"errors"
	"testing"
)

// TestStreamingStopsAtCtx: a decompressor whose ctx has ended stops
// within StreamCheck bytes of output and fails with ctx's error; Apply on
// a transform that does not stream looks at ctx first.
func TestStreamingStopsAtCtx(t *testing.T) {
	var z bytes.Buffer
	w := zlib.NewWriter(&z)
	_, _ = w.Write(make([]byte, 64<<20))
	_ = w.Close()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	for _, name := range []string{"zlib", "zlib_lax"} {
		s, ok := Lookup(name)
		if !ok || s.FnCtx == nil {
			t.Fatalf("%s does not stream", name)
		}
		if _, err := s.Apply(ctx, z.Bytes(), nil); !errors.Is(err, context.Canceled) {
			t.Fatalf("%s: err = %v, want context.Canceled", name, err)
		}
		out, err := s.Apply(context.Background(), z.Bytes(), nil)
		if err != nil || len(out) != 64<<20 {
			t.Fatalf("%s live: %d bytes, %v", name, len(out), err)
		}
	}
	x, _ := Lookup("xor")
	if _, err := x.Apply(ctx, []byte("ab"), Params{"key": {B: []byte{1}}}); !errors.Is(err, context.Canceled) {
		t.Fatalf("xor: %v", err)
	}
}
