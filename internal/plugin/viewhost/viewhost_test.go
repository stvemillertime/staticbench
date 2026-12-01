package viewhost_test

import (
	"context"
	"crypto/sha256"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"staticbench/internal/evidence"
	"staticbench/internal/plugin"
	"staticbench/internal/plugin/plugintest"
	"staticbench/internal/plugin/viewhost"
	"staticbench/internal/rpc"
)

func install(t *testing.T, name, mode string, more ...string) *plugin.Manifest {
	t.Helper()
	m, err := plugin.Load(plugintest.Install(t, t.TempDir(), name, mode, plugintest.Manifest(name, "view", more...)))
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// word writes one of the files the fake's view reads ("view", "slow",
// "rows", "open", "filter").
func word(t *testing.T, m *plugin.Manifest, file, text string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(m.Dir, file), []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}

func newSet(t *testing.T, ms ...*plugin.Manifest) *viewhost.Set {
	t.Helper()
	s := viewhost.New(viewhost.Options{})
	t.Cleanup(s.Close)
	s.Use(ms)
	return s
}

func buffer(data string) *evidence.Buffer {
	b := evidence.NewBuffer(sha256.Sum256([]byte(data)), []byte(data), nil)
	b.Format = evidence.FormatInfo{Format: "pe", Arch: "x86_64", Bits: 64}
	return b
}

// within runs fn and fails when it has not returned in bounded time.
func within[T any](t *testing.T, fn func() (T, error)) (T, error) {
	t.Helper()
	type out struct {
		v   T
		err error
	}
	ch := make(chan out, 1)
	go func() {
		v, err := fn()
		ch <- out{v, err}
	}()
	select {
	case o := <-ch:
		return o.v, o.err
	case <-time.After(20 * time.Second):
		t.Fatal("the call did not end")
		var zero T
		return zero, nil
	}
}

func text(row []plugin.Cell) string {
	var b strings.Builder
	for _, c := range row {
		b.WriteString(c.Text)
	}
	return b.String()
}

const sample = "MZ\x90\x00\x03\x00\x00\x00 a buffer that is long enough to have forty bytes and more"

// TestRender: the plugin is started the first time a grid is asked for
// and kept; it is told the buffer, the size and the selection, reads the
// buffer, the selection and the evidence through the host, and what it
// draws comes back checked; an event is answered with an action, or
// changes what the next grid shows.
func TestRender(t *testing.T) {
	m := install(t, "my-view", "ok")
	s := newSet(t, m)
	b := buffer(sample)
	s.Open(b)
	s.Select(&evidence.Span{BufferID: b.ID, Offset: 7, Length: 1})
	s.SetEvidence(func(_ context.Context, id evidence.BufferID, filter string) ([]evidence.Evidence, bool, error) {
		if id != b.ID {
			t.Errorf("evidence of %v", id)
		}
		if filter != "" {
			return nil, false, rpc.Errorf(rpc.CodeInvalidParams, "evidence.list: filter: no field %q", filter)
		}
		return make([]evidence.Evidence, 3), false, nil
	})
	req := viewhost.Request{Buffer: b, Width: 60, Height: 20, Selection: &evidence.Span{BufferID: b.ID, Offset: 16, Length: 4}}
	render := func() (*plugin.Grid, error) {
		return within(t, func() (*plugin.Grid, error) { return s.Render(context.Background(), "my-view", req) })
	}
	g, err := render()
	if err != nil {
		t.Fatal(err)
	}
	if got := text(g.Rows[0]); got != "OFFSET  BYTES  clicks 0  60x20" {
		t.Errorf("row 0 %q", got)
	}
	if got := text(g.Rows[1]); got != "sel 0x10+4 (asked)  ev 3" {
		t.Errorf("row 1 %q", got)
	}
	if got := text(g.Rows[3]); got != "0x0000  4d5a9000" || g.Rows[3][0].Role != "button" {
		t.Errorf("row 3 %q", got)
	}
	if len(g.Rows) != 3+5 { // 16 bytes a row, 66 bytes
		t.Errorf("%d rows", len(g.Rows))
	}
	last := g.Regions[len(g.Regions)-1]
	if off, n, ok := last.Action.Span(); !ok || last.Action.Type != plugin.ActJump || off != 64 || n != 2 || last.Row != 7 {
		t.Errorf("last region %+v %+v", last, last.Action)
	}
	if r := g.Regions[2]; r.ID != "more" || r.Action != nil || r.Row != 2 {
		t.Errorf("region %+v", r)
	}

	// An event that changes the view, and one that is an action.
	out, err := within(t, func() (viewhost.Outcome, error) {
		return s.Event(context.Background(), "my-view", req, viewhost.Event{Region: "more", Row: 2, Col: 22})
	})
	if err != nil || out.Action != nil || out.Same {
		t.Fatalf("%+v %v", out, err)
	}
	if g, err = render(); err != nil || !strings.Contains(text(g.Rows[0]), "clicks 1") {
		t.Fatalf("after the event: %v", err)
	}
	out, err = within(t, func() (viewhost.Outcome, error) {
		return s.Event(context.Background(), "my-view", req, viewhost.Event{Region: "jump32", Row: 2})
	})
	if off, n, ok := out.Action.Span(); err != nil || !ok || off != 32 || n != 4 || !out.Same {
		t.Fatalf("%+v %v", out, err)
	}

	// A filter the host does not read is the plugin's to hear about.
	word(t, m, "filter", "nonsense")
	if g, err = render(); err != nil || !strings.Contains(text(g.Rows[1]), `no field "nonsense"`) {
		t.Fatalf("%v %q", err, text(g.Rows[1]))
	}
	word(t, m, "filter", "")

	// A buffer that is not open is not read; one that was forgotten is
	// not either.
	word(t, m, "view", "peek")
	if _, err = render(); err == nil || !strings.Contains(err.Error(), "plugin my-view could not draw it: buffer.read: no such buffer") {
		t.Errorf("peek: %v", err)
	}
	word(t, m, "view", "")
	s.Forget(b.ID)
	if _, err = render(); err == nil || !strings.Contains(err.Error(), "no such buffer") {
		t.Errorf("forgotten: %v", err)
	}
	s.Open(b)
	if _, err = render(); err != nil {
		t.Errorf("open again: %v", err)
	}
}

// TestRefused: a grid with a role there is not, a region outside it and
// an action outside the buffer are not kept, the sentence says what is
// wrong, and the plugin goes on; its own error is the error.
func TestRefused(t *testing.T) {
	m := install(t, "my-view", "ok")
	s := newSet(t, m)
	b := buffer(sample)
	s.Open(b)
	req := viewhost.Request{Buffer: b, Width: 40, Height: 10}
	for _, tc := range []struct{ op, want string }{
		{"badrole", `plugin my-view: its grid cannot be used: row 0, cell 0: there is no role "blue"`},
		{"badregion", "its grid cannot be used: region 0 is on row 3, and the grid has 1 rows"},
		{"refuse", "plugin my-view could not draw it: I have nothing to draw for this file"},
	} {
		word(t, m, "view", tc.op)
		_, err := within(t, func() (*plugin.Grid, error) { return s.Render(context.Background(), "my-view", req) })
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v", tc.op, err)
		}
		var re *viewhost.RefusedError
		if (tc.op != "refuse") != errors.As(err, &re) {
			t.Errorf("%s: %T", tc.op, err)
		}
	}
	word(t, m, "view", "badaction")
	_, err := within(t, func() (viewhost.Outcome, error) {
		return s.Event(context.Background(), "my-view", req, viewhost.Event{Region: "more"})
	})
	if err == nil || !strings.Contains(err.Error(), "its action cannot be used: jump: offset 66, length 1 is outside the buffer (66 bytes)") {
		t.Errorf("badaction: %v", err)
	}
	word(t, m, "view", "")
	if _, err := within(t, func() (*plugin.Grid, error) { return s.Render(context.Background(), "my-view", req) }); err != nil {
		t.Errorf("it did not go on: %v", err)
	}
}

// TestFaults: a view plugin that hangs, crashes, prints garbage or sends
// a message over the limit ends the call with the sentence, in bounded
// time, and the next call starts it again.
func TestFaults(t *testing.T) {
	b := buffer(sample)
	for _, tc := range []struct{ mode, want string }{
		{"hang-call", "plugin v did not answer view.render within 300ms and was stopped"},
		{"crash-call", "plugin v stopped while view.render was running: it ended with exit status 3; it last wrote: fakeplugin: cannot find my license file"},
		{"garbage-call", "plugin v wrote something that is not JSON-RPC on its standard output while view.render was running and was stopped"},
		{"big-call", "plugin v sent a message over the limit of 16 MiB while view.render was running and was stopped"},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			m := install(t, "v", tc.mode, "[limits]", "timeout_ms = 300")
			s := newSet(t, m)
			s.Open(b)
			req := viewhost.Request{Buffer: b, Width: 40, Height: 10}
			start := time.Now()
			_, err := within(t, func() (*plugin.Grid, error) { return s.Render(context.Background(), "v", req) })
			var f *plugin.Fault
			if err == nil || !errors.As(err, &f) || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v", err)
			}
			if d := time.Since(start); d > 10*time.Second {
				t.Errorf("took %v", d)
			}
			plugintest.SetMode(t, m.Dir, "ok")
			if g, err := within(t, func() (*plugin.Grid, error) { return s.Render(context.Background(), "v", req) }); err != nil || len(g.Rows) == 0 {
				t.Errorf("the next call: %v", err)
			}
		})
	}
}

// TestUse: only the views among the plugins that are on are run; one
// that is switched off is not asked, and its process is stopped; a call
// that is given up on ends at once.
func TestUse(t *testing.T) {
	v := install(t, "v", "ok")
	other := install(t, "w", "ok")
	eng, err := plugin.Load(plugintest.Install(t, t.TempDir(), "eng", "ok", plugintest.Manifest("eng", "engine")))
	if err != nil {
		t.Fatal(err)
	}
	s := newSet(t, v, eng, other, v)
	if ms := s.Manifests(); len(ms) != 2 || ms[0].Name != "v" || ms[1].Name != "w" {
		t.Fatalf("%v", ms)
	}
	b := buffer(sample)
	s.Open(b)
	req := viewhost.Request{Buffer: b, Width: 40, Height: 10}
	if _, err := s.Render(context.Background(), "eng", req); err == nil || !strings.Contains(err.Error(), "the plugin eng is switched off") {
		t.Errorf("an engine: %v", err)
	}
	if _, err := within(t, func() (*plugin.Grid, error) { return s.Render(context.Background(), "v", req) }); err != nil {
		t.Fatal(err)
	}
	s.Use([]*plugin.Manifest{other})
	if _, err := s.Render(context.Background(), "v", req); err == nil || !strings.Contains(err.Error(), "the plugin v is switched off") {
		t.Errorf("switched off: %v", err)
	}

	// A call the caller gives up on (the tab was closed).
	word(t, other, "slow", "5000")
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err = within(t, func() (*plugin.Grid, error) { return s.Render(ctx, "w", req) })
	if !errors.Is(err, context.DeadlineExceeded) || time.Since(start) > 3*time.Second {
		t.Errorf("given up on: %v after %v", err, time.Since(start))
	}
	word(t, other, "slow", "")
	if _, err := within(t, func() (*plugin.Grid, error) { return s.Render(context.Background(), "w", req) }); err != nil {
		t.Errorf("after it: %v", err)
	}
	s.Close()
	if _, err := s.Render(context.Background(), "w", req); err == nil {
		t.Error("a closed set rendered")
	}
}

// TestScaffoldView: the view `plugin new` writes builds and, run by the
// host, draws a grid that is kept: a hex dump whose offsets jump, and a
// region the plugin answers.
func TestScaffoldView(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "my-view")
	if _, err := plugin.Scaffold(dir, plugin.View, plugin.Exec); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("go", "build", ".")
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GOWORK=off", "GOFLAGS=-mod=mod")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, out)
	}
	m, err := plugin.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if m.TabTitle() != "my-view" || len(m.Glossary) != 4 {
		t.Errorf("the manifest: %q, %d terms", m.TabTitle(), len(m.Glossary))
	}
	s := newSet(t, m)
	b := buffer(strings.Repeat("MZ and sixteen b", 100))
	s.Open(b)
	req := viewhost.Request{Buffer: b, Width: 80, Height: 20}
	g, err := within(t, func() (*plugin.Grid, error) { return s.Render(context.Background(), "my-view", req) })
	if err != nil {
		t.Fatal(err)
	}
	if len(g.Rows) != 1+32+1 || text(g.Rows[1]) != "0x00000000  4d5a20616e64207369787465656e2062  MZ and sixteen b" || text(g.Rows[33]) != "[show more]" {
		t.Fatalf("%d rows, %q", len(g.Rows), text(g.Rows[1]))
	}
	// Every word the scaffold draws is in its glossary.
	for _, term := range []string{"OFFSET", "BYTES", "TEXT", "[show more]"} {
		drawn := strings.Contains(text(g.Rows[0]), term) || text(g.Rows[33]) == term
		if !drawn || !slicesContains(m.Glossary, term) {
			t.Errorf("%q: drawn %v, in the glossary %v", term, drawn, slicesContains(m.Glossary, term))
		}
	}
	if r := g.Regions[2]; r.Row != 3 || r.Width != 10 || r.Action == nil || r.Action.Type != plugin.ActJump || *r.Action.Offset != 32 || r.Action.Length != 16 {
		t.Errorf("region %+v %+v", r, r.Action)
	}
	more := g.Regions[len(g.Regions)-1]
	out, err := within(t, func() (viewhost.Outcome, error) {
		return s.Event(context.Background(), "my-view", req, viewhost.Event{Region: more.ID, Row: more.Row})
	})
	if err != nil || out.Action != nil || out.Same {
		t.Fatalf("%+v %v", out, err)
	}
	if g, err = within(t, func() (*plugin.Grid, error) { return s.Render(context.Background(), "my-view", req) }); err != nil || len(g.Rows) != 1+64+1 {
		t.Fatalf("after [show more]: %v", err)
	}
}

func slicesContains(ts []plugin.Term, term string) bool {
	for _, t := range ts {
		if t.Term == term {
			return true
		}
	}
	return false
}
