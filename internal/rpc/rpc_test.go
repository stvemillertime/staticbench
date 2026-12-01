package rpc

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"testing"
	"time"
)

// pair is two Conns joined by pipes. The pipes are closed with the test.
func pair(t *testing.T, a, b Options) (*Conn, *Conn) {
	t.Helper()
	ar, bw := io.Pipe()
	br, aw := io.Pipe()
	t.Cleanup(func() {
		for _, c := range []io.Closer{ar, bw, br, aw} {
			_ = c.Close()
		}
	})
	return NewConn(ar, aw, a), NewConn(br, bw, b)
}

// raw is a Conn whose peer is the test: lines are written to it by hand
// and what it writes is read from out.
func raw(t *testing.T, o Options) (c *Conn, in io.WriteCloser, out *lines) {
	t.Helper()
	r, in := io.Pipe()
	or, ow := io.Pipe()
	t.Cleanup(func() {
		for _, c := range []io.Closer{r, in, or, ow} {
			_ = c.Close()
		}
	})
	out = &lines{ch: make(chan string, 64)}
	go func() {
		buf := make([]byte, 0, 4096)
		tmp := make([]byte, 4096)
		for {
			n, err := or.Read(tmp)
			buf = append(buf, tmp[:n]...)
			for {
				i := strings.IndexByte(string(buf), '\n')
				if i < 0 {
					break
				}
				out.ch <- string(buf[:i])
				buf = buf[i+1:]
			}
			if err != nil {
				close(out.ch)
				return
			}
		}
	}()
	return NewConn(r, ow, o), in, out
}

type lines struct{ ch chan string }

func (l *lines) next(t *testing.T) string {
	t.Helper()
	select {
	case s, ok := <-l.ch:
		if !ok {
			t.Fatal("the connection wrote nothing more")
		}
		return s
	case <-time.After(5 * time.Second):
		t.Fatal("nothing was written within 5s")
	}
	return ""
}

func within(t *testing.T, what string, f func()) {
	t.Helper()
	done := make(chan struct{})
	go func() { defer close(done); f() }()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatalf("%s did not return within 10s", what)
	}
}

func echo(_ context.Context, method string, params json.RawMessage) (any, error) {
	switch method {
	case "echo":
		return params, nil
	case "fail":
		return nil, Errorf(CodeInvalidParams, "no such thing")
	case "plain":
		return nil, errors.New("it broke")
	case "panic":
		panic("handler bug")
	}
	return nil, Errorf(CodeMethodNotFound, "no method %q", method)
}

// TestCall: a call is answered, an error comes back as an *Error with its
// code, a handler's plain error and its panic are internal errors, and a
// peer with no handler has no methods.
func TestCall(t *testing.T) {
	a, b := pair(t, Options{}, Options{Handler: echo})
	ctx := context.Background()
	var got map[string]int
	if err := a.Call(ctx, "echo", map[string]int{"n": 7}, &got); err != nil || got["n"] != 7 {
		t.Fatalf("echo: %v %v", got, err)
	}
	if err := a.Call(ctx, "echo", nil, nil); err != nil {
		t.Errorf("a call with no params and no result: %v", err)
	}
	for method, code := range map[string]int{"fail": CodeInvalidParams, "plain": CodeInternal, "panic": CodeInternal, "nope": CodeMethodNotFound} {
		var e *Error
		if err := a.Call(ctx, method, nil, nil); !errors.As(err, &e) || e.Code != code {
			t.Errorf("%s: %v, want code %d", method, err, code)
		}
	}
	var e *Error
	if err := b.Call(ctx, "echo", nil, nil); !errors.As(err, &e) || e.Code != CodeMethodNotFound {
		t.Errorf("a call to a side with no handler: %v", err)
	}
	if err := a.Call(ctx, "echo", "text", &got); err == nil || !strings.Contains(err.Error(), "expected shape") {
		t.Errorf("an answer of the wrong shape: %v", err)
	}
}

// TestBothWays: a handler calls the peer back while its own request is
// open, and many calls run at once.
func TestBothWays(t *testing.T) {
	var a, b *Conn
	a, b = pair(t,
		Options{Handler: func(_ context.Context, _ string, p json.RawMessage) (any, error) { return p, nil }},
		Options{Handler: func(ctx context.Context, _ string, p json.RawMessage) (any, error) {
			var n int
			if err := b.Call(ctx, "back", p, &n); err != nil {
				return nil, err
			}
			return n * 2, nil
		}})
	var wg sync.WaitGroup
	for i := range 12 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			var got int
			if err := a.Call(context.Background(), "double", i, &got); err != nil || got != i*2 {
				t.Errorf("double %d: %d %v", i, got, err)
			}
		}()
	}
	within(t, "the calls", wg.Wait)
}

// TestNotify: a notification reaches the handler and is not answered.
func TestNotify(t *testing.T) {
	seen := make(chan string, 1)
	c, in, out := raw(t, Options{Handler: func(_ context.Context, method string, _ json.RawMessage) (any, error) {
		if method == "note" {
			seen <- method
		}
		return "ignored", nil
	}})
	_, _ = io.WriteString(in, `{"jsonrpc":"2.0","method":"note","params":[1]}`+"\n\n"+`{"jsonrpc":"2.0","id":"x1","method":"ask"}`+"\n")
	if got := out.next(t); got != `{"jsonrpc":"2.0","id":"x1","result":"ignored"}` {
		t.Errorf("the first line written is %s: the notification was answered, or the id was not echoed", got)
	}
	select {
	case <-seen:
	case <-time.After(5 * time.Second):
		t.Error("the notification did not reach the handler")
	}
	if err := c.Notify(context.Background(), "host.note", map[string]string{"a": "b"}); err != nil {
		t.Fatal(err)
	}
	if got := out.next(t); got != `{"jsonrpc":"2.0","method":"host.note","params":{"a":"b"}}` {
		t.Errorf("Notify wrote %s", got)
	}
}

// TestEnds: every way a connection ends is an error that says which, and
// a Call in flight returns it instead of waiting.
func TestEnds(t *testing.T) {
	big := strings.Repeat("A", 5000)
	cases := []struct {
		name  string
		write string // what the peer writes after the request arrives
		check func(error) bool
	}{
		{"eof", "", func(err error) bool { return errors.Is(err, io.EOF) }},
		{"cut off", `{"jsonrpc":"2.0","id":1,"resu`, func(err error) bool { return errors.Is(err, io.ErrUnexpectedEOF) }},
		{"text", "starting up...\n", func(err error) bool {
			var g *GarbageError
			return errors.As(err, &g) && g.Head == "starting up..."
		}},
		{"binary", "{\x00\x01\xff}\n", func(err error) bool {
			var g *GarbageError
			return errors.As(err, &g) && g.Head == "{...}"
		}},
		{"not 2.0", `{"id":1,"result":true}` + "\n", func(err error) bool { var g *GarbageError; return errors.As(err, &g) }},
		{"a batch", `[{"jsonrpc":"2.0","id":1,"result":true}]` + "\n", func(err error) bool { var g *GarbageError; return errors.As(err, &g) }},
		{"result and error", `{"jsonrpc":"2.0","id":1,"result":1,"error":{"code":1,"message":"x"}}` + "\n", func(err error) bool { var g *GarbageError; return errors.As(err, &g) }},
		{"no id", `{"jsonrpc":"2.0","result":1}` + "\n", func(err error) bool { var g *GarbageError; return errors.As(err, &g) }},
		{"too large", `{"jsonrpc":"2.0","id":1,"result":"` + big + `"}` + "\n", func(err error) bool {
			var l *TooLargeError
			return errors.As(err, &l) && !l.Sent && l.Limit == 4096
		}},
		{"too large and no newline", big, func(err error) bool { var l *TooLargeError; return errors.As(err, &l) }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c, in, out := raw(t, Options{MaxMessage: 4096})
			go func() {
				<-out.ch // the request is on the wire
				_, _ = io.WriteString(in, tc.write)
				if !strings.HasSuffix(tc.write, "\n") {
					_ = in.Close()
				}
			}()
			var err error
			within(t, "the call", func() { err = c.Call(context.Background(), "wait", nil, nil) })
			if !tc.check(err) {
				t.Errorf("the call returned %v", err)
			}
			select {
			case <-c.Done():
			case <-time.After(5 * time.Second):
				t.Fatal("the connection is still up")
			}
			if !tc.check(c.Err()) {
				t.Errorf("Err is %v", c.Err())
			}
			if err := c.Call(context.Background(), "again", nil, nil); !tc.check(err) {
				t.Errorf("a call after the end returned %v", err)
			}
		})
	}
}

// TestGoesOn: what does not end a connection. An answer nobody waits for
// is dropped, a message to send that is over the limit is refused, a
// call whose context ends returns, and a peer that asks too much at once
// is told so.
func TestGoesOn(t *testing.T) {
	release := make(chan struct{})
	c, in, out := raw(t, Options{MaxMessage: 4096, MaxInFlight: 2, Handler: func(ctx context.Context, method string, _ json.RawMessage) (any, error) {
		if method == "slow" {
			select {
			case <-release:
			case <-ctx.Done():
			}
		}
		if method == "huge" {
			return strings.Repeat("B", 5000), nil
		}
		if method == "hugeerr" {
			return nil, errors.New(strings.Repeat("C", 9000))
		}
		return method, nil
	}})
	_, _ = io.WriteString(in, `{"jsonrpc":"2.0","id":99,"result":"late"}`+"\n"+`{"jsonrpc":"2.0","id":"abc","result":1}`+"\n")

	var tl *TooLargeError
	if err := c.Call(context.Background(), "big", strings.Repeat("A", 5000), nil); !errors.As(err, &tl) || !tl.Sent {
		t.Errorf("a request over the limit: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	var err error
	within(t, "the call", func() { err = c.Call(ctx, "never", nil, nil) })
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("a call nobody answers: %v", err)
	}
	if got := out.next(t); !strings.Contains(got, `"method":"never"`) {
		t.Errorf("wrote %s", got)
	}
	// The answer to the call that gave up arrives late: dropped.
	_, _ = io.WriteString(in, `{"jsonrpc":"2.0","id":2,"result":"too late"}`+"\n")

	for i := 1; i <= 3; i++ {
		_, _ = fmt.Fprintf(in, `{"jsonrpc":"2.0","id":%d,"method":"slow"}`+"\n", i)
	}
	if got := out.next(t); got != fmt.Sprintf(`{"jsonrpc":"2.0","id":3,"error":{"code":%d,"message":"too many requests at once (2 are being handled)"}}`, CodeBusy) {
		t.Errorf("the third request at once: %s", got)
	}
	close(release)
	out.next(t)
	out.next(t)
	_, _ = io.WriteString(in, `{"jsonrpc":"2.0","id":7,"method":"huge"}`+"\n")
	if got := out.next(t); !strings.Contains(got, `"id":7,"error"`) || !strings.Contains(got, "over the message limit") {
		t.Errorf("an answer over the limit: %s", got)
	}
	_, _ = io.WriteString(in, `{"jsonrpc":"2.0","id":8,"method":"hugeerr"}`+"\n")
	if got := out.next(t); !strings.Contains(got, `"id":8,"error"`) || len(got) > 4096 {
		t.Errorf("an error over the limit: %d bytes: %.80s", len(got), got)
	}
	if c.Err() != nil {
		t.Errorf("the connection ended: %v", c.Err())
	}
	c.Close()
	if err := c.Call(context.Background(), "x", nil, nil); !errors.Is(err, ErrClosed) {
		t.Errorf("a call after Close: %v", err)
	}
}

// TestPeerDoesNotRead: a peer that never reads its input cannot hold a
// Call past its context.
func TestPeerDoesNotRead(t *testing.T) {
	r, _ := io.Pipe()
	_, w := io.Pipe() // nobody reads the other end: every Write blocks
	c := NewConn(r, w, Options{})
	t.Cleanup(func() { _ = r.Close(); _ = w.Close() })
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	var wg sync.WaitGroup
	for range 80 { // more than the write queue holds
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := c.Call(ctx, "x", nil, nil); !errors.Is(err, context.DeadlineExceeded) {
				t.Errorf("the call returned %v", err)
			}
		}()
	}
	within(t, "the calls", wg.Wait)
}

// TestCloseEndsCalls: Close returns every call in flight.
func TestCloseEndsCalls(t *testing.T) {
	c, _, out := raw(t, Options{})
	go func() {
		<-out.ch
		c.Close()
	}()
	var err error
	within(t, "the call", func() { err = c.Call(context.Background(), "wait", nil, nil) })
	if !errors.Is(err, ErrClosed) {
		t.Errorf("the call returned %v", err)
	}
}

// FuzzConn: whatever bytes arrive, the connection ends or goes on, and
// never panics or waits on its own.
func FuzzConn(f *testing.F) {
	for _, s := range []string{
		`{"jsonrpc":"2.0","id":1,"method":"echo","params":{"a":1}}` + "\n",
		`{"jsonrpc":"2.0","id":1,"result":null}` + "\n",
		`{"jsonrpc":"2.0","method":"note"}` + "\n\n\n",
		"garbage\n", "{\n", `{"jsonrpc":"2.0","id":{},"method":"x"}` + "\n", `{"jsonrpc":"2.0","id":null,"error":{"code":"x"}}` + "\n",
		strings.Repeat("x", 3000),
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		c := NewConn(strings.NewReader(string(data)), io.Discard, Options{MaxMessage: 2048, Handler: echo})
		select {
		case <-c.Done(): // the input ran out at the latest
		case <-time.After(10 * time.Second):
			t.Fatal("the connection did not end with its input")
		}
		if c.Err() == nil {
			t.Fatal("ended with no error")
		}
	})
}
