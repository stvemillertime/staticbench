// Package rpc is JSON-RPC 2.0 between two processes over a pair of byte
// streams, written on the standard library. It is what the plugin host speaks
// to a plugin's standard input and output.
//
// Framing: one message is one line. A message is a JSON object with no
// raw newline in it (JSON never needs one) followed by "\n"; empty lines
// are skipped. There are no headers and no batches.
//
// Both sides may call: a Conn sends requests with Call and Notify and
// answers the peer's through its Handler. A line longer than the limit, or
// one that is not a JSON-RPC 2.0 message, ends the connection with an
// error that says which (TooLargeError, GarbageError): after either the
// stream cannot be trusted to be at a message boundary. Nothing here
// waits without a way out: a Call returns when its context ends, and
// every Call returns when the connection does.
package rpc

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"sync"
	"unicode/utf8"
)

// DefaultMaxMessage is the largest message, in bytes with its newline,
// read or written when Options.MaxMessage is 0.
const DefaultMaxMessage = 16 << 20

// The JSON-RPC 2.0 error codes, and the one this package adds.
const (
	CodeParse          = -32700
	CodeInvalidRequest = -32600
	CodeMethodNotFound = -32601
	CodeInvalidParams  = -32602
	CodeInternal       = -32603
	// CodeBusy answers a request that arrived while MaxInFlight others
	// were still being handled.
	CodeBusy = -32000
)

// Error is a JSON-RPC error object: what a Call returns when the peer
// answered with an error, and what a Handler returns to answer with one.
type Error struct {
	Code    int             `json:"code"`
	Message string          `json:"message"`
	Data    json.RawMessage `json:"data,omitempty"`
}

func (e *Error) Error() string { return fmt.Sprintf("%s (code %d)", e.Message, e.Code) }

// Errorf makes an Error.
func Errorf(code int, format string, args ...any) *Error {
	return &Error{Code: code, Message: fmt.Sprintf(format, args...)}
}

// ErrClosed is the error of a connection that Close ended.
var ErrClosed = errors.New("rpc: connection closed")

// TooLargeError is a message over the limit. Received (Sent false) it
// ends the connection; one this side was asked to send is refused and
// the connection goes on.
type TooLargeError struct {
	Limit int
	Sent  bool
}

func (e *TooLargeError) Error() string {
	if e.Sent {
		return fmt.Sprintf("rpc: the message to send is over the limit of %d bytes", e.Limit)
	}
	return fmt.Sprintf("rpc: the peer sent a message over the limit of %d bytes", e.Limit)
}

// GarbageError is a line that is not a JSON-RPC 2.0 message. Head is its
// start, made printable.
type GarbageError struct {
	Head string
	Why  string
}

func (e *GarbageError) Error() string {
	return fmt.Sprintf("rpc: the peer sent something that is not JSON-RPC (%s): %q", e.Why, e.Head)
}

// Handler answers the peer's requests and receives its notifications (a
// notification's result and error are dropped). It runs on a goroutine
// of its own per message; ctx ends with the connection. An error that is
// an *Error is sent as it is, any other as CodeInternal.
type Handler func(ctx context.Context, method string, params json.RawMessage) (any, error)

// Options configure a Conn.
type Options struct {
	// MaxMessage is the largest message in bytes; 0 is DefaultMaxMessage.
	MaxMessage int
	// Handler answers the peer; nil answers every request with
	// CodeMethodNotFound.
	Handler Handler
	// MaxInFlight is how many of the peer's requests are handled at
	// once; one more is answered with CodeBusy. 0 is 16.
	MaxInFlight int
}

// message is every shape a line can have.
type message struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method,omitempty"`
	Params  json.RawMessage `json:"params,omitempty"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   *Error          `json:"error,omitempty"`
}

type (
	request struct {
		JSONRPC string `json:"jsonrpc"`
		ID      uint64 `json:"id,omitempty"`
		Method  string `json:"method"`
		Params  any    `json:"params,omitempty"`
	}
	result struct {
		JSONRPC string          `json:"jsonrpc"`
		ID      json.RawMessage `json:"id"`
		Result  json.RawMessage `json:"result"`
	}
	failure struct {
		JSONRPC string          `json:"jsonrpc"`
		ID      json.RawMessage `json:"id"`
		Error   *Error          `json:"error"`
	}
)

// Conn is one end of a connection.
type Conn struct {
	r   *bufio.Reader
	w   io.Writer
	max int
	h   Handler
	sem chan struct{}
	out chan []byte

	ctx    context.Context
	cancel context.CancelFunc
	done   chan struct{}

	mu      sync.Mutex
	next    uint64
	pending map[uint64]chan *message
	err     error
}

// NewConn starts a connection that reads messages from r and writes them
// to w. It does not close either: the owner does, and closing r's source
// is what ends the reading goroutine after Close.
func NewConn(r io.Reader, w io.Writer, o Options) *Conn {
	if o.MaxMessage <= 0 {
		o.MaxMessage = DefaultMaxMessage
	}
	if o.MaxInFlight <= 0 {
		o.MaxInFlight = 16
	}
	ctx, cancel := context.WithCancel(context.Background())
	c := &Conn{
		r: bufio.NewReaderSize(r, 64<<10), w: w, max: o.MaxMessage, h: o.Handler,
		sem: make(chan struct{}, o.MaxInFlight), out: make(chan []byte, 64),
		ctx: ctx, cancel: cancel, done: make(chan struct{}),
		pending: map[uint64]chan *message{},
	}
	go c.readLoop()
	go c.writeLoop()
	return c
}

// Done is closed when the connection has ended.
func (c *Conn) Done() <-chan struct{} { return c.done }

// Err is why the connection ended: nil while it is up, ErrClosed after
// Close, io.EOF when the peer closed its side, a *TooLargeError or a
// *GarbageError for what the peer sent, or the stream's own error.
func (c *Conn) Err() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.err
}

// Close ends the connection: every Call in flight returns ErrClosed.
func (c *Conn) Close() { c.fail(ErrClosed) }

func (c *Conn) fail(err error) {
	c.mu.Lock()
	if c.err != nil {
		c.mu.Unlock()
		return
	}
	c.err = err
	waiting := c.pending
	c.pending = nil
	c.mu.Unlock()
	c.cancel()
	close(c.done)
	for _, ch := range waiting {
		close(ch)
	}
}

// Call sends a request and waits for its answer, which is decoded into
// result (nil drops it). It returns an *Error when the peer answered
// with one, ctx's error when ctx ended first, and the connection's error
// when that ended first.
func (c *Conn) Call(ctx context.Context, method string, params, result any) error {
	c.mu.Lock()
	if c.err != nil {
		err := c.err
		c.mu.Unlock()
		return err
	}
	c.next++
	id := c.next
	ch := make(chan *message, 1)
	c.pending[id] = ch
	c.mu.Unlock()
	forget := func() {
		c.mu.Lock()
		delete(c.pending, id)
		c.mu.Unlock()
	}

	body, err := json.Marshal(request{JSONRPC: "2.0", ID: id, Method: method, Params: params})
	if err != nil {
		forget()
		return fmt.Errorf("rpc: %s: %w", method, err)
	}
	if err := c.send(ctx, body); err != nil {
		forget()
		return err
	}
	select {
	case m, ok := <-ch:
		if !ok {
			return c.Err()
		}
		if m.Error != nil {
			return m.Error
		}
		if result == nil {
			return nil
		}
		if err := json.Unmarshal(m.Result, result); err != nil {
			return fmt.Errorf("rpc: %s: the answer does not have the expected shape: %w", method, err)
		}
		return nil
	case <-ctx.Done():
		forget()
		return ctx.Err()
	}
}

// Notify sends a notification: a request nobody answers.
func (c *Conn) Notify(ctx context.Context, method string, params any) error {
	body, err := json.Marshal(request{JSONRPC: "2.0", Method: method, Params: params})
	if err != nil {
		return fmt.Errorf("rpc: %s: %w", method, err)
	}
	return c.send(ctx, body)
}

// send queues one message for the writing goroutine. It gives up when ctx
// or the connection ends, so a peer that does not read cannot hold the
// caller.
func (c *Conn) send(ctx context.Context, body []byte) error {
	if len(body)+1 > c.max {
		return &TooLargeError{Limit: c.max, Sent: true}
	}
	select {
	case <-c.done:
		return c.Err()
	default:
	}
	select {
	case c.out <- append(body, '\n'):
		return nil
	case <-ctx.Done():
		return ctx.Err()
	case <-c.done:
		return c.Err()
	}
}

func (c *Conn) writeLoop() {
	for {
		select {
		case <-c.done:
			return
		case b := <-c.out:
			if _, err := c.w.Write(b); err != nil {
				c.fail(fmt.Errorf("rpc: write: %w", err))
				return
			}
		}
	}
}

func (c *Conn) readLoop() {
	for {
		line, err := c.readLine()
		if err != nil {
			c.fail(err)
			return
		}
		line = bytes.TrimSpace(line)
		if len(line) == 0 {
			continue
		}
		if err := c.dispatch(line); err != nil {
			c.fail(err)
			return
		}
		select {
		case <-c.done:
			return
		default:
		}
	}
}

// readLine reads up to the next newline, and no more than the limit.
func (c *Conn) readLine() ([]byte, error) {
	var line []byte
	for {
		part, err := c.r.ReadSlice('\n')
		if len(line)+len(part) > c.max {
			return nil, &TooLargeError{Limit: c.max}
		}
		switch {
		case err == nil:
			if line == nil {
				return part, nil // valid until the next read; dispatch copies what it keeps
			}
			return append(line, part...), nil
		case errors.Is(err, bufio.ErrBufferFull):
			line = append(line, part...)
		case errors.Is(err, io.EOF):
			if len(line)+len(part) > 0 {
				return nil, io.ErrUnexpectedEOF // the peer went away in the middle of a message
			}
			return nil, io.EOF
		default:
			return nil, fmt.Errorf("rpc: read: %w", err)
		}
	}
}

func garbage(line []byte, why string) error {
	head := line
	if len(head) > 60 {
		head = head[:60]
	}
	clean := make([]rune, 0, len(head))
	for len(head) > 0 {
		r, n := utf8.DecodeRune(head)
		head = head[n:]
		if r == utf8.RuneError || r < ' ' || r == 0x7f {
			r = '.'
		}
		clean = append(clean, r)
	}
	return &GarbageError{Head: string(clean), Why: why}
}

// dispatch handles one line. An error ends the connection.
func (c *Conn) dispatch(line []byte) error {
	if line[0] != '{' {
		return garbage(line, "a message is a JSON object on one line")
	}
	var m message
	if err := json.Unmarshal(line, &m); err != nil {
		return garbage(line, "not JSON")
	}
	if m.JSONRPC != "2.0" {
		return garbage(line, `no "jsonrpc": "2.0"`)
	}
	hasID := len(m.ID) > 0 && string(m.ID) != "null"
	switch {
	case m.Method != "":
		if !hasID {
			c.handle(nil, m.Method, m.Params)
			return nil
		}
		c.handle(bytes.Clone(m.ID), m.Method, m.Params)
		return nil
	case hasID && (m.Result != nil) != (m.Error != nil):
		id, err := strconv.ParseUint(string(m.ID), 10, 64)
		if err != nil {
			return nil //nolint:nilerr // an answer to nothing this side asked: dropped
		}
		c.mu.Lock()
		ch := c.pending[id]
		delete(c.pending, id)
		c.mu.Unlock()
		if ch != nil {
			ch <- &m // buffered: never blocks
		}
		// No one waiting: the Call gave up (its context ended). Dropped.
		return nil
	}
	return garbage(line, "neither a request nor an answer")
}

// handle runs the handler for a request (id set) or a notification.
func (c *Conn) handle(id json.RawMessage, method string, params json.RawMessage) {
	if c.h == nil {
		if id != nil {
			c.reply(id, nil, Errorf(CodeMethodNotFound, "no method %q", method))
		}
		return
	}
	select {
	case c.sem <- struct{}{}:
	default:
		if id != nil {
			c.reply(id, nil, Errorf(CodeBusy, "too many requests at once (%d are being handled)", cap(c.sem)))
		}
		return
	}
	go func() {
		defer func() { <-c.sem }()
		res, err := c.safeHandle(method, params)
		if id != nil {
			c.reply(id, res, err)
		}
	}()
}

func (c *Conn) safeHandle(method string, params json.RawMessage) (res any, err error) {
	defer func() {
		if r := recover(); r != nil {
			res, err = nil, Errorf(CodeInternal, "%s: internal error", method)
		}
	}()
	return c.h(c.ctx, method, params)
}

func (c *Conn) reply(id json.RawMessage, res any, err error) {
	var body []byte
	if err == nil {
		raw, merr := json.Marshal(res)
		switch {
		case merr != nil:
			err = Errorf(CodeInternal, "the answer cannot be written as JSON")
		case len(raw)+64+len(id) > c.max:
			err = Errorf(CodeInternal, "the answer is over the message limit of %d bytes", c.max)
		default:
			body, _ = json.Marshal(result{JSONRPC: "2.0", ID: id, Result: raw})
		}
	}
	if err != nil {
		var e *Error
		if !errors.As(err, &e) {
			e = &Error{Code: CodeInternal, Message: err.Error()}
		}
		if room := min(4096, c.max/2); len(e.Message) > room || len(e.Data) > room {
			// An error always fits: one over the limit would leave the
			// peer's call with no answer at all.
			e = &Error{Code: e.Code, Message: e.Message[:min(len(e.Message), room)]}
		}
		body, _ = json.Marshal(failure{JSONRPC: "2.0", ID: id, Error: e})
	}
	_ = c.send(c.ctx, body) // the connection ending is the only failure, and it is already known
}
