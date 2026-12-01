package plugin

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"unicode/utf8"

	"staticbench/internal/evidence"
	"staticbench/internal/rpc"
)

// The host methods: what a plugin may ask of staticbench while it runs
// (docs/PLUGINS.md has the wire shapes).
// A plugin never opens a sample: it reads through buffer.read, a piece at
// a time, so it needs no access to the sample store.

// MaxRead is the most bytes one buffer.read returns.
const MaxRead = 1 << 20

// MaxData is the most bytes a transform plugin is given in one
// transform.apply, and the most it may answer with: base64 makes four
// bytes of three, and a message is 16 MiB at most.
const MaxData = 8 << 20

// maxLog is the most bytes of one host.log message that are kept.
const maxLog = 4096

// Error codes of the host methods, beside JSON-RPC's own (rpc.Code…).
const (
	// CodeNotAvailable: the method is not for this kind of plugin, or the
	// host has nothing behind it in this call.
	CodeNotAvailable = -32001
	// CodeNoBuffer: no buffer has that ID.
	CodeNoBuffer = -32002
)

var (
	// ErrNotAvailable is what a Host returns for a method it has nothing
	// behind.
	ErrNotAvailable = errors.New("not available")
	// ErrNoBuffer is what a Host returns for a buffer ID it does not hold.
	ErrNoBuffer = errors.New("no such buffer")
)

// EmitRefused is what a Host's Emit returns for a batch it does not
// keep: the plugin is answered with code -32602 and Why.
type EmitRefused struct{ Why string }

func (e *EmitRefused) Error() string { return "evidence refused: " + e.Why }

// BufferInfo describes a buffer: an opened file or one derived from it.
type BufferInfo struct {
	ID     string `json:"id"`     // its sha256
	Size   int64  `json:"size"`   // bytes
	Format string `json:"format"` // "pe", "elf", "macho", "pdf"…, "" when not known
	Arch   string `json:"arch,omitempty"`
	Parent string `json:"parent,omitempty"` // the buffer it was derived from
}

// Host is staticbench as a plugin sees it. The packages that run plugins
// implement it over what they hold; NoHost is the one with nothing.
type Host interface {
	BufferInfo(ctx context.Context, id string) (BufferInfo, error)
	// ReadBuffer returns up to n bytes at off; fewer at the end of the
	// buffer, none past it.
	ReadBuffer(ctx context.Context, id string, off int64, n int) ([]byte, error)
	// Evidence returns the buffer's evidence that a filter profile's
	// query keeps ("" keeps all).
	Evidence(ctx context.Context, id, filter string) ([]evidence.Evidence, error)
	// Selection is what the analyst has selected; nil is nothing.
	Selection(ctx context.Context) (*evidence.Span, error)
	// Emit takes a batch of an engine plugin's evidence, as it was sent:
	// the host checks it (Checked) against the buffer it is analyzing.
	Emit(ctx context.Context, batch []Emitted) error
	// Log takes a line the plugin wants kept. level is "debug", "info",
	// "warn" or "error", or "stderr" for a line of its standard error.
	Log(level, msg string)
}

// NoHost answers every method with ErrNotAvailable and drops the log.
// Hosts embed it and add what they have.
type NoHost struct{}

// BufferInfo implements Host.
func (NoHost) BufferInfo(context.Context, string) (BufferInfo, error) {
	return BufferInfo{}, ErrNotAvailable
}

// ReadBuffer implements Host.
func (NoHost) ReadBuffer(context.Context, string, int64, int) ([]byte, error) {
	return nil, ErrNotAvailable
}

// Evidence implements Host.
func (NoHost) Evidence(context.Context, string, string) ([]evidence.Evidence, error) {
	return nil, ErrNotAvailable
}

// Selection implements Host.
func (NoHost) Selection(context.Context) (*evidence.Span, error) { return nil, ErrNotAvailable }

// Emit implements Host.
func (NoHost) Emit(context.Context, []Emitted) error { return ErrNotAvailable }

// Log implements Host.
func (NoHost) Log(string, string) {}

// HostMethod is one host method and the kinds of plugin that may call it.
type HostMethod struct {
	Name  string
	Kinds []Kind
}

// HostMethods lists the host methods. A transform is given its bytes and
// returns bytes, so it has only the log; an engine reads buffers and
// emits evidence; a view reads buffers, the evidence and the selection.
func HostMethods() []HostMethod {
	return []HostMethod{
		{"buffer.info", []Kind{View, Engine}},
		{"buffer.read", []Kind{View, Engine}},
		{"evidence.list", []Kind{View}},
		{"selection.get", []Kind{View}},
		{"evidence.emit", []Kind{Engine}},
		{"host.log", []Kind{View, Engine, Transform}},
	}
}

func kindNames(ks []Kind) string {
	s := make([]string, len(ks))
	for i, k := range ks {
		s[i] = string(k)
	}
	return strings.Join(s, ", ")
}

type (
	bufferParams struct {
		Buffer string `json:"buffer"`
	}
	readParams struct {
		Buffer string `json:"buffer"`
		Offset int64  `json:"offset"`
		Length int    `json:"length"`
	}
	readResult struct {
		Data []byte `json:"data"` // base64, as encoding/json writes bytes
		EOF  bool   `json:"eof"`  // nothing is left after these bytes
	}
	listParams struct {
		Buffer string `json:"buffer"`
		Filter string `json:"filter"`
	}
	listResult struct {
		Evidence []evidence.Evidence `json:"evidence"`
	}
	selectionResult struct {
		Selection *evidence.Span `json:"selection"`
	}
	emitParams struct {
		Evidence []Emitted `json:"evidence"`
	}
	logParams struct {
		Level   string `json:"level"`
		Message string `json:"message"`
	}
)

func decode(method string, raw json.RawMessage, into any) error {
	if len(raw) == 0 {
		return rpc.Errorf(rpc.CodeInvalidParams, "%s: no params", method)
	}
	if err := json.Unmarshal(raw, into); err != nil {
		return rpc.Errorf(rpc.CodeInvalidParams, "%s: params: %v", method, err)
	}
	return nil
}

// hostError turns a Host's error into the one sent to the plugin.
func hostError(method string, err error) error {
	var re *rpc.Error
	var er *EmitRefused
	switch {
	case err == nil:
		return nil
	case errors.As(err, &re):
		return err
	case errors.As(err, &er):
		return rpc.Errorf(rpc.CodeInvalidParams, "%s: refused, and nothing of this call was kept: %s", method, er.Why)
	case errors.Is(err, ErrNotAvailable):
		return rpc.Errorf(CodeNotAvailable, "%s is not available in this call", method)
	case errors.Is(err, ErrNoBuffer):
		return rpc.Errorf(CodeNoBuffer, "%s: no such buffer", method)
	}
	return rpc.Errorf(rpc.CodeInternal, "%s: %v", method, err)
}

// Handler is the rpc.Handler that answers a plugin of kind with h: it
// checks that the kind may call the method, checks the params, and holds
// what the Host returns to what was asked.
func Handler(kind Kind, h Host) rpc.Handler {
	if h == nil {
		h = NoHost{}
	}
	methods := HostMethods()
	return func(ctx context.Context, method string, raw json.RawMessage) (any, error) {
		i := slices.IndexFunc(methods, func(m HostMethod) bool { return m.Name == method })
		if i < 0 {
			return nil, rpc.Errorf(rpc.CodeMethodNotFound, "no host method %q", method)
		}
		if !slices.Contains(methods[i].Kinds, kind) {
			return nil, rpc.Errorf(CodeNotAvailable, "%s is not for %s plugins (it is for: %s)", method, kind, kindNames(methods[i].Kinds))
		}
		res, err := call(ctx, h, method, raw)
		return res, hostError(method, err)
	}
}

func call(ctx context.Context, h Host, method string, raw json.RawMessage) (any, error) {
	switch method {
	case "buffer.info":
		var p bufferParams
		if err := decode(method, raw, &p); err != nil {
			return nil, err
		}
		return h.BufferInfo(ctx, p.Buffer)
	case "buffer.read":
		var p readParams
		if err := decode(method, raw, &p); err != nil {
			return nil, err
		}
		switch {
		case p.Offset < 0:
			return nil, rpc.Errorf(rpc.CodeInvalidParams, "buffer.read: offset %d is before the buffer", p.Offset)
		case p.Length < 1 || p.Length > MaxRead:
			return nil, rpc.Errorf(rpc.CodeInvalidParams, "buffer.read: length %d: one read is 1 to %d bytes", p.Length, MaxRead)
		}
		data, err := h.ReadBuffer(ctx, p.Buffer, p.Offset, p.Length)
		if err != nil {
			return nil, err
		}
		if len(data) > p.Length {
			return nil, fmt.Errorf("the host read %d bytes where %d were asked for", len(data), p.Length)
		}
		if data == nil {
			data = []byte{}
		}
		return readResult{Data: data, EOF: len(data) < p.Length}, nil
	case "evidence.list":
		var p listParams
		if err := decode(method, raw, &p); err != nil {
			return nil, err
		}
		evs, err := h.Evidence(ctx, p.Buffer, p.Filter)
		if err != nil {
			return nil, err
		}
		if evs == nil {
			evs = []evidence.Evidence{}
		}
		return listResult{Evidence: evs}, nil
	case "selection.get":
		sel, err := h.Selection(ctx)
		if err != nil {
			return nil, err
		}
		return selectionResult{Selection: sel}, nil
	case "evidence.emit":
		var p emitParams
		if err := decode(method, raw, &p); err != nil {
			return nil, err
		}
		if len(p.Evidence) == 0 {
			return struct{}{}, nil
		}
		if len(p.Evidence) > MaxEmitBatch {
			return nil, rpc.Errorf(rpc.CodeInvalidParams, "evidence.emit: %d evidence in one call, and %d is the most", len(p.Evidence), MaxEmitBatch)
		}
		return struct{}{}, h.Emit(ctx, p.Evidence)
	case "host.log":
		var p logParams
		if err := decode(method, raw, &p); err != nil {
			return nil, err
		}
		h.Log(logLevel(p.Level), clip(p.Message, maxLog))
		return struct{}{}, nil
	}
	return nil, rpc.Errorf(rpc.CodeMethodNotFound, "no host method %q", method)
}

func logLevel(l string) string {
	switch l {
	case "debug", "info", "warn", "error":
		return l
	}
	return "info"
}

// clip cuts s to most bytes at a rune boundary and takes the control
// characters out, so a plugin's text cannot move the terminal's cursor.
func clip(s string, most int) string {
	limit := most
	if len(s) > most {
		limit = most - len("…")
	}
	var b strings.Builder
	for _, r := range s {
		if r < ' ' || r == 0x7f || r == 0x9b {
			r = ' '
		}
		if b.Len()+utf8.RuneLen(r) > limit {
			b.WriteString("…")
			break
		}
		b.WriteRune(r)
	}
	return b.String()
}

// Clip cuts a plugin's text to most bytes and takes the control
// characters out of it, for the packages that show what a plugin wrote.
func Clip(s string, most int) string { return clip(s, most) }
