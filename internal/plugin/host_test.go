package plugin

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"staticbench/internal/rpc"
)

// memHost is a Host over one buffer in memory.
type memHost struct {
	NoHost
	id      string
	data    []byte
	emitted []Emitted
	logs    []string
	over    bool // ReadBuffer returns more than it was asked for
}

func (h *memHost) BufferInfo(_ context.Context, id string) (BufferInfo, error) {
	if id != h.id {
		return BufferInfo{}, ErrNoBuffer
	}
	return BufferInfo{ID: id, Size: int64(len(h.data)), Format: "pe", Arch: "x64"}, nil
}

func (h *memHost) ReadBuffer(_ context.Context, id string, off int64, n int) ([]byte, error) {
	if id != h.id {
		return nil, ErrNoBuffer
	}
	if h.over {
		return make([]byte, n+1), nil
	}
	if off >= int64(len(h.data)) {
		return nil, nil
	}
	return h.data[off:min(off+int64(n), int64(len(h.data)))], nil
}

func (h *memHost) Emit(_ context.Context, b []Emitted) error {
	h.emitted = append(h.emitted, b...)
	return nil
}

func (h *memHost) Log(level, msg string) { h.logs = append(h.logs, level+": "+msg) }

// TestHostMethods: each kind has its methods and is refused the others;
// params are checked before the host sees them; a read is clamped to
// what was asked; errors have their codes.
func TestHostMethods(t *testing.T) {
	h := &memHost{id: "abc", data: []byte("MZ\x90\x00 this is the buffer")}
	ctx := context.Background()
	ask := func(kind Kind, method, params string) (string, *rpc.Error) {
		t.Helper()
		res, err := Handler(kind, h)(ctx, method, json.RawMessage(params))
		if err != nil {
			var re *rpc.Error
			if !errors.As(err, &re) {
				t.Fatalf("%s: the error is not an rpc.Error: %v", method, err)
			}
			return "", re
		}
		b, merr := json.Marshal(res)
		if merr != nil {
			t.Fatal(merr)
		}
		return string(b), nil
	}
	for _, tc := range []struct {
		kind           Kind
		method, params string
		want           string
		code           int
	}{
		{Engine, "buffer.info", `{"buffer":"abc"}`, `{"id":"abc","size":23,"format":"pe","arch":"x64"}`, 0},
		{View, "buffer.info", `{"buffer":"zzz"}`, "no such buffer", CodeNoBuffer},
		{Transform, "buffer.info", `{"buffer":"abc"}`, "buffer.info is not for transform plugins (it is for: view, engine)", CodeNotAvailable},
		{Engine, "buffer.read", `{"buffer":"abc","offset":0,"length":2}`, `{"data":"TVo=","eof":false}`, 0},
		{Engine, "buffer.read", `{"buffer":"abc","offset":20,"length":100}`, `{"data":"ZmVy","eof":true}`, 0},
		{Engine, "buffer.read", `{"buffer":"abc","offset":999,"length":1}`, `{"data":"","eof":true}`, 0},
		{Engine, "buffer.read", `{"buffer":"abc","offset":-1,"length":1}`, "offset -1 is before the buffer", rpc.CodeInvalidParams},
		{Engine, "buffer.read", `{"buffer":"abc","offset":0,"length":0}`, "one read is 1 to 1048576 bytes", rpc.CodeInvalidParams},
		{Engine, "buffer.read", `{"buffer":"abc","offset":0,"length":1048577}`, "one read is 1 to 1048576 bytes", rpc.CodeInvalidParams},
		{Engine, "buffer.read", `{"buffer":"abc","offset":"0"}`, "buffer.read: params", rpc.CodeInvalidParams},
		{Engine, "buffer.read", ``, "buffer.read: no params", rpc.CodeInvalidParams},
		{Engine, "evidence.emit", `{"evidence":[{"key":"feature:plugin.x.a=1","kind":"feature","source":"plugin.x","value":"1"}]}`, `{}`, 0},
		{View, "evidence.emit", `{"evidence":[]}`, "evidence.emit is not for view plugins", CodeNotAvailable},
		{View, "evidence.list", `{"buffer":"abc"}`, "evidence.list is not available in this call", CodeNotAvailable},
		{View, "selection.get", ``, "selection.get is not available in this call", CodeNotAvailable},
		{Engine, "selection.get", ``, "selection.get is not for engine plugins", CodeNotAvailable},
		{Transform, "host.log", `{"level":"warn","message":"key \u001b[2J found"}`, `{}`, 0},
		{Transform, "host.log", `{"level":"shout","message":"x"}`, `{}`, 0},
		{View, "fs.open", `{"path":"/etc/passwd"}`, `no host method "fs.open"`, rpc.CodeMethodNotFound},
	} {
		got, re := ask(tc.kind, tc.method, tc.params)
		switch {
		case tc.code == 0 && (re != nil || got != tc.want):
			t.Errorf("%s %s %s: %s %v, want %s", tc.kind, tc.method, tc.params, got, re, tc.want)
		case tc.code != 0 && (re == nil || re.Code != tc.code || !strings.Contains(re.Message, tc.want)):
			t.Errorf("%s %s %s: %s %v, want code %d %q", tc.kind, tc.method, tc.params, got, re, tc.code, tc.want)
		}
	}
	if len(h.emitted) != 1 || h.emitted[0].Key != "feature:plugin.x.a=1" {
		t.Errorf("emitted %+v", h.emitted)
	}
	if strings.Join(h.logs, "|") != "warn: key  [2J found|info: x" {
		t.Errorf("logged %q", h.logs)
	}
	h.over = true
	if _, re := ask(Engine, "buffer.read", `{"buffer":"abc","offset":0,"length":4}`); re == nil || re.Code != rpc.CodeInternal {
		t.Errorf("a host that reads too much: %v", re)
	}
	long := strings.Repeat("é", maxLog)
	if got := clip(long, maxLog); len(got) > maxLog || !strings.HasSuffix(got, "…") {
		t.Errorf("clip left %d bytes", len(got))
	}
}
