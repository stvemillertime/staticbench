package plugin

import (
	"context"
	"encoding/json"
	"testing"
)

// FuzzHostCall: every host method a plugin can call,
// with whatever params it sends. A plugin is somebody's program: its
// requests end in a result or an error, never a panic, and a read is
// never more than MaxRead bytes.
func FuzzHostCall(f *testing.F) {
	for _, m := range HostMethods() {
		f.Add(m.Name, []byte(`{"buffer":"b","offset":0,"length":16}`))
	}
	f.Add("emit", []byte(`{"evidence":[{"key":"feature:plugin.x.a=1","spans":[{"offset":-1,"length":99999999999}]}]}`))
	f.Add("buffer.read", []byte(`{"buffer":"b","offset":9223372036854775807,"length":1048576}`))
	f.Fuzz(func(t *testing.T, method string, raw []byte) {
		h := &memHost{id: "b", data: make([]byte, 4096)}
		for _, kind := range []Kind{Engine, View, Transform} {
			res, err := Handler(kind, h)(context.Background(), method, json.RawMessage(raw))
			if err == nil && method == "buffer.read" {
				if b, err := json.Marshal(res); err == nil && len(b) > 2*MaxRead {
					t.Fatalf("buffer.read answered %d bytes", len(b))
				}
			}
		}
	})
}
