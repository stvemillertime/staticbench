package agentcli

import (
	"bytes"
	"testing"
)

// FuzzReaders: the event streams of claude, codex
// and antigravity. The CLI is the analyst's, but what it streams is a model's
// words about a sample's text. Any lines read, then result, end in an
// answer or an error, and never a panic.
func FuzzReaders(f *testing.F) {
	f.Add([]byte(`{"type":"system","subtype":"init","tools":["StructuredOutput"]}` + "\n" +
		`{"type":"assistant","message":{"content":[{"type":"text","text":"hi"}]}}` + "\n" +
		`{"type":"result","subtype":"success","result":"hi","structured_output":{"a":1}}`))
	f.Add([]byte(`{"type":"item.completed","item":{"type":"agent_message","text":"x"}}` + "\n" + `{"type":"turn.completed","usage":{"input_tokens":1}}`))
	f.Add([]byte(`{"event":"init","init":{"tools":["run_command"]}}` + "\n" + `{"event":"step_update","step_update":{"state":"ACTIVE","step_type":"agent_response","text_delta":"x"}}` + "\n" +
		`{"event":"result","result":{"status":"SUCCESS","response":"x\n","usage":{"input_tokens":1}}}`))
	f.Add([]byte(`{"event":"step_update","step_update":{"step_type":"tool","tool_name":"search_web"}}` + "\n" + `{"event":"result","result":{"status":"ERROR","finished_reason":"print_timeout"}}`))
	f.Add([]byte(`{"type":"stream_event","event":{"type":"content_block_delta","delta":{"type":"text_delta","text":"\u009b"}}}`))
	f.Fuzz(func(t *testing.T, stream []byte) {
		for _, rd := range []reader{&claudeReader{delta: func(string) {}}, &codexReader{delta: func(string) {}}, &antigravityReader{delta: func(string) {}}} {
			for l := range bytes.SplitSeq(stream, []byte("\n")) {
				if l = bytes.TrimSpace(l); len(l) > 0 && l[0] == '{' {
					if rd.line(l) != nil {
						break
					}
				}
			}
			resp, done, err := rd.result()
			if done && err == nil && resp == nil {
				t.Fatal("done with neither an answer nor an error")
			}
		}
	})
}
