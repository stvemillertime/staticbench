// hidden-pe is a staticbench engine plugin. It looks for a Windows program
// that a file carries as text: the DOS stub's message ("This program cannot
// be run in DOS mode") as Base64, as hex digits, or reversed. Each way it is
// found is one evidence,
//
//	feature:plugin.hidden_pe.dos_stub=base64
//
// with a span for every place, so two droppers that hide their payload the
// same way share a key. (A payload under an XOR key is staticbench's own to
// find, in its carving view.)
//
// It was written from docs/PLUGINS.md and uses the standard library alone.
// The program never opens a file: it asks staticbench for the bytes.
package main

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"strconv"
	"strings"
)

const (
	version   = "0.1.0"
	readBytes = 1 << 20 // buffer.read gives at most 1 MiB
	maxPlaces = 256     // spans kept for one evidence (the host takes 4096)
	stub      = "This program cannot be run in DOS mode"
)

// needle is one spelling of the stub's message that is searched for.
type needle struct {
	how   string // the key's value
	label string // the span's label
	bytes []byte
}

func needles() []needle {
	var ns []needle
	// Base64 depends on where the message starts in its group of three
	// bytes. For each of the three, the characters that only the message
	// decides are searched for: not the first group when it is shared with
	// what comes before, and not the last, shared with what comes after.
	for pad := 0; pad < 3; pad++ {
		enc := base64.StdEncoding.EncodeToString(append(make([]byte, pad), stub...))
		enc = enc[:(pad+len(stub))/3*4]
		if pad > 0 {
			enc = enc[4:]
		}
		ns = append(ns, needle{"base64", "DOS stub message as Base64", []byte(enc)})
	}
	h := hex.EncodeToString([]byte(stub))
	ns = append(ns,
		needle{"hex", "DOS stub message as hex digits", []byte(h)},
		needle{"hex", "DOS stub message as hex digits", []byte(strings.ToUpper(h))})
	rev := []byte(stub)
	for i, j := 0, len(rev)-1; i < j; i, j = i+1, j-1 {
		rev[i], rev[j] = rev[j], rev[i]
	}
	return append(ns, needle{"reversed", "DOS stub message, last byte first", rev})
}

func main() {
	p := &peer{in: bufio.NewReaderSize(os.Stdin, 1<<16), out: bufio.NewWriter(os.Stdout)}
	ns := needles()
	for {
		m, err := p.request()
		if err != nil {
			return // standard input ended: staticbench is gone
		}
		switch m.Method {
		case "initialize":
			var in struct {
				Plugin struct {
					Name string `json:"name"`
					Kind string `json:"kind"`
				} `json:"plugin"`
			}
			_ = json.Unmarshal(m.Params, &in)
			p.answer(m, map[string]string{"api": "1", "name": in.Plugin.Name, "version": version, "kind": in.Plugin.Kind})
		case "shutdown":
			p.answer(m, struct{}{})
			return
		case "engine.analyze":
			var q struct {
				Buffer string `json:"buffer"`
				Size   int64  `json:"size"`
			}
			if err := json.Unmarshal(m.Params, &q); err != nil {
				p.fail(m, -32602, err.Error())
				continue
			}
			if err := analyze(p, ns, q.Buffer, q.Size); err != nil {
				p.fail(m, -32603, err.Error())
				continue
			}
			p.answer(m, struct{}{})
		default:
			p.fail(m, -32601, "no method "+m.Method)
		}
	}
}

type span struct {
	Offset int64  `json:"offset"`
	Length int64  `json:"length"`
	Label  string `json:"label"`
}

type evidence struct {
	Key   string            `json:"key"`
	Spans []span            `json:"spans"`
	Meta  map[string]string `json:"meta,omitempty"`
}

// analyze reads the buffer once and emits one evidence for each way the
// message was found. The emit's answer is waited for before engine.analyze
// is answered: evidence that arrives after it belongs to no analysis.
func analyze(p *peer, ns []needle, buffer string, size int64) error {
	longest := 0
	for _, n := range ns {
		longest = max(longest, len(n.bytes))
	}
	found := map[string][]span{}
	more := map[string]int{}
	var window []byte // the end of what was read before, and the new bytes
	var windowAt int64
	for off := int64(0); off < size; {
		var res struct {
			Data string `json:"data"`
			EOF  bool   `json:"eof"`
		}
		if err := p.call("buffer.read", map[string]any{"buffer": buffer, "offset": off, "length": readBytes}, &res); err != nil {
			return fmt.Errorf("reading at 0x%x: %w", off, err)
		}
		data, err := base64.StdEncoding.DecodeString(res.Data)
		if err != nil {
			return fmt.Errorf("reading at 0x%x: %w", off, err)
		}
		// A match that crosses two reads lies in the last longest-1 bytes
		// of the one and the start of the next; one wholly inside those
		// kept bytes was already found, so matches must end in the new.
		keep := min(len(window), longest-1)
		windowAt += int64(len(window) - keep)
		window = append(window[len(window)-keep:], data...)
		for _, n := range ns {
			for from := 0; ; {
				i := bytes.Index(window[from:], n.bytes)
				if i < 0 {
					break
				}
				at := from + i
				from = at + 1
				if at+len(n.bytes) <= keep {
					continue
				}
				if len(found[n.how]) >= maxPlaces {
					more[n.how]++
					continue
				}
				found[n.how] = append(found[n.how], span{windowAt + int64(at), int64(len(n.bytes)), n.label})
			}
		}
		off += int64(len(data))
		if res.EOF || len(data) == 0 {
			break
		}
	}
	var out []evidence
	for _, how := range []string{"base64", "hex", "reversed"} { // a fixed order: the same bytes, the same evidence
		if len(found[how]) == 0 {
			continue
		}
		ev := evidence{Key: "feature:plugin.hidden_pe.dos_stub=" + how, Spans: found[how]}
		if more[how] > 0 {
			ev.Meta = map[string]string{"more places": strconv.Itoa(more[how])}
		}
		out = append(out, ev)
	}
	if len(out) == 0 {
		return nil
	}
	var done struct{}
	return p.call("evidence.emit", map[string]any{"evidence": out}, &done)
}

// --- JSON-RPC 2.0, one message per line -------------------------------------

type message struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method,omitempty"`
	Params  json.RawMessage `json:"params,omitempty"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

// peer is staticbench at the other end of standard input and output. One
// goroutine uses it: staticbench gives an engine one buffer at a time, so a
// request is answered before the next is read, and a host call reads lines
// until its own answer comes.
type peer struct {
	in     *bufio.Reader
	out    *bufio.Writer
	calls  int
	queued []message // requests that arrived while a host call waited
}

func (p *peer) read() (message, error) {
	for {
		line, err := p.in.ReadBytes('\n')
		if len(bytes.TrimSpace(line)) > 0 {
			var m message
			if jerr := json.Unmarshal(line, &m); jerr != nil {
				return m, jerr
			}
			return m, nil
		}
		if err != nil {
			return message{}, err
		}
	}
}

func (p *peer) send(m any) {
	line, err := json.Marshal(m)
	if err != nil {
		fmt.Fprintln(os.Stderr, "hidden-pe:", err)
		return
	}
	_, _ = p.out.Write(append(line, '\n'))
	_ = p.out.Flush()
}

// request is the next thing staticbench asks.
func (p *peer) request() (message, error) {
	if len(p.queued) > 0 {
		m := p.queued[0]
		p.queued = p.queued[1:]
		return m, nil
	}
	for {
		m, err := p.read()
		if err != nil {
			return m, err
		}
		if m.Method != "" {
			return m, nil
		}
	}
}

func (p *peer) answer(req message, result any) {
	if req.ID == nil {
		return // a notification wants no answer
	}
	p.send(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": result})
}

func (p *peer) fail(req message, code int, text string) {
	if req.ID == nil {
		return
	}
	p.send(map[string]any{"jsonrpc": "2.0", "id": req.ID, "error": rpcError{Code: code, Message: text}})
}

// call asks staticbench a host method and waits for its answer.
func (p *peer) call(method string, params, result any) error {
	p.calls++
	id := "h" + strconv.Itoa(p.calls)
	p.send(map[string]any{"jsonrpc": "2.0", "id": id, "method": method, "params": params})
	want := strconv.Quote(id)
	for {
		m, err := p.read()
		if err != nil {
			return err
		}
		if m.Method != "" {
			p.queued = append(p.queued, m)
			continue
		}
		if string(m.ID) != want {
			continue
		}
		if m.Error != nil {
			return fmt.Errorf("%s: %s", method, m.Error.Message)
		}
		return json.Unmarshal(m.Result, result)
	}
}
