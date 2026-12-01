// Command fakeplugin is the plugin that tests run (internal/plugin/
// plugintest installs it). It speaks the plugin protocol with its own
// few lines of JSON-RPC, not internal/rpc, so the host is tested against
// a second implementation. It never opens a sample.
//
// How it behaves is the word in the file "mode" beside it (its working
// directory is its plugin folder); no file is "ok". A mode ending in
// "-call" shakes hands first and misbehaves on the next call.
//
//	ok        answers; "echo" returns its params, "read" asks the host for
//	          bytes (buffer.read) and returns them, "log" calls host.log,
//	          "ask" calls the host method named in its params,
//	          "transform.apply" is a transform (see apply),
//	          "engine.analyze" is an engine (see analyze), and
//	          "view.render" and "view.event" are a view (see render)
//	hang      never answers
//	crash     writes a line on standard error and exits with status 3
//	big       writes one message over any limit
//	garbage   prints a line of text on standard output
//	cut       writes half a message and exits
//	hog       allocates memory until it is stopped
//	child     starts a "sleep 600", writes its pid to the file "child",
//	          then never answers
//	stubborn  answers, but ignores shutdown and the end of its input
//	api2, othername, otherkind, refuse   answer initialize wrongly
package main

import (
	"bufio"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"time"
)

type msg struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method,omitempty"`
	Params  json.RawMessage `json:"params,omitempty"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   *rpcErr         `json:"error,omitempty"`
}

type rpcErr struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

var (
	out     = bufio.NewWriter(os.Stdout)
	outMu   sync.Mutex
	waitMu  sync.Mutex
	waiting = map[string]chan msg{}
	nextID  int
)

func write(v any) {
	b, _ := json.Marshal(v)
	outMu.Lock()
	_, _ = out.Write(append(b, '\n'))
	_ = out.Flush()
	outMu.Unlock()
}

func answer(id json.RawMessage, result any) {
	raw, _ := json.Marshal(result)
	write(msg{JSONRPC: "2.0", ID: id, Result: raw})
}

func refuse(id json.RawMessage, code int, text string) {
	write(msg{JSONRPC: "2.0", ID: id, Error: &rpcErr{code, text}})
}

// host calls a host method and waits for the answer.
func host(method string, params any) msg {
	waitMu.Lock()
	nextID++
	id := "p" + strconv.Itoa(nextID)
	ch := make(chan msg, 1)
	waiting[`"`+id+`"`] = ch
	waitMu.Unlock()
	raw, _ := json.Marshal(params)
	write(map[string]any{"jsonrpc": "2.0", "id": id, "method": method, "params": json.RawMessage(raw)})
	return <-ch
}

// hoard is what the hog mode holds on to.
var hoard [][]byte

// forever waits without ending (a bare select would be a deadlock the
// runtime exits on).
func forever() {
	for {
		time.Sleep(time.Hour)
	}
}

func misbehave(mode string) {
	switch mode {
	case "hang":
		forever()
	case "crash":
		fmt.Fprintln(os.Stderr, "fakeplugin: starting")
		fmt.Fprintln(os.Stderr, "fakeplugin: cannot find my license file")
		os.Exit(3)
	case "big":
		chunk := []byte(strings.Repeat("A", 64<<10))
		_, _ = os.Stdout.WriteString(`{"jsonrpc":"2.0","id":1,"result":"`)
		for {
			if _, err := os.Stdout.Write(chunk); err != nil {
				os.Exit(0)
			}
		}
	case "garbage":
		fmt.Println("fakeplugin v1 starting up, please wait...")
		forever()
	case "cut":
		_, _ = os.Stdout.WriteString(`{"jsonrpc":"2.0","id":1,"resu`)
		os.Exit(0)
	case "hog":
		for {
			b := make([]byte, 8<<20)
			for i := range b {
				b[i] = byte(i)
			}
			hoard = append(hoard, b)
			time.Sleep(5 * time.Millisecond)
		}
	case "child":
		c := exec.Command("sleep", "600")
		if err := c.Start(); err != nil {
			fmt.Fprintln(os.Stderr, "fakeplugin: sleep:", err)
			os.Exit(4)
		}
		_ = os.WriteFile("child", []byte(strconv.Itoa(c.Process.Pid)), 0o600)
		forever()
	}
}

func main() {
	mode := "ok"
	if b, err := os.ReadFile("mode"); err == nil {
		mode = strings.TrimSpace(string(b))
	}
	base, onCall := strings.CutSuffix(mode, "-call")
	if !onCall {
		switch base {
		case "hang", "crash", "big", "garbage", "cut", "hog", "child":
			if base != "hang" && base != "child" {
				// Read the handshake first, so the fault lands in it.
				_, _ = bufio.NewReader(os.Stdin).ReadBytes('\n')
			}
			misbehave(base)
		}
	}

	in := bufio.NewReaderSize(os.Stdin, 1<<20)
	for {
		line, err := in.ReadBytes('\n')
		if err != nil {
			if base == "stubborn" {
				forever()
			}
			return
		}
		var m msg
		if json.Unmarshal(line, &m) != nil {
			continue
		}
		if m.Method == "" { // an answer to a host call
			waitMu.Lock()
			ch := waiting[string(m.ID)]
			delete(waiting, string(m.ID))
			waitMu.Unlock()
			if ch != nil {
				ch <- m
			}
			continue
		}
		go handle(m, base, onCall)
	}
}

func handle(m msg, base string, onCall bool) {
	switch m.Method {
	case "initialize":
		var p struct {
			Plugin struct{ Name, Kind string }
		}
		_ = json.Unmarshal(m.Params, &p)
		self = p.Plugin.Name
		hello := map[string]string{"api": "1", "name": p.Plugin.Name, "version": "9.9.9", "kind": p.Plugin.Kind}
		switch base {
		case "api2":
			hello["api"] = "2"
		case "othername":
			hello["name"] = "somebody-else"
		case "otherkind":
			hello["kind"] = "exporter"
		case "refuse":
			refuse(m.ID, -32000, "no license")
			return
		}
		fmt.Fprintln(os.Stderr, "fakeplugin: hello from", os.Getenv("STATICBENCH_PLUGIN"), "secret:", os.Getenv("FAKEPLUGIN_SECRET"))
		answer(m.ID, hello)
		return
	case "shutdown":
		if base == "stubborn" {
			return
		}
		answer(m.ID, struct{}{})
		os.Exit(0)
	}
	if onCall {
		misbehave(base)
	}
	switch m.Method {
	case "echo":
		answer(m.ID, m.Params)
	case "sleep":
		var ms int
		_ = json.Unmarshal(m.Params, &ms)
		time.Sleep(time.Duration(ms) * time.Millisecond)
		answer(m.ID, ms)
	case "ask":
		var p struct {
			Method string          `json:"method"`
			Params json.RawMessage `json:"params"`
		}
		_ = json.Unmarshal(m.Params, &p)
		r := host(p.Method, p.Params)
		if r.Error != nil {
			refuse(m.ID, r.Error.Code, r.Error.Message)
			return
		}
		answer(m.ID, r.Result)
	case "transform.apply":
		apply(m)
	case "engine.analyze":
		analyze(m)
	case "view.render":
		render(m)
	case "view.event":
		event(m)
	case "fail":
		refuse(m.ID, -32602, "I do not like these params")
	default:
		refuse(m.ID, -32601, "no method "+m.Method)
	}
}

// apply is the fake's transform: every byte XORed with params.key. The
// string params.op makes it do something else: "fail" refuses, "nodata"
// answers without data, "grow" answers with more than a transform may,
// "log" writes the params it was given to the host's log first, and
// "pid" answers with its process ID.
func apply(m msg) {
	var p struct {
		Data   []byte `json:"data"`
		Params struct {
			Key  uint8  `json:"key"`
			Op   string `json:"op"`
			Salt []byte `json:"salt"`
		} `json:"params"`
	}
	if err := json.Unmarshal(m.Params, &p); err != nil {
		refuse(m.ID, -32602, err.Error())
		return
	}
	switch p.Params.Op {
	case "fail":
		refuse(m.ID, -32000, "these bytes are not in my format")
		return
	case "badparam":
		refuse(m.ID, -32602, "key cannot be that")
		return
	case "nodata":
		answer(m.ID, struct{}{})
		return
	case "grow":
		answer(m.ID, map[string][]byte{"data": make([]byte, 9<<20)})
		return
	case "pid":
		answer(m.ID, map[string][]byte{"data": []byte(strconv.Itoa(os.Getpid()))})
		return
	case "log":
		var raw struct {
			Params json.RawMessage `json:"params"`
		}
		_ = json.Unmarshal(m.Params, &raw)
		host("host.log", map[string]string{"level": "info", "message": string(raw.Params)})
	}
	out := make([]byte, 0, len(p.Data)+len(p.Params.Salt))
	for _, b := range p.Data {
		out = append(out, b^p.Params.Key)
	}
	answer(m.ID, map[string][]byte{"data": append(out, p.Params.Salt...)})
}

// self is the plugin's name, as the handshake gave it.
var self string

// analyze is the fake's engine. It reads the buffer's first four bytes
// and its last four through the host and emits, in its own namespace,
// "magic" (the first four, in hex, with their span), "size" (the size in
// KiB, file-level) and "tail" (the last four, with a child that has the
// span). The word in the file "engine" beside it makes it do something
// else:
//
//	outside      emits a key that is another engine's
//	badspan      emits a span past the end of the buffer
//	otherbuffer  emits a span in a buffer that is not the one analyzed
//	notfeature   emits a string key
//	mixed        emits one good batch, then a refused one
//	unsupported  answers that it does not cover the buffer
//	refuse       answers with an error
//	late         answers, and only then emits
//	peek         asks for a buffer it was not given
//	slow         waits 300 ms before it answers
func analyze(m msg) {
	var p struct {
		Buffer string `json:"buffer"`
		Size   int64  `json:"size"`
		Format string `json:"format"`
	}
	if err := json.Unmarshal(m.Params, &p); err != nil {
		refuse(m.ID, -32602, err.Error())
		return
	}
	op := ""
	if b, err := os.ReadFile("engine"); err == nil {
		op = strings.TrimSpace(string(b))
	}
	ns := "feature:plugin." + strings.ReplaceAll(self, "-", "_") + "."
	read := func(buffer string, off int64, n int) ([]byte, *rpcErr) {
		r := host("buffer.read", map[string]any{"buffer": buffer, "offset": off, "length": n})
		if r.Error != nil {
			return nil, r.Error
		}
		var res struct {
			Data []byte `json:"data"`
		}
		_ = json.Unmarshal(r.Result, &res)
		return res.Data, nil
	}
	type span = map[string]any
	type ev = map[string]any
	emit := func(evs ...ev) *rpcErr {
		return host("evidence.emit", map[string]any{"evidence": evs}).Error
	}
	fail := func(e *rpcErr) bool {
		if e != nil {
			refuse(m.ID, e.Code, e.Message)
		}
		return e != nil
	}
	switch op {
	case "unsupported":
		answer(m.ID, map[string]string{"unsupported": "it is not a format I read"})
		return
	case "refuse":
		refuse(m.ID, -32000, "my license ran out")
		return
	case "peek":
		_, e := read(strings.Repeat("0", 64), 0, 4)
		if !fail(e) {
			answer(m.ID, struct{}{})
		}
		return
	case "outside":
		_ = emit(ev{"key": "feature:pe.imphash=00000000000000000000000000000000"})
		answer(m.ID, struct{}{})
		return
	case "notfeature":
		_ = emit(ev{"key": "string:" + strings.Repeat("0", 40)})
		answer(m.ID, struct{}{})
		return
	case "badspan":
		_ = emit(ev{"key": ns + "magic=x", "spans": []span{{"offset": p.Size - 1, "length": 2}}})
		answer(m.ID, struct{}{})
		return
	case "otherbuffer":
		_ = emit(ev{"key": ns + "magic=x", "spans": []span{{"buffer": strings.Repeat("0", 64), "offset": 0, "length": 1}}})
		answer(m.ID, struct{}{})
		return
	case "late":
		answer(m.ID, struct{}{})
		time.Sleep(50 * time.Millisecond)
		_ = emit(ev{"key": ns + "late=1"})
		return
	case "slow":
		time.Sleep(300 * time.Millisecond)
	}
	info := host("buffer.info", map[string]string{"buffer": p.Buffer})
	if fail(info.Error) {
		return
	}
	head, e := read(p.Buffer, 0, 4)
	if fail(e) {
		return
	}
	evs := []ev{
		{"key": ns + "magic=" + hex.EncodeToString(head), "spans": []span{{"buffer": p.Buffer, "offset": 0, "length": len(head), "label": "magic"}},
			"meta": map[string]string{"format": p.Format}},
		{"key": ns + "size=" + strconv.FormatInt(p.Size>>10, 10), "value": strconv.FormatInt(p.Size>>10, 10) + " KiB", "kind": "feature", "source": "plugin." + self},
	}
	if p.Size >= 8 {
		tail, e := read(p.Buffer, p.Size-4, 4)
		if fail(e) {
			return
		}
		evs = append(evs, ev{"key": ns + "tail=" + hex.EncodeToString(tail),
			"children": []ev{{"value": "the last four bytes", "spans": []span{{"offset": p.Size - 4, "length": 4}}}}})
	}
	if len(head) == 0 {
		evs = evs[1:]
	}
	if fail(emit(evs[:1]...)) || fail(emit(evs[1:]...)) {
		return
	}
	if op == "mixed" {
		_ = emit(ev{"key": ns + "ok=1"}, ev{"key": "feature:pe.is_dll=1"})
		_ = emit(ev{"key": "nonsense"})
	}
	answer(m.ID, struct{}{})
}

// The fake's view. render draws, for the buffer it is asked about:
//
//	row 0  "OFFSET  BYTES" and how often the region "more" was activated
//	row 1  the selection it was told, and how much evidence the host lists
//	row 2  [select] [open] [more] [jump32]: a region each, the
//	       first two with an action (select 4+8, open-buffer
//	       of the sha256 in the file "open", or of this buffer), the
//	       last two with an id, which view.event answers
//	rows   "0x0000  4d5a9000", one for every 16 bytes up to the number in
//	       the file "rows" (8 without it); the offset jumps there
//
// The word in the file "view" beside it makes it do something else:
//
//	badrole    draws a cell in a role there is not
//	badregion  draws a region outside the grid
//	badaction  answers an event with a jump past the end of the buffer
//	refuse     answers with an error
//	peek       reads a buffer that is not open
//
// and the number in the file "slow" is the milliseconds it waits before
// it answers a render or an event.
var (
	viewMu sync.Mutex
	clicks = map[string]int{}
)

type viewParams struct {
	Buffer    string `json:"buffer"`
	Size      int64  `json:"size"`
	Width     int    `json:"width"`
	Height    int    `json:"height"`
	Selection *struct {
		Offset int64 `json:"offset"`
		Length int64 `json:"length"`
	} `json:"selection"`
	Event *struct {
		Type   string `json:"type"`
		Region string `json:"region"`
		Row    int    `json:"row"`
	} `json:"event"`
}

func word(file string) string {
	b, _ := os.ReadFile(file)
	return strings.TrimSpace(string(b))
}

func slow() {
	if ms, err := strconv.Atoi(word("slow")); err == nil {
		time.Sleep(time.Duration(ms) * time.Millisecond)
	}
}

func render(m msg) {
	var p viewParams
	if err := json.Unmarshal(m.Params, &p); err != nil {
		refuse(m.ID, -32602, err.Error())
		return
	}
	slow()
	type cell = map[string]string
	type region = map[string]any
	op := word("view")
	switch op {
	case "refuse":
		refuse(m.ID, -32000, "I have nothing to draw for this file")
		return
	case "badrole":
		answer(m.ID, map[string]any{"rows": [][]cell{{{"text": "x", "role": "blue"}}}})
		return
	case "badregion":
		answer(m.ID, map[string]any{"rows": [][]cell{{{"text": "x"}}}, "regions": []region{{"row": 3, "col": 0, "width": 1, "id": "a"}}})
		return
	case "peek":
		if r := host("buffer.read", map[string]any{"buffer": strings.Repeat("0", 64), "offset": 0, "length": 4}); r.Error != nil {
			refuse(m.ID, r.Error.Code, r.Error.Message)
			return
		}
	}
	viewMu.Lock()
	n := clicks[p.Buffer]
	viewMu.Unlock()
	sel := "sel none"
	if p.Selection != nil {
		sel = fmt.Sprintf("sel 0x%x+%d", p.Selection.Offset, p.Selection.Length)
	}
	if r := host("selection.get", nil); r.Error == nil && string(r.Result) != `{"selection":null}` {
		sel += " (asked)"
	}
	evs := "ev n/a"
	if r := host("evidence.list", map[string]string{"buffer": p.Buffer, "filter": word("filter")}); r.Error == nil {
		var res struct {
			Evidence []json.RawMessage `json:"evidence"`
		}
		_ = json.Unmarshal(r.Result, &res)
		evs = fmt.Sprintf("ev %d", len(res.Evidence))
	} else if r.Error.Code != -32001 {
		evs = "ev " + r.Error.Message
	}
	rows := [][]cell{
		{{"text": "OFFSET", "role": "title"}, {"text": "  BYTES", "role": "title"}, {"text": fmt.Sprintf("  clicks %d", n), "role": "dim"}, {"text": fmt.Sprintf("  %dx%d", p.Width, p.Height), "role": "dim"}},
		{{"text": sel, "role": "dim"}, {"text": "  " + evs, "role": "dim"}},
	}
	open := word("open")
	if open == "" {
		open = p.Buffer
	}
	var regions []region
	var buttons []cell
	col := 0
	for _, b := range []struct {
		label string
		reg   region
	}{
		{"[select]", region{"action": map[string]any{"type": "select", "offset": 4, "length": 8}}},
		{"[open]", region{"action": map[string]any{"type": "open-buffer", "buffer": open}}},
		{"[more]", region{"id": "more"}},
		{"[jump32]", region{"id": "jump32"}},
	} {
		buttons = append(buttons, cell{"text": b.label, "role": "button"}, cell{"text": " "})
		b.reg["row"], b.reg["col"], b.reg["width"] = 2, col, len(b.label)
		regions = append(regions, b.reg)
		col += len(b.label) + 1
	}
	rows = append(rows, buttons)
	count := 8
	if c, err := strconv.Atoi(word("rows")); err == nil {
		count = c
	}
	for i := range count {
		off := int64(i) * 16
		if off >= p.Size {
			break
		}
		text := ""
		if i < 8 { // the first rows read their bytes; a long grid is not that many host calls
			r := host("buffer.read", map[string]any{"buffer": p.Buffer, "offset": off, "length": 4})
			if r.Error != nil {
				refuse(m.ID, r.Error.Code, r.Error.Message)
				return
			}
			var res struct {
				Data []byte `json:"data"`
			}
			_ = json.Unmarshal(r.Result, &res)
			text = hex.EncodeToString(res.Data)
		}
		rows = append(rows, []cell{{"text": fmt.Sprintf("0x%04x", off), "role": "button"}, {"text": "  " + text, "role": "string"}})
		regions = append(regions, region{"row": len(rows) - 1, "col": 0, "width": 6, "action": map[string]any{"type": "jump", "offset": off, "length": min(int64(4), p.Size-off)}})
	}
	answer(m.ID, map[string]any{"rows": rows, "regions": regions})
}

func event(m msg) {
	var p viewParams
	if err := json.Unmarshal(m.Params, &p); err != nil || p.Event == nil {
		refuse(m.ID, -32602, "no event")
		return
	}
	slow()
	switch {
	case word("view") == "badaction":
		answer(m.ID, map[string]any{"action": map[string]any{"type": "jump", "offset": p.Size}})
	case p.Event.Region == "more":
		viewMu.Lock()
		clicks[p.Buffer]++
		viewMu.Unlock()
		answer(m.ID, struct{}{})
	case p.Event.Region == "jump32":
		answer(m.ID, map[string]any{"action": map[string]any{"type": "jump", "offset": 32, "length": 4}, "same": true})
	default:
		refuse(m.ID, -32602, "no region "+p.Event.Region)
	}
}
