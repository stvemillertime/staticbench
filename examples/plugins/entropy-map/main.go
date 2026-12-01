// entropy-map is a staticbench view plugin: a tab called Entropy that lists
// the file's blocks with their Shannon entropy. An offset jumps to the block
// in the Hex view, the bar selects it, and [finer] and [coarser] change the
// block size.
//
// It was written from docs/PLUGINS.md and uses the standard library alone.
// The program never opens a file: it asks staticbench for the bytes.
package main

import (
	"bufio"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"strconv"
	"strings"
)

const (
	version   = "0.1.0"
	readBytes = 1 << 20 // buffer.read gives at most 1 MiB
	minBlock  = 256
	startRows = 2000 // the block size a file starts with gives at most this many rows
	maxRows   = 4096 // [finer] stops here: a grid has at most 5000 rows
	highH     = 7.2
)

func main() {
	p := &peer{in: bufio.NewReaderSize(os.Stdin, 1<<16), out: bufio.NewWriter(os.Stdout)}
	v := &view{peer: p, files: map[string]*file{}}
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
		case "view.render":
			var q renderParams
			if err := json.Unmarshal(m.Params, &q); err != nil {
				p.fail(m, -32602, err.Error())
				continue
			}
			g, err := v.render(q)
			if err != nil {
				p.fail(m, -32603, err.Error())
				continue
			}
			p.answer(m, g)
		case "view.event":
			var q renderParams
			if err := json.Unmarshal(m.Params, &q); err != nil {
				p.fail(m, -32602, err.Error())
				continue
			}
			p.answer(m, v.event(q))
		default:
			p.fail(m, -32601, "no method "+m.Method)
		}
	}
}

// --- the view ---------------------------------------------------------------

type renderParams struct {
	Buffer    string `json:"buffer"`
	Size      int64  `json:"size"`
	Width     int    `json:"width"`
	Selection *struct {
		Offset int64 `json:"offset"`
		Length int64 `json:"length"`
	} `json:"selection"`
	Event *struct {
		Type   string `json:"type"`
		Region string `json:"region"`
	} `json:"event"`
}

type cell struct {
	Text string `json:"text"`
	Role string `json:"role,omitempty"`
}

type action struct {
	Type   string `json:"type"`
	Offset int64  `json:"offset"`
	Length int64  `json:"length,omitempty"`
}

type region struct {
	Row    int     `json:"row"`
	Col    int     `json:"col"`
	Width  int     `json:"width"`
	Action *action `json:"action,omitempty"`
	ID     string  `json:"id,omitempty"`
}

type grid struct {
	Rows    [][]cell `json:"rows"`
	Regions []region `json:"regions"`
}

// block is one row: what was counted in one block of the file.
type block struct {
	offset, length int64
	h              float64
	printable      int64
}

// file is what the view remembers of one buffer. There is one program for
// every sample tab, so it is kept by the buffer's ID.
type file struct {
	size   int64
	block  int64 // bytes per row
	blocks []block
	whole  float64 // the entropy of the whole file
}

type view struct {
	peer  *peer
	files map[string]*file
}

// startBlock is the block size a file of size bytes is first shown with: 4096,
// or the next power of two that keeps the list under startRows.
func startBlock(size int64) int64 {
	b := int64(4096)
	for size/b > startRows {
		b *= 2
	}
	return b
}

func (v *view) file(q renderParams) *file {
	f := v.files[q.Buffer]
	if f == nil {
		f = &file{size: q.Size, block: startBlock(q.Size)}
		v.files[q.Buffer] = f
	}
	return f
}

// event answers a click or Enter on [finer] or [coarser]. The rows are asked
// for again after the answer, unless it says they are the same.
func (v *view) event(q renderParams) map[string]any {
	same := map[string]any{"same": true}
	if q.Event == nil || q.Event.Type != "activate" {
		return same
	}
	f := v.file(q)
	next := f.block
	switch q.Event.Region {
	case "finer":
		next /= 2
	case "coarser":
		next *= 2
	}
	if next < minBlock || next == f.block || (next < f.block && f.size/next > maxRows) || (next > f.block && f.block >= f.size) {
		return same
	}
	f.block, f.blocks = next, nil
	return map[string]any{}
}

func (v *view) render(q renderParams) (*grid, error) {
	if q.Size == 0 {
		return &grid{Rows: [][]cell{{{Text: "The file is empty.", Role: "dim"}}}, Regions: []region{}}, nil
	}
	f := v.file(q)
	if f.blocks == nil {
		if err := v.read(q.Buffer, f); err != nil {
			return nil, err
		}
	}
	// The columns: a mark, the offset, the entropy, the bar and the guess.
	bar := q.Width - 2 - 10 - 2 - 4 - 2 - 2 - len("one value")
	bar = max(8, min(bar, 64))
	const (
		offCol = 2
		barCol = offCol + 10 + 2 + 4 + 2
	)
	g := &grid{Regions: []region{}}
	g.Rows = append(g.Rows, []cell{
		{Text: "[finer]", Role: "button"}, {Text: "  "},
		{Text: "[coarser]", Role: "button"}, {Text: "  "},
		{Text: "block", Role: "dim"},
		{Text: fmt.Sprintf(" %d bytes · %d blocks · ", f.block, len(f.blocks)), Role: "dim"},
		{Text: "file H", Role: "dim"},
		{Text: fmt.Sprintf(" %.2f", f.whole), Role: level(f.whole)},
	})
	g.Regions = append(g.Regions,
		region{Row: 0, Col: 0, Width: 7, ID: "finer"},
		region{Row: 0, Col: 9, Width: 9, ID: "coarser"})
	g.Rows = append(g.Rows, []cell{
		{Text: "  "}, {Text: "OFFSET", Role: "title"}, {Text: "         "},
		{Text: "H", Role: "title"}, {Text: "  "},
		{Text: "MAP", Role: "title"}, {Text: strings.Repeat(" ", bar-3+2)},
		{Text: "WHAT", Role: "title"},
	})
	sel := int64(-1)
	if q.Selection != nil {
		sel = q.Selection.Offset
	}
	for _, b := range f.blocks {
		row := len(g.Rows)
		mark := cell{Text: "  "}
		if sel >= b.offset && sel < b.offset+b.length {
			mark = cell{Text: "▶ ", Role: "mark"}
		}
		filled := int(math.Round(b.h / 8 * float64(bar)))
		what, whatRole := guess(b)
		cells := []cell{
			mark,
			{Text: fmt.Sprintf("0x%08x", b.offset), Role: "button"},
			{Text: fmt.Sprintf("  %4.2f  ", b.h), Role: level(b.h)},
			{Text: strings.Repeat("█", filled), Role: level(b.h)},
			{Text: strings.Repeat("·", bar-filled), Role: "dim"},
		}
		g.Regions = append(g.Regions,
			region{Row: row, Col: offCol, Width: 10, Action: &action{Type: "jump", Offset: b.offset, Length: b.length}},
			region{Row: row, Col: barCol, Width: bar, Action: &action{Type: "select", Offset: b.offset, Length: b.length}})
		if what != "" {
			cells = append(cells, cell{Text: "  "}, cell{Text: what, Role: whatRole})
		}
		g.Rows = append(g.Rows, cells)
	}
	return g, nil
}

// level is the theme role of an entropy.
func level(h float64) string {
	switch {
	case h >= highH:
		return "entropy-high"
	case h < 1:
		return "entropy-low"
	}
	return "text"
}

func guess(b block) (text, role string) {
	switch {
	case b.h == 0:
		return "one value", "dim"
	case b.h >= highH:
		return "packed?", "packed"
	case b.printable*10 >= b.length*9:
		return "text", "string"
	}
	return "", ""
}

// read counts the file's bytes, a block at a time, asking staticbench for 1
// MiB after another. Nothing of the file is kept but the counts.
func (v *view) read(buffer string, f *file) error {
	var all, cur [256]int64
	var filled, start int64
	f.blocks = make([]block, 0, f.size/f.block+1)
	flush := func() {
		if filled == 0 {
			return
		}
		b := block{offset: start, length: filled, h: entropy(&cur, filled)}
		for c := 0x20; c < 0x7f; c++ {
			b.printable += cur[c]
		}
		b.printable += cur['\t'] + cur['\n'] + cur['\r']
		f.blocks = append(f.blocks, b)
		start += filled
		filled = 0
		cur = [256]int64{}
	}
	for off := int64(0); off < f.size; {
		var res struct {
			Data string `json:"data"`
			EOF  bool   `json:"eof"`
		}
		err := v.peer.call("buffer.read", map[string]any{"buffer": buffer, "offset": off, "length": readBytes}, &res)
		if err != nil {
			f.blocks = nil
			return fmt.Errorf("reading at 0x%x: %w", off, err)
		}
		data, err := base64.StdEncoding.DecodeString(res.Data)
		if err != nil {
			f.blocks = nil
			return fmt.Errorf("reading at 0x%x: %w", off, err)
		}
		for _, c := range data {
			all[c]++
			cur[c]++
			filled++
			if filled == f.block {
				flush()
			}
		}
		off += int64(len(data))
		if res.EOF || len(data) == 0 {
			break
		}
	}
	flush()
	f.whole = entropy(&all, start)
	return nil
}

func entropy(counts *[256]int64, n int64) float64 {
	if n == 0 {
		return 0
	}
	h := 0.0
	for _, c := range counts {
		if c > 0 {
			p := float64(c) / float64(n)
			h -= p * math.Log2(p)
		}
	}
	return max(h, 0) // not -0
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
// goroutine uses it: staticbench asks a view one thing at a time, so a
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
		if len(strings.TrimSpace(string(line))) > 0 {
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
		fmt.Fprintln(os.Stderr, "entropy-map:", err)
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
