package llm

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"staticbench/internal/deadline"
	"strconv"
	"strings"

	"staticbench/internal/derive"
	"staticbench/internal/disasm"
	"staticbench/internal/evidence"
	"staticbench/internal/session"
)

// The read-only tools: get_bytes, disasm,
// function_info, list_evidence, get_strings_near and run_transform. None
// writes anything or reaches the network; run_transform makes a derived
// buffer in memory, marked as LLM-made, that the rest of the turn can read
// and cite. Every result that carries sample content is fenced.

const (
	maxToolBytes      = 4 << 10
	maxToolLines      = 200
	maxToolEvidence   = 100
	maxRadius         = 4 << 10
	maxTransformHead  = 512
	maxDerivedPerTurn = 16
)

type tool struct {
	spec ToolSpec
	run  func(t *turn, in json.RawMessage) (string, error)
}

func schema(s string) json.RawMessage { return json.RawMessage(s) }

const bufferProp = `"buffer": {"type": "string", "description": "sha256 of the buffer: the sample's, or one run_transform made"}`

// readTools is the tool list every task gets, in a fixed order (it is part
// of the cacheable prefix).
var readTools = []tool{
	{ToolSpec{"get_bytes", "Hex and ASCII of a range of a buffer (4096 bytes at most).",
		schema(`{"type": "object", "additionalProperties": false, "required": ["buffer", "offset", "length"], "properties": {` + bufferProp + `, "offset": {"type": "integer", "minimum": 0}, "length": {"type": "integer", "minimum": 1, "maximum": 4096}}}`)}, toolGetBytes},
	{ToolSpec{"disasm", "Linear disassembly of a range of the sample: offset, VA, bytes and instruction per line (200 lines at most).",
		schema(`{"type": "object", "additionalProperties": false, "required": ["buffer", "offset", "length"], "properties": {` + bufferProp + `, "offset": {"type": "integer", "minimum": 0}, "length": {"type": "integer", "minimum": 1, "maximum": 4096}}}`)}, toolDisasm},
	{ToolSpec{"function_info", "A function of the sample by its start VA: bounds, callers, callees, the strings, imports and tables it uses, its masked code pattern and its listing.",
		schema(`{"type": "object", "additionalProperties": false, "required": ["buffer", "start"], "properties": {` + bufferProp + `, "start": {"type": "integer", "minimum": 0, "description": "VA inside the function (decimal)"}}}`)}, toolFunctionInfo},
	{ToolSpec{"list_evidence", "Evidence of the sample: keys, kinds, spans, values and prevalence; optionally only what overlaps a span, or keys/values containing a filter text.",
		schema(`{"type": "object", "additionalProperties": false, "required": ["buffer"], "properties": {` + bufferProp + `, "offset": {"type": "integer", "minimum": 0}, "length": {"type": "integer", "minimum": 1}, "filter": {"type": "string"}}}`)}, toolListEvidence},
	{ToolSpec{"get_strings_near", "Strings within a radius of an offset (4096 bytes at most), from the sample's evidence or extracted from a derived buffer.",
		schema(`{"type": "object", "additionalProperties": false, "required": ["buffer", "offset", "radius"], "properties": {` + bufferProp + `, "offset": {"type": "integer", "minimum": 0}, "radius": {"type": "integer", "minimum": 1, "maximum": 4096}}}`)}, toolStringsNear},
	{ToolSpec{"run_transform", "Run a transform recipe over a span of a buffer, e.g. steps \"xor(key=0x5a)\" or \"base64 | zlib\". Makes a derived buffer (in memory, marked LLM-made) and returns its sha256, size and first 512 bytes.",
		schema(`{"type": "object", "additionalProperties": false, "required": ["buffer", "offset", "length", "steps"], "properties": {` + bufferProp + `, "offset": {"type": "integer", "minimum": 0}, "length": {"type": "integer", "minimum": 1}, "steps": {"type": "string", "description": "the recipe's steps after the slice, joined with |"}}}`)}, toolRunTransform},
}

// ToolSpecs are the tools' specs, as a request lists them.
func ToolSpecs() []ToolSpec {
	out := make([]ToolSpec, len(readTools))
	for i, t := range readTools {
		out[i] = t.spec
	}
	return out
}

func findTool(name string) (tool, bool) {
	for _, t := range readTools {
		if t.spec.Name == name {
			return t, true
		}
	}
	return tool{}, false
}

// Derived is a buffer a tool made in the turn.
type Derived struct {
	Buffer *evidence.Buffer
	Recipe string
	// LLM marks it as made by the agent, not the analyst.
	LLM  bool
	Call string // the call that made it ("run_transform#2")
}

// ToolCall is one call of the turn, for the card and the log.
type ToolCall struct {
	ID     string          `json:"id"` // "run_transform#2"
	Name   string          `json:"name"`
	Input  json.RawMessage `json:"input"`
	Error  string          `json:"error,omitempty"`
	Result int             `json:"result_bytes"`
}

// args is the tools' input, every field optional to the decoder; each tool
// checks the ones it needs.
type args struct {
	Buffer string       `json:"buffer"`
	Offset *int64       `json:"offset"`
	Length *int64       `json:"length"`
	Start  *json.Number `json:"start"`
	Filter string       `json:"filter"`
	Radius *int64       `json:"radius"`
	Steps  string       `json:"steps"`
}

func decodeArgs(in json.RawMessage) (args, error) {
	var a args
	if len(in) == 0 {
		return a, errors.New("no input")
	}
	dec := json.NewDecoder(strings.NewReader(string(in)))
	dec.DisallowUnknownFields()
	dec.UseNumber()
	if err := dec.Decode(&a); err != nil {
		return a, fmt.Errorf("input: %w", err)
	}
	return a, nil
}

// buffer is the buffer a call names.
func (t *turn) buffer(id string) (*evidence.Buffer, error) {
	if id == "" {
		return nil, errors.New("buffer is required")
	}
	if b, ok := t.buffers[id]; ok {
		return b, nil
	}
	return nil, fmt.Errorf("no buffer %s in this conversation (the sample is %s)", clip(id, 16), t.smp.Buf.ID)
}

// span checks an offset and length in b, capping the length at max.
func span(b *evidence.Buffer, off, n *int64, maxLen int64) (int64, int64, error) {
	if off == nil || n == nil {
		return 0, 0, errors.New("offset and length are required")
	}
	o, l := *off, min(*n, maxLen)
	if o < 0 || l <= 0 || o >= b.Size {
		return 0, 0, fmt.Errorf("offset %d length %d is outside the buffer (%d bytes)", o, *n, b.Size)
	}
	return o, min(l, b.Size-o), nil
}

func toolGetBytes(t *turn, in json.RawMessage) (string, error) {
	a, err := decodeArgs(in)
	if err != nil {
		return "", err
	}
	b, err := t.buffer(a.Buffer)
	if err != nil {
		return "", err
	}
	off, n, err := span(b, a.Offset, a.Length, maxToolBytes)
	if err != nil {
		return "", err
	}
	data := b.Data[off : off+n]
	t.inj.scanBytes(b.ID, data, off)
	ent, pr := derive.Score(data)
	return fmt.Sprintf("%d bytes at %#x; entropy %.2f, %.0f%% printable.\n", n, off, ent, pr*100) +
		t.fence.Block(fmt.Sprintf("bytes: %s… @%#x+%d", b.ID.String()[:12], off, n), HexDump(data, off)), nil
}

func (t *turn) sampleOnly(id string) error {
	if id != t.smp.Buf.ID.String() {
		if _, ok := t.buffers[id]; ok {
			return errors.New("only the sample has code: a derived buffer is not disassembled")
		}
		_, err := t.buffer(id)
		return err
	}
	return nil
}

func toolDisasm(t *turn, in json.RawMessage) (string, error) {
	a, err := decodeArgs(in)
	if err != nil {
		return "", err
	}
	if err := t.sampleOnly(a.Buffer); err != nil {
		return "", err
	}
	off, n, err := span(t.smp.Buf, a.Offset, a.Length, maxToolBytes)
	if err != nil {
		return "", err
	}
	c := t.smp.Code()
	if c.Err != nil {
		return "", c.Err
	}
	dec, sp, err := disasm.ForFile(c.File, off)
	if err != nil {
		return "", err
	}
	l := disasm.Linear(dec, t.smp.Buf.Data, sp, off, n, maxToolLines)
	head := fmt.Sprintf("%s, %d lines from %#x.\n", l.Arch, len(l.Lines), off)
	if l.Truncated {
		head += "Cut at the line limit; ask again from the last offset.\n"
	}
	return head + t.fence.Block(fmt.Sprintf("disassembly: sample @%#x+%d", off, n), listingText(&l, maxToolLines)), nil
}

func toolFunctionInfo(t *turn, in json.RawMessage) (string, error) {
	a, err := decodeArgs(in)
	if err != nil {
		return "", err
	}
	if err := t.sampleOnly(a.Buffer); err != nil {
		return "", err
	}
	if a.Start == nil {
		return "", errors.New("start is required")
	}
	va, err := strconv.ParseUint(a.Start.String(), 10, 64)
	if err != nil {
		return "", fmt.Errorf("start: %w", err)
	}
	fi, err := t.smp.FuncAtVA(va, false)
	if err != nil {
		return "", err
	}
	w := &packetWriter{f: t.fence, in: &t.inj}
	w.function(Subject{Kind: SubjectFunction, Key: fi.Key, Func: fi})
	return fmt.Sprintf("Function key %s.\n", fi.Key) + w.b.String(), nil
}

func toolListEvidence(t *turn, in json.RawMessage) (string, error) {
	a, err := decodeArgs(in)
	if err != nil {
		return "", err
	}
	if err := t.sampleOnly(a.Buffer); err != nil {
		return "", err
	}
	st := t.smp.Store
	if st == nil {
		return "No evidence: the sample was not analyzed.", nil
	}
	var entries []rowEntry
	if a.Offset != nil {
		ln := int64(1)
		if a.Length != nil {
			ln = *a.Length
		}
		off, n, err := span(t.smp.Buf, a.Offset, &ln, t.smp.Buf.Size)
		if err != nil {
			return "", err
		}
		seen := map[string]bool{}
		for _, h := range st.Overlapping(off, off+n) {
			if !seen[h.Entry.Key] {
				seen[h.Entry.Key] = true
				entries = append(entries, rowEntry{h.Entry, h.Span})
			}
		}
	} else {
		// A string is kept only when it passes the filter: a large file
		// has millions.
		lf := strings.ToLower(a.Filter)
		var sc session.Scratch
		st.Each(&sc, func(e *session.Entry) bool {
			if e.Kind == evidence.KindString && lf != "" && !strings.Contains(strings.ToLower(e.Key), lf) && !strings.Contains(strings.ToLower(e.Value), lf) {
				return true
			}
			e = st.Own(e, &sc)
			var sp evidence.Span
			if len(e.Spans) > 0 {
				sp = e.Spans[0]
			}
			entries = append(entries, rowEntry{e, sp})
			return true
		})
	}
	f := strings.ToLower(a.Filter)
	var b strings.Builder
	n, more := 0, 0
	for _, r := range entries {
		if f != "" && !strings.Contains(strings.ToLower(r.e.Key), f) && !strings.Contains(strings.ToLower(r.e.Value), f) {
			continue
		}
		if n == maxToolEvidence {
			more++
			continue
		}
		n++
		fmt.Fprintf(&b, "%s  %s  @%#x+%d (%d spans)  %s  [%s]\n", r.e.Kind, r.e.Key, r.sp.Offset, r.sp.Length, len(r.e.Spans), Quote(clip(r.e.Value, 200)), prevalenceText(r.e))
		if r.e.Kind == evidence.KindString {
			t.inj.add(cmpOr(r.e.Meta["encoding"], evidence.EncASCII), r.e.Value, r.sp)
		}
	}
	head := fmt.Sprintf("%d records", n)
	if more > 0 {
		head += fmt.Sprintf(", %d more not listed (narrow with a span or a filter)", more)
	}
	return head + ".\n" + t.fence.Block("evidence: kind, key, first span, value, prevalence", b.String()), nil
}

func toolStringsNear(t *turn, in json.RawMessage) (string, error) {
	a, err := decodeArgs(in)
	if err != nil {
		return "", err
	}
	b, err := t.buffer(a.Buffer)
	if err != nil {
		return "", err
	}
	if a.Offset == nil || a.Radius == nil {
		return "", errors.New("offset and radius are required")
	}
	r := min(max(*a.Radius, 1), maxRadius)
	lo, hi := max(*a.Offset-r, 0), min(*a.Offset+r, b.Size)
	if lo >= hi {
		return "", fmt.Errorf("offset %d is outside the buffer (%d bytes)", *a.Offset, b.Size)
	}
	type near struct {
		off int64
		enc string
		val string
	}
	var list []near
	if b == t.smp.Buf && t.smp.Store != nil {
		seen := map[string]bool{}
		for _, h := range t.smp.Store.Overlapping(lo, hi) {
			if h.Entry.Kind == evidence.KindString && !seen[h.Entry.Key+fmt.Sprint(h.Span.Offset)] {
				seen[h.Entry.Key+fmt.Sprint(h.Span.Offset)] = true
				list = append(list, near{h.Span.Offset, cmpOr(h.Entry.Meta["encoding"], evidence.EncASCII), h.Entry.Value})
			}
		}
	} else {
		for _, s := range extract(b.Data[lo:hi]) {
			list = append(list, near{lo + s.off, s.enc, s.val})
		}
	}
	sort.Slice(list, func(i, j int) bool { return list[i].off < list[j].off })
	var sb strings.Builder
	for _, s := range list {
		fmt.Fprintf(&sb, "%#x  %s  %s\n", s.off, s.enc, Quote(clip(s.val, 300)))
		t.inj.add(s.enc, s.val, evidence.Span{BufferID: b.ID, Offset: s.off, Length: int64(len(s.val)), Label: InjectionTag})
	}
	return fmt.Sprintf("%d strings in [%#x, %#x).\n", len(list), lo, hi) + t.fence.Block(fmt.Sprintf("strings: %s… [%#x, %#x)", b.ID.String()[:12], lo, hi), sb.String()), nil
}

func toolRunTransform(t *turn, in json.RawMessage) (string, error) {
	a, err := decodeArgs(in)
	if err != nil {
		return "", err
	}
	b, err := t.buffer(a.Buffer)
	if err != nil {
		return "", err
	}
	off, n, err := span(b, a.Offset, a.Length, b.Size)
	if err != nil {
		return "", err
	}
	if strings.TrimSpace(a.Steps) == "" {
		return "", errors.New("steps are required")
	}
	if len(t.derived) >= maxDerivedPerTurn {
		return "", fmt.Errorf("%d buffers made this turn already; answer with what you have", maxDerivedPerTurn)
	}
	recipe := derive.Join(off, n, a.Steps)
	r, err := derive.Parse(recipe)
	if err != nil {
		return "", fmt.Errorf("recipe %q: %w", recipe, err)
	}
	if r.SliceOnly() {
		return "", errors.New("steps are required: a slice alone makes nothing new")
	}
	ctx, cancel := deadline.Sample(context.Background(), 0)
	defer cancel()
	out, err := derive.Make(ctx, b, r)
	if err != nil {
		return "", fmt.Errorf("recipe %q: %w", recipe, err)
	}
	t.buffers[out.ID.String()] = out
	t.derived = append(t.derived, Derived{Buffer: out, Recipe: recipe, LLM: true, Call: t.callID})
	head := out.Data[:min(len(out.Data), maxTransformHead)]
	t.inj.scanBytes(out.ID, out.Data, 0)
	ent, pr := derive.Score(out.Data)
	fi := cmpOr(out.Format.Format, "unknown")
	return fmt.Sprintf("Made buffer %s: %d bytes, format %s, entropy %.2f, %.0f%% printable, by the recipe %q. Its first %d bytes:\n",
		out.ID, out.Size, fi, ent, pr*100, recipe, len(head)) +
		t.fence.Block(fmt.Sprintf("bytes: derived %s… @0+%d", out.ID.String()[:12], len(head)), HexDump(head, 0)), nil
}

type rowEntry struct {
	e  *session.Entry
	sp evidence.Span
}
