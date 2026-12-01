package evidence

import (
	"cmp"
	"slices"
	"strings"
)

// Evidence is anything observed about a buffer. Every engine emits this one
// type; views branch on Kind only for presentation, never on the engine.
type Evidence struct {
	Key        string            `json:"key"` // canonical key, see ParseKey
	Kind       Kind              `json:"kind"`
	Source     string            `json:"source"`          // ruleset name, "capa", module name, "floss-go"
	Value      string            `json:"value"`           // human value: rule name, imphash, string text
	Spans      []Span            `json:"spans,omitempty"` // empty = file-level
	Meta       map[string]string `json:"meta,omitempty"`
	Children   []Evidence        `json:"children,omitempty"`
	Prevalence *Prevalence       `json:"prevalence,omitempty"` // nil until the resolver answers
}

// New returns an Evidence for k with its canonical key and kind filled in.
func New(k Key, source, value string) Evidence {
	return Evidence{Key: k.String(), Kind: k.Kind, Source: source, Value: value}
}

// FromData ends the label of a built string's span whose bytes are the
// string's own, in the file's data (the head an SSE load brings, a
// literal a copy takes), not the instructions that build it.
const FromData = ", its bytes in data"

// AtCall ends the label of a decoded string's span that is the call to
// its decoder and nothing more: neither the string's bytes nor the
// instructions that build them were found.
const AtCall = ", at the call"

// BuildSpan is where Enter shows a string in the hex view: its own first span
// when the text is in the file as is; for a string only a deobfuscation
// built, the first span over the bytes that build it (longer than one
// byte: the instructions of a stack string, the encoded data of a
// decoded one), and failing that the call to its decoder (AtCall), or
// the first span any occurrence has (FLOSS's one byte at the instruction
// it saw the string at). known is false for those last two: the bytes
// that build the string are not known.
func (e *Evidence) BuildSpan() (sp Span, known, ok bool) {
	if len(e.Spans) > 0 {
		return e.Spans[0], true, true
	}
	var first, call *Span
	for i := range e.Children {
		c := &e.Children[i]
		for j := range c.Spans {
			switch s := &c.Spans[j]; {
			case strings.HasSuffix(s.Label, AtCall):
				if call == nil {
					call = s
				}
			case s.Length > 1:
				return *s, true, true
			case first == nil:
				first = s
			}
		}
	}
	if call != nil {
		first = call
	}
	if first != nil {
		return *first, false, true
	}
	return Span{}, false, false
}

// BuildParts are all the spans over the bytes that build a string only
// a deobfuscation built, where BuildSpan is the first: those of its
// first child that has one (an occurrence is one build). code are the
// instructions, in file order (a string two runs of stores built has
// two), data the bytes the file's data holds (FromData: what an SSE load
// brings, a literal a copy takes, encoded bytes). Both are empty for a
// string the file holds as is, and when no build is known.
func (e *Evidence) BuildParts() (code, data []Span) {
	if len(e.Spans) > 0 {
		return nil, nil
	}
	for i := range e.Children {
		for _, s := range e.Children[i].Spans {
			switch {
			case s.Length <= 1 || strings.HasSuffix(s.Label, AtCall):
			case strings.HasSuffix(s.Label, FromData):
				data = append(data, s)
			default:
				code = append(code, s)
			}
		}
		if len(code)+len(data) > 0 {
			break
		}
	}
	slices.SortFunc(code, func(a, b Span) int { return cmp.Compare(a.Offset, b.Offset) })
	return code, data
}

// What a child of a string says of how it was made, beyond the types the
// strings slot gives (Meta type): the detector's verdicts on a stack,
// tight or decoded string an emulator reported.
// An emulator calls a string a stack string because it saw the text on
// the stack at a call, whatever put it there.
const (
	// Copied: the plain text is in the file's data that the function
	// reads, under no key. The program copies it, whole or in parts; it
	// builds nothing.
	Copied = "copied"
	// Unplaced: neither the instructions nor the data that would build
	// the string were found in the function. It has no span.
	Unplaced = "unplaced"
)

// FromScan is Meta "from" of a string child that a scan of the file's
// bytes made (the scan for XOR-encoded addresses and
// FLOSS-GO's -xor pass): the span holds the text under
// Meta "key" ("xor 0x5a", "add 0x05", "rol 3"), and no code was seen
// decoding it. Meta "ioc" says what the text is ("ip", "domain", "url")
// when the scan looks for those alone; a child with no span was found
// inside a stack string of Meta "function".
const FromScan = "scan"

// Scanned reports whether a scan alone says e is not plain text of the
// file: a child of FromScan calls it decoded, and no emulator or
// detector says it is built, decoded or copied. Such a string's kind is
// the scan's (xor), not stack.
func (e *Evidence) Scanned() bool {
	scan := false
	for i := range e.Children {
		c := &e.Children[i]
		switch {
		case c.Meta["from"] == FromScan:
			scan = true
		case e.How(i) != "" && e.How(i) != "static", c.Value == Unplaced:
			return false
		}
	}
	return scan
}

// How is what child i of a string says of how the string was made:
// "static", "stack", "tight", "decoded", Copied, or "" (it says
// nothing: an Unplaced child, a pattern's match). A stack, tight or
// decoded claim that a Copied child of the same function (or the same
// decoding call) answers is Copied: the detector looked, and the text
// was in the data.
func (e *Evidence) How(i int) string {
	c := &e.Children[i]
	if c.Value == Copied {
		return Copied
	}
	how := c.Meta["type"]
	if how == "" {
		how = c.Value
	}
	switch how {
	case "static":
		return how
	case "stack", "tight", "decoded":
		if e.answered(c, Copied) {
			return Copied
		}
		return how
	}
	return ""
}

// answered reports whether a child of e with Value verdict speaks of
// the same place as the claim c: the function of a stack or tight
// string, the decoding call of a decoded one.
func (e *Evidence) answered(c *Evidence, verdict string) bool {
	for i := range e.Children {
		k := &e.Children[i]
		if k == c || k.Value != verdict {
			continue
		}
		if f := c.Meta["function"]; f != "" {
			if k.Meta["function"] == f {
				return true
			}
			continue
		}
		if d := c.Meta["decoded_at"]; d != "" && k.Meta["decoded_at"] == d && k.Meta["decoder"] == c.Meta["decoder"] {
			return true
		}
	}
	return false
}

// StringType is how the string was found, in one word: its Meta type
// ("static" when it has none), but Copied for one an emulator called a
// stack, tight or decoded string when every such claim was answered
// Copied. Readers of a string's type read this, not Meta type.
func (e *Evidence) StringType() string {
	t := e.Meta["type"]
	switch t {
	case "":
		return "static"
	case "stack", "tight", "decoded":
	default:
		return t
	}
	copied := false
	for i := range e.Children {
		switch e.How(i) {
		case "stack", "tight", "decoded":
			return t
		case Copied:
			copied = true
		}
	}
	if copied {
		return Copied
	}
	return t
}

// Unplaced reports whether a string an emulator called a stack or tight
// string has no known build: the detector looked in a function it was
// seen in and found neither instructions nor data that make it (an
// Unplaced child), and no other child has a span over a build.
func (e *Evidence) Unplaced() bool {
	un := false
	for i := range e.Children {
		c := &e.Children[i]
		if c.Value == Unplaced {
			un = true
			continue
		}
		if c.Value == "static" {
			continue
		}
		for _, sp := range c.Spans {
			if sp.Length > 1 && !strings.HasSuffix(sp.Label, AtCall) {
				return false
			}
		}
	}
	return un
}

// InFile reports whether a string's text is in the file as is: its own
// Meta type is static (or none, or a .NET user string), or one of its
// occurrences is a static one, as FLOSS's static strings are.
// A string only a deobfuscation built is not, and
// neither is a Copied one: its text is part of a longer string in the
// data, or parts of several, and its spans say where.
func (e *Evidence) InFile() bool {
	switch e.Meta["type"] {
	case "", "static", "us":
		return true
	}
	for i := range e.Children {
		if e.Children[i].Value == "static" {
			return true
		}
	}
	return false
}
