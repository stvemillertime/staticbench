package derive

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"

	"staticbench/internal/derive/transform"
)

// The recipe grammar:
//
//	recipe = step { "|" step }
//	step   = name [ "(" [ arg { "," arg } ] ")" ]
//	arg    = [ name "=" ] value
//	value  = number | 0xHEX | "text" | @offset+len | word
//
// A step names a transform (package transform): a built-in, or
// plugin.<name> for one a plugin that is switched on adds, which is the
// only name with a "." or a "-" in it. Arguments are
// positional in the order the transform lists its parameters, or named.
// What a value means follows the parameter: a number for an Int (decimal
// or 0x hex), one of the listed names for a Word, and for Bytes either
// 0x… (hex digits in file order), "text" (with \" \\ \n \r \t \0 \xNN) or
// @offset+len, which reads len bytes at offset of the parent buffer, not
// of the step's input: a key next to the blob stays where the hex view
// shows it however many steps come before.
//
// A recipe that makes a derived buffer starts with the slice that picks
// its source span.

// SyntaxError is a recipe that does not parse; Pos is the byte offset in
// the text.
type SyntaxError struct {
	Pos int
	Msg string
}

func (e *SyntaxError) Error() string { return fmt.Sprintf("recipe: %s (column %d)", e.Msg, e.Pos+1) }

// Is makes a SyntaxError an ErrRecipe.
func (e *SyntaxError) Is(target error) bool { return target == ErrRecipe }

// StepError is a step that failed while running; Step counts from 0.
type StepError struct {
	Step int
	Name string
	Err  error
}

func (e *StepError) Error() string { return fmt.Sprintf("step %d (%s): %v", e.Step+1, e.Name, e.Err) }
func (e *StepError) Unwrap() error { return e.Err }

// ref is an @offset+len value.
type ref struct{ off, n int64 }

// bound is one argument bound to its parameter.
type bound struct {
	param transform.Param
	named bool
	text  string // canonical
	val   transform.Value
	ref   *ref
}

// Step is one transform call.
type Step struct {
	Spec *transform.Spec
	Pos  int // where the step starts in the parsed text
	End  int // where it ends
	args []bound
}

// String is the step's canonical text.
func (s *Step) String() string {
	if len(s.args) == 0 {
		return s.Spec.Name
	}
	parts := make([]string, len(s.args))
	for i, a := range s.args {
		if a.named {
			parts[i] = a.param.Name + "=" + a.text
		} else {
			parts[i] = a.text
		}
	}
	return s.Spec.Name + "(" + strings.Join(parts, ",") + ")"
}

// Recipe is a parsed chain of transforms.
type Recipe struct {
	Steps []Step
}

// String is the canonical text: Parse(r.String()) is r.
func (r *Recipe) String() string {
	parts := make([]string, len(r.Steps))
	for i := range r.Steps {
		parts[i] = r.Steps[i].String()
	}
	return strings.Join(parts, " | ")
}

// maxRecipe bounds a recipe's text and maxSteps its length: a recipe is a
// line the analyst types.
const (
	maxRecipe = 4096
	maxSteps  = 64
)

// Parse reads a recipe. An error is a *SyntaxError (and ErrRecipe).
func Parse(text string) (*Recipe, error) {
	if len(text) > maxRecipe {
		return nil, &SyntaxError{Pos: maxRecipe, Msg: fmt.Sprintf("longer than %d bytes", maxRecipe)}
	}
	p := &parser{s: text}
	r := &Recipe{}
	for {
		p.space()
		st, err := p.step()
		if err != nil {
			return nil, err
		}
		r.Steps = append(r.Steps, st)
		if len(r.Steps) > maxSteps {
			return nil, p.errf(st.Pos, "more than %d steps", maxSteps)
		}
		p.space()
		if p.i == len(p.s) {
			// The canonical text spells bytes out (\xNN), so it can be longer
			// than what was typed; it is what gets stored and parsed again.
			if len(r.String()) > maxRecipe {
				return nil, &SyntaxError{Pos: len(text), Msg: fmt.Sprintf("longer than %d bytes once written out", maxRecipe)}
			}
			return r, nil
		}
		if p.s[p.i] != '|' {
			return nil, p.errf(p.i, "expected | or the end, not %q", p.s[p.i])
		}
		p.i++
	}
}

type parser struct {
	s string
	i int
}

func (p *parser) errf(pos int, format string, args ...any) *SyntaxError {
	return &SyntaxError{Pos: pos, Msg: fmt.Sprintf(format, args...)}
}

func (p *parser) space() {
	for p.i < len(p.s) && (p.s[p.i] == ' ' || p.s[p.i] == '\t') {
		p.i++
	}
}

func identByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_'
}

func (p *parser) ident() string {
	start := p.i
	for p.i < len(p.s) && identByte(p.s[p.i]) {
		p.i++
	}
	return p.s[start:p.i]
}

func (p *parser) step() (Step, error) {
	start := p.i
	name := strings.ToLower(p.ident())
	if name == "" {
		if p.i == len(p.s) {
			return Step{}, p.errf(p.i, "expected a transform name")
		}
		return Step{}, p.errf(p.i, "expected a transform name, not %q", p.s[p.i])
	}
	if name == "plugin" && p.i < len(p.s) && p.s[p.i] == '.' {
		// plugin.<name>: a plugin's name may have a - in it.
		p.i++
		for p.i < len(p.s) && (identByte(p.s[p.i]) || p.s[p.i] == '-') {
			p.i++
		}
		name = strings.ToLower(p.s[start:p.i])
	}
	spec, ok := transform.Lookup(name)
	if !ok {
		if plug, isPlugin := strings.CutPrefix(name, transform.PluginPrefix); isPlugin {
			return Step{}, p.errf(start, "no transform plugin %q is switched on (Settings lists the plugins; Enter on a row switches it on)", plug)
		}
		return Step{}, p.errf(start, "no transform %q", name)
	}
	st := Step{Spec: spec, Pos: start}
	p.space()
	if p.i < len(p.s) && p.s[p.i] == '(' {
		p.i++
		if err := p.args(&st); err != nil {
			return Step{}, err
		}
	}
	st.End = p.i
	for _, prm := range spec.Params {
		if prm.Required && !st.has(prm.Name) {
			return Step{}, p.errf(start, "%s needs %s: %s", name, prm.Name, spec.Usage())
		}
	}
	return st, nil
}

func (s *Step) has(name string) bool {
	for _, a := range s.args {
		if a.param.Name == name {
			return true
		}
	}
	return false
}

// args reads a step's arguments up to and over the closing parenthesis.
func (p *parser) args(st *Step) error {
	spec := st.Spec
	positional := 0
	for first := true; ; first = false {
		p.space()
		if p.i == len(p.s) {
			return p.errf(p.i, "%s( is not closed", spec.Name)
		}
		if p.s[p.i] == ')' && first {
			p.i++
			return nil
		}
		// name=value, or a positional value.
		at := p.i
		var prm transform.Param
		named := false
		if word := p.ident(); word != "" {
			save := p.i
			p.space()
			if p.i < len(p.s) && p.s[p.i] == '=' {
				p.i++
				q, ok := spec.Param(strings.ToLower(word))
				if !ok {
					return p.errf(at, "%s has no parameter %q: %s", spec.Name, word, spec.Usage())
				}
				prm, named = q, true
				p.space()
			} else {
				p.i = save
			}
		}
		if !named {
			p.i = at
			if positional >= len(spec.Params) {
				if len(spec.Params) == 0 {
					return p.errf(at, "%s takes no parameters", spec.Name)
				}
				return p.errf(at, "too many values: %s", spec.Usage())
			}
			prm = spec.Params[positional]
			positional++
		}
		if st.has(prm.Name) {
			return p.errf(at, "%s is given twice", prm.Name)
		}
		b, err := p.value(prm)
		if err != nil {
			return err
		}
		b.named = named
		st.args = append(st.args, b)
		p.space()
		switch {
		case p.i == len(p.s):
			return p.errf(p.i, "%s( is not closed", spec.Name)
		case p.s[p.i] == ')':
			p.i++
			return nil
		case p.s[p.i] != ',':
			return p.errf(p.i, "expected , or ), not %q", p.s[p.i])
		}
		p.i++
	}
}

// value reads one value for prm.
func (p *parser) value(prm transform.Param) (bound, error) {
	b := bound{param: prm}
	at := p.i
	if p.i < len(p.s) && p.s[p.i] == '"' {
		raw, err := p.quoted()
		if err != nil {
			return b, err
		}
		if prm.Kind != transform.Bytes {
			return b, p.errf(at, "%s is not text: %s", prm.Name, kindHint(prm))
		}
		b.val.B, b.text = raw, quote(raw)
		return b, nil
	}
	for p.i < len(p.s) && p.s[p.i] != ',' && p.s[p.i] != ')' && p.s[p.i] != '|' {
		p.i++
	}
	tok := strings.TrimSpace(p.s[at:p.i])
	if tok == "" {
		return b, p.errf(at, "%s has no value: %s", prm.Name, kindHint(prm))
	}
	switch prm.Kind {
	case transform.Int:
		n, err := parseNum(tok)
		if err != nil {
			return b, p.errf(at, "%s: %q is not a number", prm.Name, tok)
		}
		b.val.N, b.text = n, tok
	case transform.Float:
		f, err := strconv.ParseFloat(tok, 64)
		if err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
			return b, p.errf(at, "%s: %q is not a number", prm.Name, tok)
		}
		b.val.F, b.text = f, strconv.FormatFloat(f, 'g', -1, 64)
	case transform.Word:
		w := strings.ToLower(tok)
		ok := false
		for _, v := range prm.Values {
			ok = ok || v == w
		}
		if !ok {
			return b, p.errf(at, "%s is %s, not %q", prm.Name, strings.Join(prm.Values, ", "), tok)
		}
		b.val.W, b.text = w, w
	case transform.Bytes:
		if rest, ok := strings.CutPrefix(tok, "@"); ok {
			o, l, two := strings.Cut(rest, "+")
			off, err1 := parseNum(strings.TrimSpace(o))
			n, err2 := parseNum(strings.TrimSpace(l))
			if !two || err1 != nil || err2 != nil || off < 0 || n <= 0 || n > math.MaxInt32 {
				return b, p.errf(at, "%s: %q is not @offset+len", prm.Name, tok)
			}
			b.ref, b.text = &ref{off: off, n: n}, fmt.Sprintf("@%#x+%d", off, n)
			return b, nil
		}
		digits, ok := strings.CutPrefix(strings.ToLower(tok), "0x")
		if !ok {
			return b, p.errf(at, "%s: %s", prm.Name, kindHint(prm))
		}
		if len(digits)%2 == 1 {
			digits = "0" + digits
		}
		raw, err := hex.DecodeString(digits)
		if err != nil || len(raw) == 0 {
			return b, p.errf(at, "%s: %q is not hex", prm.Name, tok)
		}
		b.val.B, b.text = raw, "0x"+digits
	}
	return b, nil
}

func kindHint(prm transform.Param) string {
	switch prm.Kind {
	case transform.Int:
		return "a number, decimal or 0x hex"
	case transform.Word:
		return "one of " + strings.Join(prm.Values, ", ")
	case transform.Float:
		return "a number such as 0.5"
	}
	return `write bytes as 0x…, "text" or @offset+len`
}

func parseNum(s string) (int64, error) {
	if strings.ContainsAny(s, "_+-") {
		return 0, strconv.ErrSyntax
	}
	if h, ok := strings.CutPrefix(strings.ToLower(s), "0x"); ok {
		return strconv.ParseInt(h, 16, 64)
	}
	return strconv.ParseInt(s, 10, 64)
}

// quoted reads a "text" value from the opening quote over the closing
// one.
func (p *parser) quoted() ([]byte, error) {
	start := p.i
	p.i++
	var out []byte
	for p.i < len(p.s) {
		c := p.s[p.i]
		p.i++
		switch c {
		case '"':
			if len(out) == 0 {
				return nil, p.errf(start, `"" is empty`)
			}
			return out, nil
		case '\\':
			if p.i == len(p.s) {
				return nil, p.errf(start, "the text is not closed")
			}
			e := p.s[p.i]
			p.i++
			switch e {
			case '"', '\\':
				out = append(out, e)
			case 'n':
				out = append(out, '\n')
			case 'r':
				out = append(out, '\r')
			case 't':
				out = append(out, '\t')
			case '0':
				out = append(out, 0)
			case 'x':
				if p.i+2 > len(p.s) {
					return nil, p.errf(p.i-2, `\x needs two hex digits`)
				}
				v, err := strconv.ParseUint(p.s[p.i:p.i+2], 16, 8)
				if err != nil {
					return nil, p.errf(p.i-2, `\x needs two hex digits`)
				}
				out = append(out, byte(v))
				p.i += 2
			default:
				return nil, p.errf(p.i-2, `unknown escape \%c (use \" \\ \n \r \t \0 \xNN)`, e)
			}
		default:
			out = append(out, c)
		}
	}
	return nil, p.errf(start, "the text is not closed")
}

// Quote writes raw as a recipe's "text" value, for a recipe made by
// code (an archive member's password).
func Quote(raw []byte) string { return quote(raw) }

// quote writes raw as a "text" value quoted reads back.
func quote(raw []byte) string {
	var b strings.Builder
	b.WriteByte('"')
	for _, c := range raw {
		switch {
		case c == '"' || c == '\\':
			b.WriteByte('\\')
			b.WriteByte(c)
		case c == '\n':
			b.WriteString(`\n`)
		case c == '\r':
			b.WriteString(`\r`)
		case c == '\t':
			b.WriteString(`\t`)
		case c < 0x20 || c >= 0x7f:
			fmt.Fprintf(&b, `\x%02x`, c)
		default:
			b.WriteByte(c)
		}
	}
	b.WriteByte('"')
	return b.String()
}

// params resolves a step's arguments against the parent buffer.
func (s *Step) params(parent []byte) (transform.Params, error) {
	out := make(transform.Params, len(s.args))
	for _, a := range s.args {
		v := a.val
		if a.ref != nil {
			if a.ref.off > int64(len(parent)) || a.ref.n > int64(len(parent))-a.ref.off {
				return nil, fmt.Errorf("%w: %s=%s is not inside the parent's %#x bytes", ErrRange, a.param.Name, a.text, len(parent))
			}
			v.B = parent[a.ref.off : a.ref.off+a.ref.n]
		}
		out[a.param.Name] = v
	}
	return out, nil
}

// Lead is the source span a recipe reads from a parent of size bytes: its
// leading slice. A recipe that does not start with one cannot make a
// derived buffer.
func (r *Recipe) Lead(size int64) (off, n int64, err error) {
	if len(r.Steps) == 0 || r.Steps[0].Spec.Name != "slice" {
		return 0, 0, fmt.Errorf("%w: a recipe starts with the slice it reads", ErrRecipe)
	}
	prm, err := r.Steps[0].params(nil)
	if err != nil {
		return 0, 0, err
	}
	off, n, err = transform.Span(size, prm)
	if err != nil || n == 0 {
		return 0, 0, fmt.Errorf("%w: %s of %#x bytes", ErrRange, r.Steps[0].String(), size)
	}
	return off, n, nil
}

// SliceOnly reports whether the recipe is just its leading slice, so its
// output maps byte for byte onto the parent.
func (r *Recipe) SliceOnly() bool { return len(r.Steps) == 1 && r.Steps[0].Spec.Name == "slice" }

// Result is one step's outcome in a Trace: its size and the first bytes
// of its output. Only the last step's Out is kept.
type Result struct {
	Size int
	Head []byte // a copy of the output's first bytes
	Out  []byte // the output, on the last result only
	Err  error
}

// Walk runs the recipe over parent and gives fn each step's output, up
// to and including the first step that fails (out nil, err a
// *StepError). fn returns false to stop. A step's output is live only
// until the next step has run, so at most two outputs are held at once
// (a recipe of 64 steps held 64 times the cap); fn copies
// what it keeps. The outputs are new buffers, except a leading slice's,
// which aliases parent. It reads parent, so it must not run on the UI
// goroutine, and a caller that passes a mapped file runs it under
// buffer.Guard. When ctx ends it stops between steps, and inside a
// streaming step every transform.StreamCheck bytes: the
// step it was in fails with ctx's error.
func (r *Recipe) Walk(ctx context.Context, parent []byte, fn func(i int, out []byte, err error) bool) {
	cur := parent
	for i := range r.Steps {
		st := &r.Steps[i]
		if err := ctx.Err(); err != nil {
			fn(i, nil, &StepError{Step: i, Name: st.Spec.Name, Err: err})
			return
		}
		prm, err := st.params(parent)
		if err == nil {
			if i == 0 && st.Spec.Name == "slice" {
				var off, n int64
				if off, n, err = transform.Span(int64(len(cur)), prm); err == nil {
					cur = cur[off : off+n : off+n]
				}
			} else {
				cur, err = st.Spec.Apply(ctx, cur, prm)
			}
		}
		if err != nil {
			fn(i, nil, &StepError{Step: i, Name: st.Spec.Name, Err: err})
			return
		}
		if !fn(i, cur, nil) {
			return
		}
	}
}

// Trace runs the recipe over parent and returns each step's size and
// first head bytes, up to and including the first step that fails, and
// the last step's whole output. It holds what Walk holds.
func (r *Recipe) Trace(ctx context.Context, parent []byte, head int) []Result {
	out := make([]Result, 0, len(r.Steps))
	r.Walk(ctx, parent, func(i int, b []byte, err error) bool {
		res := Result{Size: len(b), Head: bytes.Clone(b[:min(len(b), max(head, 0))]), Err: err}
		if err == nil && i == len(r.Steps)-1 {
			res.Out = b
		}
		out = append(out, res)
		return true
	})
	return out
}

// Apply runs the whole recipe over parent, holding at most two steps'
// outputs at once.
func (r *Recipe) Apply(ctx context.Context, parent []byte) ([]byte, error) {
	if len(r.Steps) == 0 {
		return nil, fmt.Errorf("%w: no steps", ErrRecipe)
	}
	var last []byte
	var lastErr error
	r.Walk(ctx, parent, func(_ int, b []byte, err error) bool {
		last, lastErr = b, err
		return true
	})
	if lastErr != nil {
		return nil, lastErr
	}
	return last, nil
}

// Join appends tail's steps to the leading slice of [off, off+n): the
// recipe of a span run through tail. An empty tail is the slice alone.
func Join(off, n int64, tail string) string {
	if tail = strings.TrimSpace(tail); tail == "" {
		return SliceRecipe(off, n)
	}
	return SliceRecipe(off, n) + " | " + tail
}

// Tail is a recipe's text after its leading slice ("" for a slice
// alone), the part that applies to another span.
func (r *Recipe) Tail() string {
	if len(r.Steps) == 0 || r.Steps[0].Spec.Name != "slice" {
		return r.String()
	}
	rest := Recipe{Steps: r.Steps[1:]}
	return rest.String()
}

// IsSyntax reports whether err is a recipe that did not parse, and where.
func IsSyntax(err error) (*SyntaxError, bool) {
	var se *SyntaxError
	ok := errors.As(err, &se)
	return se, ok
}
