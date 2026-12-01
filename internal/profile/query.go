// Package profile is the evidence filter profiles: the query
// language (lexer, parser, compiler), sort keys, saved profiles
// (profiles/*.toml plus built-ins) and the Lens a view filters and sorts
// through (a profile plus the quick-toggle chips).
//
// A query compiles once per profile or chip change into a tree of Go
// closures, and evaluates in memory against each session.Entry; nothing
// is parsed per item.
package profile

import (
	"fmt"
	"strconv"
	"strings"
	"unicode/utf8"
)

// MaxQueryLen bounds a filter expression (bytes). Profiles are small, and
// the bound keeps a pathological file from building a huge tree.
const MaxQueryLen = 8192

// maxDepth bounds parenthesis and "not" nesting, so a crafted expression
// cannot exhaust the stack.
const maxDepth = 64

// Error is a query error at a byte position of the expression. Its text
// gives the column (1-based, in characters) so a profile file's error
// points at the spot: `col 12: expected a value after "=="`.
type Error struct {
	Expr string
	Pos  int // byte offset into Expr
	Msg  string
}

// Col is the 1-based character column of the error.
func (e *Error) Col() int {
	p := min(max(e.Pos, 0), len(e.Expr))
	return utf8.RuneCountInString(e.Expr[:p]) + 1
}

func (e *Error) Error() string { return fmt.Sprintf("col %d: %s", e.Col(), e.Msg) }

// Caret is the expression with a caret under the error column, for a
// two-line message.
func (e *Error) Caret() string {
	return e.Expr + "\n" + strings.Repeat(" ", e.Col()-1) + "^"
}

// --- lexer ---

type tokKind uint8

const (
	tEOF tokKind = iota
	tIdent
	tNumber
	tString
	tDuration
	tOp
	tLParen
	tRParen
	tLBrack
	tRBrack
	tComma
	// keywords
	tAnd
	tOr
	tNot
	tHas
	tIn
	tTrue
	tFalse
)

type token struct {
	kind tokKind
	text string  // ident, op, or the string's decoded text
	num  float64 // number; duration in seconds
	pos  int
}

func (t token) describe() string {
	switch t.kind {
	case tEOF:
		return "end of expression"
	case tString:
		return Quote(t.text)
	}
	return `"` + t.text + `"`
}

// Quote writes s as a query string literal: double quotes, with the
// escapes the lexer reads (\" \\ \n \t \r); other bytes are kept as they are.
func Quote(s string) string {
	var b strings.Builder
	b.Grow(len(s) + 2)
	b.WriteByte('"')
	for i := 0; i < len(s); i++ {
		switch c := s[i]; c {
		case '"', '\\':
			b.WriteByte('\\')
			b.WriteByte(c)
		case '\n':
			b.WriteString(`\n`)
		case '\t':
			b.WriteString(`\t`)
		case '\r':
			b.WriteString(`\r`)
		default:
			b.WriteByte(c)
		}
	}
	b.WriteByte('"')
	return b.String()
}

var keywords = map[string]tokKind{
	"and": tAnd, "or": tOr, "not": tNot, "has": tHas, "in": tIn, "true": tTrue, "false": tFalse,
}

// durationUnits are the suffixes a duration takes, in seconds.
var durationUnits = map[byte]float64{'s': 1, 'm': 60, 'h': 3600, 'd': 86400, 'w': 7 * 86400}

func isIdentStart(c byte) bool { return c == '_' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' }
func isIdentPart(c byte) bool  { return isIdentStart(c) || c >= '0' && c <= '9' || c == '.' || c == '-' }
func isDigit(c byte) bool      { return c >= '0' && c <= '9' }

// lex splits src into tokens.
func lex(src string) ([]token, error) {
	if len(src) > MaxQueryLen {
		return nil, &Error{Expr: src, Pos: MaxQueryLen, Msg: fmt.Sprintf("expression longer than %d bytes", MaxQueryLen)}
	}
	var out []token
	errAt := func(pos int, f string, a ...any) error { return &Error{Expr: src, Pos: pos, Msg: fmt.Sprintf(f, a...)} }
	i := 0
	for i < len(src) {
		c := src[i]
		switch {
		case c == ' ' || c == '\t' || c == '\n' || c == '\r':
			i++
		case c == '(':
			out = append(out, token{kind: tLParen, text: "(", pos: i})
			i++
		case c == ')':
			out = append(out, token{kind: tRParen, text: ")", pos: i})
			i++
		case c == '[':
			out = append(out, token{kind: tLBrack, text: "[", pos: i})
			i++
		case c == ']':
			out = append(out, token{kind: tRBrack, text: "]", pos: i})
			i++
		case c == ',':
			out = append(out, token{kind: tComma, text: ",", pos: i})
			i++
		case c == '"' || c == '\'':
			s, n, err := lexString(src, i)
			if err != nil {
				return nil, err
			}
			out = append(out, token{kind: tString, text: s, pos: i})
			i += n
		case c == '=' || c == '!' || c == '<' || c == '>' || c == '~':
			op := string(c)
			if i+1 < len(src) && (src[i+1] == '=' || c == '=' && src[i+1] == '~') {
				op += string(src[i+1])
			}
			switch op {
			case "==", "!=", "<", "<=", ">", ">=", "~", "=~":
			case "=":
				return nil, errAt(i, `"=" is not an operator; use "=="`)
			case "!":
				return nil, errAt(i, `"!" is not an operator; use "!=" or "not"`)
			default:
				return nil, errAt(i, "unknown operator %q", op)
			}
			out = append(out, token{kind: tOp, text: op, pos: i})
			i += len(op)
		case isDigit(c) || (c == '-' || c == '.') && i+1 < len(src) && (isDigit(src[i+1]) || src[i+1] == '.' && c == '-'):
			t, n, err := lexNumber(src, i)
			if err != nil {
				return nil, err
			}
			out = append(out, t)
			i += n
		case isIdentStart(c):
			j := i + 1
			for j < len(src) && isIdentPart(src[j]) {
				j++
			}
			if j < len(src) && src[j] == '%' { // mal%, good%
				j++
			}
			word := src[i:j]
			if k, ok := keywords[strings.ToLower(word)]; ok {
				out = append(out, token{kind: k, text: strings.ToLower(word), pos: i})
			} else {
				out = append(out, token{kind: tIdent, text: word, pos: i})
			}
			i = j
		default:
			r, _ := utf8.DecodeRuneInString(src[i:])
			return nil, errAt(i, "unexpected character %q", r)
		}
	}
	return append(out, token{kind: tEOF, pos: len(src)}), nil
}

// lexString reads a quoted string at src[i] ('"' or '\”) and returns its
// decoded text and length. Escapes: \" \' \\ \n \t \r.
func lexString(src string, i int) (string, int, error) {
	q := src[i]
	var b strings.Builder
	for j := i + 1; j < len(src); j++ {
		switch c := src[j]; c {
		case q:
			return b.String(), j + 1 - i, nil
		case '\\':
			if j+1 >= len(src) {
				return "", 0, &Error{Expr: src, Pos: j, Msg: "unfinished escape at end of string"}
			}
			j++
			switch e := src[j]; e {
			case '"', '\'', '\\':
				b.WriteByte(e)
			case 'n':
				b.WriteByte('\n')
			case 't':
				b.WriteByte('\t')
			case 'r':
				b.WriteByte('\r')
			default:
				return "", 0, &Error{Expr: src, Pos: j - 1, Msg: fmt.Sprintf(`unknown escape "\%c"`, e)}
			}
		default:
			b.WriteByte(c)
		}
	}
	return "", 0, &Error{Expr: src, Pos: i, Msg: "unterminated string"}
}

// lexNumber reads a number, or a duration (a number with a unit suffix
// s, m, h, d or w).
func lexNumber(src string, i int) (token, int, error) {
	j := i
	if src[j] == '-' {
		j++
	}
	for j < len(src) && (isDigit(src[j]) || src[j] == '.' || src[j] == '_') {
		j++
	}
	text := strings.ReplaceAll(src[i:j], "_", "")
	v, err := strconv.ParseFloat(text, 64)
	if err != nil {
		return token{}, 0, &Error{Expr: src, Pos: i, Msg: fmt.Sprintf("bad number %q", src[i:j])}
	}
	if j < len(src) {
		if u, ok := durationUnits[src[j]]; ok && (j+1 == len(src) || !isIdentPart(src[j+1])) {
			return token{kind: tDuration, text: src[i : j+1], num: v * u, pos: i}, j + 1 - i, nil
		}
		if isIdentStart(src[j]) {
			return token{}, 0, &Error{Expr: src, Pos: j, Msg: fmt.Sprintf("unexpected %q after number (durations take s, m, h, d or w)", string(src[j]))}
		}
	}
	return token{kind: tNumber, text: text, num: v, pos: i}, j - i, nil
}

// --- AST ---

// Node is a parsed expression. String prints it back in canonical form:
// Parse(n.String()) prints the same text again.
type Node interface {
	String() string
	pos() int
}

type (
	// Binary is "and" or "or".
	Binary struct {
		Op   string // "and", "or"
		L, R Node
		at   int
	}
	// Not negates X.
	Not struct {
		X  Node
		at int
	}
	// Cmp is field op value.
	Cmp struct {
		Field string
		Op    string
		Val   Value
		at    int
		valAt int
	}
	// Has is "has field".
	Has struct {
		Field string
		at    int
	}
	// In is "field in [v, …]".
	In struct {
		Field string
		Vals  []Value
		at    int
	}
	// Contains is `value in field` ("upx" in tags).
	Contains struct {
		Val     Value
		Field   string
		at      int
		fieldAt int
	}
	// Bare is a boolean field on its own ("carted", "not chaff"), short
	// for field == true.
	Bare struct {
		Field string
		at    int
	}
)

// ValueKind is the type of a literal.
type ValueKind uint8

const (
	VNumber ValueKind = iota
	VString
	VIdent // a bare word used as a value: kind == capa_rule
	VBool
	VDuration
)

// Value is a literal.
type Value struct {
	Kind ValueKind
	Num  float64 // number; duration in seconds
	Str  string  // string or ident text; a duration's source text
	Bool bool
	at   int
}

func (v Value) String() string {
	switch v.Kind {
	case VNumber:
		if v.Str != "" {
			return v.Str // the source text: "01" stays "01" where text is compared
		}
		return strconv.FormatFloat(v.Num, 'f', -1, 64)
	case VString:
		return Quote(v.Str)
	case VBool:
		return strconv.FormatBool(v.Bool)
	}
	return v.Str
}

func (n *Binary) String() string   { return paren(n.L, n.Op) + " " + n.Op + " " + paren(n.R, n.Op) }
func (n *Not) String() string      { return "not " + atom(n.X) }
func (n *Cmp) String() string      { return n.Field + " " + n.Op + " " + n.Val.String() }
func (n *Has) String() string      { return "has " + n.Field }
func (n *Contains) String() string { return n.Val.String() + " in " + n.Field }
func (n *Bare) String() string     { return n.Field }
func (n *In) String() string {
	parts := make([]string, len(n.Vals))
	for i, v := range n.Vals {
		parts[i] = v.String()
	}
	return n.Field + " in [" + strings.Join(parts, ", ") + "]"
}

func (n *Binary) pos() int   { return n.at }
func (n *Not) pos() int      { return n.at }
func (n *Cmp) pos() int      { return n.at }
func (n *Has) pos() int      { return n.at }
func (n *In) pos() int       { return n.at }
func (n *Contains) pos() int { return n.at }
func (n *Bare) pos() int     { return n.at }

// paren parenthesises an operand of op when printing it bare would change
// the grouping: an "or" under an "and" (and binds tighter).
func paren(n Node, op string) string {
	if b, ok := n.(*Binary); ok && b.Op != op && op == "and" {
		return "(" + n.String() + ")"
	}
	return n.String()
}

// atom parenthesises anything but a single term, for "not".
func atom(n Node) string {
	if _, ok := n.(*Binary); ok {
		return "(" + n.String() + ")"
	}
	return n.String()
}

// --- parser ---

// Parse parses a filter expression. The empty expression (only
// whitespace) is nil: it matches everything.
//
//	expr := or
//	or   := and { "or" and }
//	and  := term { "and" term }
//	term := ["not"] ( "(" expr ")" | field op value | "has" field
//	        | field "in" "[" value {"," value} "]" | value "in" field | field )
//
// An expr is terms joined by "and" | "or"; "and" binds
// tighter than "or", as in most query languages, and parentheses group.
func Parse(src string) (Node, error) {
	toks, err := lex(src)
	if err != nil {
		return nil, err
	}
	p := &parser{src: src, toks: toks}
	if p.peek().kind == tEOF {
		return nil, nil
	}
	n, err := p.or(0)
	if err != nil {
		return nil, err
	}
	if t := p.peek(); t.kind != tEOF {
		if t.kind == tRParen {
			return nil, p.errAt(t.pos, `unmatched ")"`)
		}
		return nil, p.errAt(t.pos, "expected \"and\" or \"or\" before %s", t.describe())
	}
	return n, nil
}

type parser struct {
	src  string
	toks []token
	i    int
}

func (p *parser) peek() token { return p.toks[p.i] }
func (p *parser) next() token {
	t := p.toks[p.i]
	if t.kind != tEOF {
		p.i++
	}
	return t
}

func (p *parser) errAt(pos int, f string, a ...any) error {
	return &Error{Expr: p.src, Pos: pos, Msg: fmt.Sprintf(f, a...)}
}

func (p *parser) or(depth int) (Node, error) {
	l, err := p.and(depth)
	if err != nil {
		return nil, err
	}
	for p.peek().kind == tOr {
		at := p.next().pos
		r, err := p.and(depth)
		if err != nil {
			return nil, err
		}
		l = &Binary{Op: "or", L: l, R: r, at: at}
	}
	return l, nil
}

func (p *parser) and(depth int) (Node, error) {
	l, err := p.term(depth)
	if err != nil {
		return nil, err
	}
	for p.peek().kind == tAnd {
		at := p.next().pos
		r, err := p.term(depth)
		if err != nil {
			return nil, err
		}
		l = &Binary{Op: "and", L: l, R: r, at: at}
	}
	return l, nil
}

func (p *parser) term(depth int) (Node, error) {
	if depth > maxDepth {
		return nil, p.errAt(p.peek().pos, "expression nested deeper than %d", maxDepth)
	}
	t := p.peek()
	switch t.kind {
	case tNot:
		p.next()
		x, err := p.term(depth + 1)
		if err != nil {
			return nil, err
		}
		return &Not{X: x, at: t.pos}, nil
	case tLParen:
		p.next()
		x, err := p.or(depth + 1)
		if err != nil {
			return nil, err
		}
		if c := p.peek(); c.kind != tRParen {
			return nil, p.errAt(c.pos, `expected ")" to close the "(" at col %d, found %s`, (&Error{Expr: p.src, Pos: t.pos}).Col(), c.describe())
		}
		p.next()
		return x, nil
	case tHas:
		p.next()
		f := p.next()
		if f.kind != tIdent {
			return nil, p.errAt(f.pos, `expected a field after "has", found %s`, f.describe())
		}
		return &Has{Field: f.text, at: t.pos}, nil
	case tIdent:
		return p.fieldTerm()
	case tNumber, tString, tDuration, tTrue, tFalse:
		// value "in" field
		v := p.value(p.next())
		if in := p.peek(); in.kind != tIn {
			return nil, p.errAt(in.pos, `expected "in" after the value %s (value in field), found %s`, t.describe(), in.describe())
		}
		p.next()
		f := p.next()
		if f.kind != tIdent {
			return nil, p.errAt(f.pos, `expected a field after "in", found %s`, f.describe())
		}
		return &Contains{Val: v, Field: f.text, at: t.pos, fieldAt: f.pos}, nil
	case tEOF:
		return nil, p.errAt(t.pos, "expected a condition, found end of expression")
	}
	return nil, p.errAt(t.pos, "expected a condition, found %s", t.describe())
}

// fieldTerm parses what can follow a field: an operator and a value,
// "in [ … ]", or nothing (a bare boolean field).
func (p *parser) fieldTerm() (Node, error) {
	f := p.next()
	switch t := p.peek(); t.kind {
	case tOp:
		p.next()
		vt := p.next()
		switch vt.kind {
		case tNumber, tString, tDuration, tTrue, tFalse, tIdent:
		default:
			return nil, p.errAt(vt.pos, "expected a value after %q, found %s", t.text, vt.describe())
		}
		return &Cmp{Field: f.text, Op: t.text, Val: p.value(vt), at: f.pos, valAt: vt.pos}, nil
	case tIn:
		p.next()
		if lb := p.next(); lb.kind != tLBrack {
			return nil, p.errAt(lb.pos, `expected "[" after "in", found %s`, lb.describe())
		}
		n := &In{Field: f.text, at: f.pos}
		for {
			vt := p.next()
			switch vt.kind {
			case tNumber, tString, tDuration, tTrue, tFalse, tIdent:
			case tRBrack:
				if len(n.Vals) == 0 {
					return nil, p.errAt(vt.pos, `empty list: "in" needs at least one value`)
				}
				return nil, p.errAt(vt.pos, `expected a value after ",", found "]"`)
			default:
				return nil, p.errAt(vt.pos, "expected a value in the list, found %s", vt.describe())
			}
			n.Vals = append(n.Vals, p.value(vt))
			switch sep := p.next(); sep.kind {
			case tComma:
				continue
			case tRBrack:
				return n, nil
			default:
				return nil, p.errAt(sep.pos, `expected "," or "]" in the list, found %s`, sep.describe())
			}
		}
	case tEOF, tAnd, tOr, tRParen:
		return &Bare{Field: f.text, at: f.pos}, nil
	default:
		return nil, p.errAt(t.pos, "expected an operator (== != < <= > >= ~ =~) or \"in\" after %q, found %s", f.text, t.describe())
	}
}

func (p *parser) value(t token) Value {
	switch t.kind {
	case tNumber:
		return Value{Kind: VNumber, Num: t.num, Str: t.text, at: t.pos}
	case tString:
		return Value{Kind: VString, Str: t.text, at: t.pos}
	case tDuration:
		return Value{Kind: VDuration, Num: t.num, Str: t.text, at: t.pos}
	case tTrue, tFalse:
		return Value{Kind: VBool, Bool: t.kind == tTrue, Str: t.text, at: t.pos}
	}
	return Value{Kind: VIdent, Str: t.text, at: t.pos}
}
