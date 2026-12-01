package profile

import (
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"staticbench/internal/chaff/verdict"
	"staticbench/internal/evidence"
	"staticbench/internal/session"
)

// Env is what a query reads besides the entry itself: the active sample
// tab's case and caches. A nil func reads as "nothing": an empty cart.
type Env struct {
	// Buffer is the sample; spans and matches count only its spans. Zero
	// counts every span.
	Buffer evidence.BufferID
	// Carted reports whether a key is in the detection cart of the
	// active tab's case (Case.Carted).
	Carted func(key string) bool
}

type pred func(e *session.Entry, env *Env) bool

// Filter is a compiled expression.
type Filter struct {
	node Node
	pred pred
}

// Compile parses and compiles src. An empty expression matches every
// entry.
func Compile(src string) (*Filter, error) {
	n, err := Parse(src)
	if err != nil {
		return nil, err
	}
	if n = dropGone(n); n == nil {
		return &Filter{}, nil
	}
	c := compiler{src: src}
	p, err := c.node(n)
	if err != nil {
		return nil, err
	}
	return &Filter{node: n, pred: p}, nil
}

// Match reports whether e passes. A nil or empty filter passes
// everything.
func (f *Filter) Match(e *session.Entry, env *Env) bool {
	if f == nil || f.pred == nil {
		return true
	}
	return f.pred(e, env)
}

// Empty reports whether the filter matches everything.
func (f *Filter) Empty() bool { return f == nil || f.node == nil }

// String is the canonical expression ("" for the empty filter).
func (f *Filter) String() string {
	if f == nil || f.node == nil {
		return ""
	}
	return f.node.String()
}

// --- fields ---

type ftype uint8

const (
	fStr ftype = iota
	fList
	fNum
	fBool
)

func (t ftype) String() string {
	return [...]string{"text", "list", "number", "boolean"}[t]
}

// field reads one property of an entry. ok is false when the entry does
// not have it: a comparison with a missing field is false whatever the
// operator (so "good != 0" is false for a string, which has no corpus
// prevalence, and "not good == 0" is true).
type field struct {
	typ  ftype
	str  func(*session.Entry, *Env) (string, bool)
	list func(*session.Entry, *Env) ([]string, bool)
	num  func(*session.Entry, *Env) (float64, bool)
	bool func(*session.Entry, *Env) (bool, bool)
}

// Fields are the query's field names in order, plus "meta.<name>".
var Fields = []string{
	"kind", "source", "ruleset", "key", "value", "meta.<name>", "tags", "section", "structure", "namespace",
	"mal", "good", "mal%", "good%", "matches", "spans",
	"chaff", "gw_files", "gw_cov", "carted",
}

func strField(f func(*session.Entry) (string, bool)) field {
	return field{typ: fStr, str: func(e *session.Entry, _ *Env) (string, bool) { return f(e) }}
}

func numField(f func(*session.Entry, *Env) (float64, bool)) field {
	return field{typ: fNum, num: f}
}

// prev is the entry's corpus prevalence, nil for kinds that are not
// indexed and for keys not yet resolved.
func prev(e *session.Entry) *evidence.Prevalence {
	if !session.Indexed(e.Kind) || !e.Resolved {
		return nil
	}
	return e.Prevalence
}

// Pct is n as a percentage of total; 0 for an empty corpus (n is then 0
// too, or the counts are inconsistent and read as everywhere).
func Pct(n, total int) float64 {
	if total <= 0 {
		if n > 0 {
			return 100
		}
		return 0
	}
	return float64(n) * 100 / float64(total)
}

var fieldTab = map[string]field{
	"kind":   strField(func(e *session.Entry) (string, bool) { return e.Kind.String(), true }),
	"source": strField(func(e *session.Entry) (string, bool) { return e.Source, true }),
	"ruleset": strField(func(e *session.Entry) (string, bool) {
		return e.Source, e.Kind == evidence.KindYaraRule
	}),
	"key":   strField(func(e *session.Entry) (string, bool) { return e.Key, true }),
	"value": strField(func(e *session.Entry) (string, bool) { return e.Value, true }),
	"namespace": strField(func(e *session.Entry) (string, bool) {
		if e.Kind != evidence.KindCapaRule {
			return "", false
		}
		ns, ok := e.Meta["namespace"]
		return ns, ok && ns != ""
	}),
	// tags is a rule's tags, or FLOSS's tags of a string ("#winapi",
	// over the string and its occurrences).
	"tags": {typ: fList, list: func(e *session.Entry, _ *Env) ([]string, bool) {
		switch e.Kind {
		case evidence.KindYaraRule:
			t := strings.Fields(e.Meta["tags"])
			return t, len(t) > 0
		case evidence.KindString:
			t := e.Tags()
			return t, len(t) > 0
		}
		return nil, false
	}},
	// section and structure are where FLOSS's layout put a string
	// (".text", "import table").
	"section": {typ: fList, list: func(e *session.Entry, _ *Env) ([]string, bool) {
		if e.Kind != evidence.KindString {
			return nil, false
		}
		t := e.Sections()
		return t, len(t) > 0
	}},
	"structure": {typ: fList, list: func(e *session.Entry, _ *Env) ([]string, bool) {
		if e.Kind != evidence.KindString {
			return nil, false
		}
		t := e.Structures()
		return t, len(t) > 0
	}},
	"mal": numField(func(e *session.Entry, _ *Env) (float64, bool) {
		if p := prev(e); p != nil {
			return float64(p.MalFiles), true
		}
		return 0, false
	}),
	"good": numField(func(e *session.Entry, _ *Env) (float64, bool) {
		if p := prev(e); p != nil {
			return float64(p.GoodFiles), true
		}
		return 0, false
	}),
	"mal%": numField(func(e *session.Entry, _ *Env) (float64, bool) {
		if p := prev(e); p != nil {
			return Pct(p.MalFiles, p.MalTotal), true
		}
		return 0, false
	}),
	"good%": numField(func(e *session.Entry, _ *Env) (float64, bool) {
		if p := prev(e); p != nil {
			return Pct(p.GoodFiles, p.GoodTotal), true
		}
		return 0, false
	}),
	"matches": numField(func(e *session.Entry, env *Env) (float64, bool) { return float64(matches(e, env)), true }),
	"spans":   numField(func(e *session.Entry, env *Env) (float64, bool) { return float64(spans(&e.Evidence, buf(env))), true }),
	"chaff": {typ: fBool, bool: func(e *session.Entry, _ *Env) (bool, bool) {
		if e.Kind != evidence.KindString || e.Chaff == nil {
			return false, false
		}
		// A string a deobfuscation built is never chaff to a filter:
		// "not chaff" keeps it.
		return e.Noise(), true
	}},
	"gw_files": numField(func(e *session.Entry, _ *Env) (float64, bool) {
		if e.Kind != evidence.KindString || e.Chaff == nil {
			return 0, false
		}
		switch c := e.Chaff; {
		case c.Verdict == verdict.ExactHit && c.Rare:
			return 0, false // in fewer than c.Below goodware files: count unknown
		case c.Verdict == verdict.ExactHit:
			return float64(c.Files), true
		}
		return 0, true // no exact hit
	}),
	"gw_cov": numField(func(e *session.Entry, _ *Env) (float64, bool) {
		if e.Kind != evidence.KindString || e.Chaff == nil || !e.Chaff.HasCoverage {
			return 0, false
		}
		return e.Chaff.Coverage, true
	}),
	// carted: the evidence is in the sample's detection cart.
	"carted": {typ: fBool, bool: func(e *session.Entry, env *Env) (bool, bool) {
		return env != nil && env.Carted != nil && env.Carted(e.Key), true
	}},
}

func buf(env *Env) evidence.BufferID {
	if env == nil {
		return evidence.BufferID{}
	}
	return env.Buffer
}

// spans counts the spans of e and its descendants in buffer b (every
// buffer when b is zero).
func spans(e *evidence.Evidence, b evidence.BufferID) int {
	n := 0
	if b == (evidence.BufferID{}) {
		n = len(e.Spans)
	} else {
		for i := range e.Spans {
			if e.Spans[i].BufferID == b {
				n++
			}
		}
	}
	for i := range e.Children {
		n += spans(&e.Children[i], b)
	}
	return n
}

// matches is the number of matches in this sample: for a rule, every
// pattern match (a child's uncapped Meta["matches"] when the adapter
// capped its spans), for a string its occurrences, else its spans.
func matches(e *session.Entry, env *Env) int {
	b := buf(env)
	switch e.Kind {
	case evidence.KindYaraRule, evidence.KindCapaRule:
		if len(e.Children) == 0 {
			return spans(&e.Evidence, b)
		}
		n := spans(&evidence.Evidence{Spans: e.Spans}, b)
		for i := range e.Children {
			c := &e.Children[i]
			if m, err := strconv.Atoi(c.Meta["matches"]); err == nil && m > 0 {
				n += m
			} else {
				n += spans(c, b)
			}
		}
		return n
	case evidence.KindString:
		if m, err := strconv.Atoi(e.Meta["occurrences"]); err == nil && m > 0 {
			return m
		}
	}
	return spans(&e.Evidence, b)
}

// lookupField resolves a field name, including meta.<name>.
func lookupField(name string) (field, bool) {
	if f, ok := fieldTab[name]; ok {
		return f, true
	}
	if m, ok := strings.CutPrefix(name, "meta."); ok && m != "" {
		return strField(func(e *session.Entry) (string, bool) {
			v, ok := e.Meta[m]
			return v, ok
		}), true
	}
	return field{}, false
}

// --- compiler ---

type compiler struct{ src string }

func (c *compiler) errAt(pos int, f string, a ...any) error {
	return &Error{Expr: c.src, Pos: pos, Msg: fmt.Sprintf(f, a...)}
}

func (c *compiler) field(name string, pos int) (field, error) {
	f, ok := lookupField(name)
	if !ok {
		if name == "flagged" { // a profile saved before flags were removed
			return field{}, c.errAt(pos, "%s", `"flagged" is gone with flags: use carted (in the detection cart)`)
		}
		msg := fmt.Sprintf("unknown field %q", name)
		if s := suggest(name); s != "" {
			msg += fmt.Sprintf(" (did you mean %s?)", s)
		} else {
			msg += " (fields: " + strings.Join(Fields, ", ") + ")"
		}
		return field{}, c.errAt(pos, "%s", msg)
	}
	return f, nil
}

func (c *compiler) node(n Node) (pred, error) {
	switch n := n.(type) {
	case *Binary:
		l, err := c.node(n.L)
		if err != nil {
			return nil, err
		}
		r, err := c.node(n.R)
		if err != nil {
			return nil, err
		}
		if n.Op == "and" {
			return func(e *session.Entry, env *Env) bool { return l(e, env) && r(e, env) }, nil
		}
		return func(e *session.Entry, env *Env) bool { return l(e, env) || r(e, env) }, nil
	case *Not:
		x, err := c.node(n.X)
		if err != nil {
			return nil, err
		}
		return func(e *session.Entry, env *Env) bool { return !x(e, env) }, nil
	case *Has:
		return c.has(n)
	case *Bare:
		f, err := c.field(n.Field, n.at)
		if err != nil {
			return nil, err
		}
		if f.typ != fBool {
			return nil, c.errAt(n.at, "%q is a %s field: compare it (%s == …) or test it with \"has %s\"", n.Field, f.typ, n.Field, n.Field)
		}
		return func(e *session.Entry, env *Env) bool { v, ok := f.bool(e, env); return ok && v }, nil
	case *Cmp:
		return c.cmp(n)
	case *In:
		return c.in(n)
	case *Contains:
		return c.contains(n)
	}
	return nil, c.errAt(n.pos(), "unsupported expression")
}

func (c *compiler) has(n *Has) (pred, error) {
	f, err := c.field(n.Field, n.at)
	if err != nil {
		return nil, err
	}
	switch f.typ {
	case fStr:
		return func(e *session.Entry, env *Env) bool { _, ok := f.str(e, env); return ok }, nil
	case fList:
		return func(e *session.Entry, env *Env) bool { _, ok := f.list(e, env); return ok }, nil
	case fNum:
		return func(e *session.Entry, env *Env) bool { _, ok := f.num(e, env); return ok }, nil
	}
	return func(e *session.Entry, env *Env) bool { _, ok := f.bool(e, env); return ok }, nil
}

// text is a value used where text is expected: strings, bare words and
// numbers (their source text, so meta.version == 2 compares "2").
func (c *compiler) text(v Value, ctx string) (string, error) {
	switch v.Kind {
	case VString, VIdent:
		return v.Str, nil
	case VNumber:
		if v.Str != "" {
			return v.Str, nil
		}
		return v.String(), nil
	}
	return "", c.errAt(v.at, "%s takes text, not %s", ctx, v.String())
}

// kindValue checks a kind name, so a typo is an error, not an empty view.
func (c *compiler) kindValue(v Value) (string, error) {
	s, err := c.text(v, "kind")
	if err != nil {
		return "", err
	}
	if _, err := evidence.ParseKind(s); err != nil {
		return "", c.errAt(v.at, "unknown kind %q (yara_rule, capa_rule, feature, string, region)", s)
	}
	return s, nil
}

func (c *compiler) number(v Value, field string) (float64, error) {
	switch v.Kind {
	case VNumber:
		return v.Num, nil
	case VDuration:
		return 0, c.errAt(v.at, "%q is a count, not a duration", field)
	}
	return 0, c.errAt(v.at, "%q is a number field: compare it with a number, not %s", field, v.String())
}

func (c *compiler) cmp(n *Cmp) (pred, error) {
	f, err := c.field(n.Field, n.at)
	if err != nil {
		return nil, err
	}
	switch f.typ {
	case fNum:
		want, err := c.number(n.Val, n.Field)
		if err != nil {
			return nil, err
		}
		test, err := c.numOp(n.Op, n.at, n.Field)
		if err != nil {
			return nil, err
		}
		return func(e *session.Entry, env *Env) bool {
			v, ok := f.num(e, env)
			return ok && test(v, want)
		}, nil
	case fBool:
		if n.Op != "==" && n.Op != "!=" {
			return nil, c.errAt(n.at, "%q is a boolean field: use == or !=, not %s", n.Field, n.Op)
		}
		if n.Val.Kind != VBool {
			return nil, c.errAt(n.valAt, "%q is a boolean field: compare it with true or false", n.Field)
		}
		want := n.Val.Bool == (n.Op == "==")
		return func(e *session.Entry, env *Env) bool { v, ok := f.bool(e, env); return ok && v == want }, nil
	}
	// Text and list fields.
	var want string
	if n.Field == "kind" && (n.Op == "==" || n.Op == "!=") {
		want, err = c.kindValue(n.Val)
	} else {
		want, err = c.text(n.Val, fmt.Sprintf("%q", n.Field))
	}
	if err != nil {
		return nil, err
	}
	var test func(string) bool
	switch n.Op {
	case "==", "!=":
		test = func(s string) bool { return s == want }
	case "~":
		g := compileGlob(want)
		test = g.match
	case "=~":
		re, err := regexp.Compile(want)
		if err != nil {
			return nil, c.errAt(n.valAt, "bad regular expression: %v", err)
		}
		test = re.MatchString
	default:
		return nil, c.errAt(n.at, "%q is a %s field: use == != ~ (glob) or =~ (regex), not %s", n.Field, f.typ, n.Op)
	}
	neg := n.Op == "!="
	if f.typ == fList {
		// A list matches when any element does; != when none equals.
		return func(e *session.Entry, env *Env) bool {
			vs, ok := f.list(e, env)
			if !ok {
				return false
			}
			return slices.ContainsFunc(vs, test) != neg
		}, nil
	}
	return func(e *session.Entry, env *Env) bool {
		s, ok := f.str(e, env)
		return ok && test(s) != neg
	}, nil
}

func (c *compiler) numOp(op string, pos int, field string) (func(a, b float64) bool, error) {
	switch op {
	case "==":
		return func(a, b float64) bool { return a == b }, nil
	case "!=":
		return func(a, b float64) bool { return a != b }, nil
	case "<":
		return func(a, b float64) bool { return a < b }, nil
	case "<=":
		return func(a, b float64) bool { return a <= b }, nil
	case ">":
		return func(a, b float64) bool { return a > b }, nil
	case ">=":
		return func(a, b float64) bool { return a >= b }, nil
	}
	return nil, c.errAt(pos, "%q is a number field: %s works on text", field, op)
}

func (c *compiler) in(n *In) (pred, error) {
	f, err := c.field(n.Field, n.at)
	if err != nil {
		return nil, err
	}
	switch f.typ {
	case fNum:
		set := make([]float64, 0, len(n.Vals))
		for _, v := range n.Vals {
			x, err := c.number(v, n.Field)
			if err != nil {
				return nil, err
			}
			set = append(set, x)
		}
		return func(e *session.Entry, env *Env) bool {
			v, ok := f.num(e, env)
			return ok && slices.Contains(set, v)
		}, nil
	case fBool:
		return nil, c.errAt(n.at, "%q is a boolean field: use == true or == false", n.Field)
	}
	set := make(map[string]bool, len(n.Vals))
	for _, v := range n.Vals {
		var s string
		if n.Field == "kind" {
			s, err = c.kindValue(v)
		} else {
			s, err = c.text(v, fmt.Sprintf("%q", n.Field))
		}
		if err != nil {
			return nil, err
		}
		set[s] = true
	}
	if f.typ == fList {
		return func(e *session.Entry, env *Env) bool {
			vs, ok := f.list(e, env)
			return ok && slices.ContainsFunc(vs, func(s string) bool { return set[s] })
		}, nil
	}
	return func(e *session.Entry, env *Env) bool { s, ok := f.str(e, env); return ok && set[s] }, nil
}

// contains is `value in field`: list membership, or a substring of a text
// field ("loader" in value).
func (c *compiler) contains(n *Contains) (pred, error) {
	f, err := c.field(n.Field, n.fieldAt)
	if err != nil {
		return nil, err
	}
	want, err := c.text(n.Val, "\"in\"")
	if err != nil {
		return nil, err
	}
	switch f.typ {
	case fList:
		return func(e *session.Entry, env *Env) bool {
			vs, ok := f.list(e, env)
			return ok && slices.Contains(vs, want)
		}, nil
	case fStr:
		return func(e *session.Entry, env *Env) bool {
			s, ok := f.str(e, env)
			return ok && strings.Contains(s, want)
		}, nil
	}
	return nil, c.errAt(n.at, "%q is a %s field: value in field needs a list or text field", n.Field, f.typ)
}

// --- glob ---

// glob is a case-insensitive pattern where * matches any run of
// characters (including "/", so "anti-analysis/*" matches nested
// namespaces) and ? one character.
type glob struct{ pat []rune }

func compileGlob(p string) glob { return glob{pat: []rune(strings.ToLower(p))} }

func (g glob) match(s string) bool {
	str := []rune(strings.ToLower(s))
	p := g.pat
	// Iterative wildcard match with one backtrack point (linear for
	// patterns of * and ?).
	pi, si, star, mark := 0, 0, -1, 0
	for si < len(str) {
		switch {
		case pi < len(p) && (p[pi] == '?' || p[pi] == str[si]):
			pi++
			si++
		case pi < len(p) && p[pi] == '*':
			star, mark = pi, si
			pi++
		case star >= 0:
			pi = star + 1
			mark++
			si = mark
		default:
			return false
		}
	}
	for pi < len(p) && p[pi] == '*' {
		pi++
	}
	return pi == len(p)
}

// --- suggestions ---

// suggest is the known field closest to name, when it is close.
func suggest(name string) string {
	best, bd := "", 3
	for _, f := range Fields {
		if f == "meta.<name>" {
			continue
		}
		if d := editDistance(name, f); d < bd {
			best, bd = f, d
		}
	}
	return best
}

func editDistance(a, b string) int {
	if len(a) > 64 || len(b) > 64 {
		return 99
	}
	prev := make([]int, len(b)+1)
	cur := make([]int, len(b)+1)
	for j := range prev {
		prev[j] = j
	}
	for i := 1; i <= len(a); i++ {
		cur[0] = i
		for j := 1; j <= len(b); j++ {
			cost := 1
			if a[i-1] == b[j-1] {
				cost = 0
			}
			cur[j] = min(prev[j]+1, cur[j-1]+1, prev[j-1]+cost)
		}
		prev, cur = cur, prev
	}
	return prev[len(b)]
}

// Keeps reports whether the filter can keep an entry of kind k. It is
// false only when the filter's kind clauses rule out every entry of the
// kind, whatever else the entry is: "kind == string and not chaff" keeps
// no feature.
func (f *Filter) Keeps(k evidence.Kind) bool {
	if f == nil || f.node == nil {
		return true
	}
	return kindTruth(f.node, k) != no
}

// A clause's truth for every entry of one kind: it holds, it fails, or
// it depends on the entry.
const (
	no = iota
	yes
	depends
)

func kindTruth(n Node, k evidence.Kind) int {
	is := func(v Value) bool {
		got, err := evidence.ParseKind(v.Str)
		return err == nil && got == k
	}
	truth := func(b bool) int {
		if b {
			return yes
		}
		return no
	}
	switch n := n.(type) {
	case *Binary:
		l, r := kindTruth(n.L, k), kindTruth(n.R, k)
		switch {
		case n.Op == "and" && (l == no || r == no), n.Op == "or" && l == no && r == no:
			return no
		case n.Op == "and" && l == yes && r == yes, n.Op == "or" && (l == yes || r == yes):
			return yes
		}
	case *Not:
		switch kindTruth(n.X, k) {
		case yes:
			return no
		case no:
			return yes
		}
	case *Cmp:
		if n.Field == "kind" && (n.Op == "==" || n.Op == "!=") {
			return truth(is(n.Val) == (n.Op == "=="))
		}
	case *In:
		if n.Field == "kind" {
			return truth(slices.ContainsFunc(n.Vals, is))
		}
	case *Bare:
		// The cart takes no rule's match, so "carted" keeps no YARA-X
		// row: "in cart" is not offered on that section.
		if n.Field == "carted" && k == evidence.KindYaraRule {
			return no
		}
	}
	return depends
}

// For reports whether p can list evidence of kind k: its filter does not
// rule the kind out, and it shows the kind's rows at all (capa,
// features). A profile that is not for a section's kind is not offered
// there: a strings-only profile on FEATURES would only empty it.
func (p *Profile) For(k evidence.Kind) bool {
	switch {
	case k == evidence.KindCapaRule && !p.Capa, k == evidence.KindFeature && !p.Features:
		return false
	}
	f, err := Compile(p.Filter)
	return err != nil || f.Keeps(k)
}
