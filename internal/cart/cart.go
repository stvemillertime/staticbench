// Package cart is the detection cart:
// every item of the case (an evidence.CartItem) becomes one cart
// item, and each item renders the YARA-X it contributes to a rule — a
// string ($sN), a hex pattern ($hN), a byte-blob or module-feature
// condition. A YARA-X rule's match is no cart item: Build renders one
// only as the rule's text, for "copy as YARA-X" on its row.
//
// The package is pure: the shell hands Build the cart items, the evidence they
// point at, a byte reader for the sample and the rule sources it has
// loaded, and gets the items back. Nothing here does I/O or hashing of
// large spans; selection keys (region:sel:<sha256>) and rule sources are
// produced by the shell off the UI goroutine and passed in.
package cart

import (
	"cmp"
	"encoding/binary"
	"fmt"
	"slices"
	"strings"
	"unicode/utf16"

	"staticbench/internal/evidence"
)

// MaxHex is the longest span that becomes a hex pattern. Longer spans are
// byte blobs, matched by a hash condition at their offset
// (the probe table's "byte blob over 256 bytes").
const MaxHex = 256

// minAtom is the shortest pattern YARA-X can pick a useful atom from.
const minAtom = 4

// Kind is a cart item's type.
type Kind uint8

const (
	KindString  Kind = iota + 1 // $sN = "..."
	KindHex                     // $hN = { ... }
	KindBlob                    // hash.sha256(off, len) == "..."
	KindFeature                 // a module condition
	KindRule                    // an existing YARA-X rule's text: what y copies from its match (the cart holds none)
	KindCapa                    // capa-derived: waits for capa
	KindOther                   // put in the cart but not detection content
)

var kindNames = map[Kind]string{
	KindString: "string", KindHex: "hex", KindBlob: "blob", KindFeature: "feature",
	KindRule: "rule", KindCapa: "capa", KindOther: "other",
}

func (k Kind) String() string { return cmp.Or(kindNames[k], "?") }

// Section is where an item goes in a rule.
type Section uint8

const (
	SecStrings   Section = iota // strings:
	SecCondition                // condition:
	SecRule                     // a whole rule
	SecNone                     // nothing yet (pending or a problem)
)

// Item is one cart item.
type Item struct {
	ID   evidence.CartID
	Kind Kind
	Key  string         // the carted evidence key (region:sel:… once hashed)
	Span *evidence.Span // the bytes it came from, when it has some
	Var  string         // "$s1", "$h2"; "" for conditions and rules
	// Short is the tray's label ("$s1 krnl32", "imphash", "MAL_X").
	Short string
	// Snippet is the YARA-X text: a string definition, a condition or a
	// whole rule. Empty while Pending or with a Problem.
	Snippet string
	// Body is a string or hex item's pattern without its variable or
	// modifiers ("\"krnl32.dll\"", "{ 4D 5A }"); Mods are its modifiers
	// as rendered ("ascii", "wide"); the wizard tunes them.
	Body string
	Mods []string
	// FLOSS is a FLOSS string's type ("stack", "tight", "decoded"); "" for
	// a static string.
	FLOSS   string
	Pending string // "hashing…", "loading rule source…"
	Problem string // why it cannot become YARA-X
	Warn    string // it renders, but the wizard should look at it
	Note    string // the item's note
	// Hood is the function neighborhood the item came with:
	// the item's Hood. Items with the same Hood are one candidate set.
	Hood string
}

// Section is where the item's snippet goes.
func (it Item) Section() Section {
	switch {
	case it.Snippet == "":
		return SecNone
	case it.Kind == KindString || it.Kind == KindHex:
		return SecStrings
	case it.Kind == KindRule:
		return SecRule
	}
	return SecCondition
}

// RuleSource is an existing rule's text, read from its rule set.
type RuleSource struct {
	Text string // the rule exactly as written, from its first token to its closing brace
	File string // the file in the set ("loaderx/a.yar")
	Line int
}

// Env is what Build reads about the sample.
type Env struct {
	// Sample is the case's sample; spans in other buffers (a pivot
	// sample's cart item) are not detection content.
	Sample evidence.BufferID
	// Size is the sample's size; spans beyond it are a problem.
	Size int64
	// Evidence looks a key up in the sample's evidence store.
	Evidence func(key string) (*evidence.Evidence, bool)
	// Read returns the bytes of a span of the sample (at most MaxHex are
	// asked for); false when it is out of range.
	Read func(evidence.Span) ([]byte, bool)
	// Rule is an existing rule's source: pending while it loads, err when
	// it cannot be read.
	Rule func(key string) (src *RuleSource, pending bool, err string)
	// Imports are the prelude's modules (DefaultImports when nil).
	Imports []string
	// Masked writes code as disasm-masked hex at a masking level:
	// the pattern with its braces, a note (what
	// was wildcarded) and false with the reason when a span cannot be
	// decoded (no architecture, not code). Several spans, in file order,
	// are one pattern with a jump over what lies between two of them.
	// nil: masked cart items are a problem.
	Masked func(sps []evidence.Span, level string) (hex, note string, ok bool)
}

// FrameMask is the masking level of a stack string's instructions
// (codesig.MaskFrame): displacements and addresses wildcarded, the
// immediates, which are its characters, kept.
const FrameMask = "frame"

// MaxMasked is the longest span that becomes disasm-masked hex: a masked
// pattern is not a blob, so it may exceed MaxHex, up to the code
// signature's limit (codesig.MaxBytes).
const MaxMasked = 2048

// DefaultImports are the default prelude's modules (rulesets.DefaultPrelude).
var DefaultImports = []string{"pe", "elf", "macho", "dotnet", "math", "hash", "time"}

// Build makes one item per cart item, in the order given (the case's
// cart item order, which is ID order). Variables are numbered per kind in that
// order; a pattern equal to an earlier item's reuses its variable and says
// so.
func Build(picked []evidence.CartItem, env Env) []Item {
	if env.Imports == nil {
		env.Imports = DefaultImports
	}
	var items []Item
	ns, nh := 0, 0
	seen := map[string]Item{} // pattern body → first item
	for i := range picked {
		f := &picked[i]
		it := build(f, env)
		if it.Kind == KindString || it.Kind == KindHex {
			if it.Snippet != "" {
				if first, dup := seen[it.Snippet]; dup {
					it.Var = first.Var
					it.Warn = joinWarn(it.Warn, "same pattern as "+first.ID.String())
					it.Snippet = it.Var + " = " + it.Snippet
					it.Short = it.Var + " " + it.Short
					items = append(items, it)
					continue
				}
				body := it.Snippet
				if it.Kind == KindString {
					ns++
					it.Var = fmt.Sprintf("$s%d", ns)
				} else {
					nh++
					it.Var = fmt.Sprintf("$h%d", nh)
				}
				it.Snippet = it.Var + " = " + body
				seen[body] = it
			}
			it.Short = strings.TrimSpace(it.Var + " " + it.Short)
		}
		items = append(items, it)
	}
	return items
}

func joinWarn(a, b string) string {
	if a == "" {
		return b
	}
	return a + "; " + b
}

// build renders one cart item; for strings and hex the snippet is the pattern
// without its "$x = " (Build numbers them).
func build(f *evidence.CartItem, env Env) Item {
	it := Item{ID: f.ID, Key: f.Key, Span: f.Span, Note: f.Note, Hood: f.Hood}
	if sp := f.Span; sp != nil && sp.BufferID != env.Sample {
		it.Kind, it.Problem = KindOther, "bytes of another sample are not detection content"
		it.Short = "sample"
		return it
	}
	var ev *evidence.Evidence
	if f.Key != "" && env.Evidence != nil {
		ev, _ = env.Evidence(f.Key)
	}
	var k evidence.Key
	if f.Key != "" {
		var err error
		if k, err = evidence.ParseKey(f.Key); err != nil {
			it.Kind, it.Problem = KindOther, "bad key: "+err.Error()
			return it
		}
	}
	switch {
	case f.Mask != "" && (f.Key == "" || k.Kind == evidence.KindRegion):
		return maskedItem(it, f.Mask, f.Parts, env)
	case f.Key == "" || k.Kind == evidence.KindRegion:
		return bytesItem(it, k, ev, env)
	case k.Kind == evidence.KindString:
		return stringItem(it, ev, env)
	case k.Kind == evidence.KindFeature:
		return featureItem(it, k, ev, env)
	case k.Kind == evidence.KindYaraRule:
		return ruleItem(it, k, env)
	case k.Kind == evidence.KindCapaRule:
		it.Kind, it.Short = KindCapa, "capa "+k.Name
		it.Problem = "a capa match cannot be made a rule condition yet"
		return it
	}
	it.Kind, it.Problem = KindOther, "not detection content"
	return it
}

// bytesItem is a selection, a byte, a structure node or a region: a hex
// pattern up to MaxHex bytes, a hash-condition blob beyond.
func bytesItem(it Item, k evidence.Key, ev *evidence.Evidence, env Env) Item {
	sp := it.Span
	if sp == nil && ev != nil && len(ev.Spans) > 0 {
		sp = &ev.Spans[0]
		it.Span = sp
	}
	if sp == nil {
		it.Kind, it.Pending = KindBlob, "waiting for the region's evidence"
		it.Short = "region"
		return it
	}
	if sp.Length <= 0 {
		it.Kind, it.Problem, it.Short = KindOther, "an empty span", "empty"
		return it
	}
	if env.Size > 0 && !sp.Valid(env.Size) {
		it.Kind, it.Problem, it.Short = KindOther, "the span is outside the sample", "span"
		return it
	}
	if sp.Length > MaxHex {
		it.Kind = KindBlob
		it.Short = fmt.Sprintf("blob %s", sizeLabel(sp.Length))
		if k.Kind != evidence.KindRegion || len(k.Digest) != 32 {
			it.Pending = "hashing…"
			return it
		}
		it.Snippet = fmt.Sprintf("hash.sha256(%#x, %d) == %q", sp.Offset, sp.Length, fmt.Sprintf("%x", k.Digest))
		it.Warn = "exact bytes at a fixed offset: matches only this layout"
		return it
	}
	it.Kind = KindHex
	var b []byte
	ok := false
	if env.Read != nil {
		b, ok = env.Read(*sp)
	}
	if !ok {
		it.Problem = "the span is outside the sample"
		return it
	}
	it.Snippet = HexPattern(b)
	it.Body = it.Snippet
	it.Short = shortHex(b)
	if len(b) < minAtom {
		it.Warn = fmt.Sprintf("%d bytes: too short for a good atom (YARA-X wants %d or more)", len(b), minAtom)
	}
	return it
}

// maskedItem is a span of code as disasm-masked hex
// (code bytes with immediates, displacements and relative branch
// targets masked as ?? by the instruction normalizer). With parts (a
// function's blocks, the marked ones) only those are written, and what
// lies between two of them is a jump: the span's
// padding and the blocks left out were bytes of the pattern before.
func maskedItem(it Item, level string, parts []evidence.Span, env Env) Item {
	it.Kind = KindHex
	sp := it.Span
	if sp == nil || sp.Length <= 0 {
		it.Kind, it.Problem, it.Short = KindOther, "an empty span", "empty"
		return it
	}
	if len(parts) == 0 {
		parts = []evidence.Span{*sp}
	}
	for i, p := range parts {
		if p.BufferID != sp.BufferID || p.Length <= 0 || p.Offset < sp.Offset || p.End() > sp.End() ||
			i > 0 && p.Offset < parts[i-1].End() {
			it.Problem, it.Short = "the item's parts are not inside its span, in order", "masked"
			return it
		}
	}
	// Code further on than a pattern's jump reaches (a function's cold
	// part, at the far end of the section) is left out, and said.
	parts, left := near(parts)
	size := spanBytes(parts)
	switch {
	case env.Size > 0 && !sp.Valid(env.Size):
		it.Problem, it.Short = "the span is outside the sample", "span"
		return it
	case size > MaxMasked:
		it.Problem, it.Short = fmt.Sprintf("%s of code: masked hex takes at most %d bytes (mark blocks with g v)", sizeLabel(size), MaxMasked), "masked"
		return it
	case env.Masked == nil:
		it.Problem, it.Short = "disasm-masked hex needs the native parse and a decoder", "masked"
		return it
	}
	hex, note, ok := env.Masked(parts, level)
	if !ok {
		it.Problem, it.Short = note, "masked"
		return it
	}
	it.Snippet, it.Body = hex, hex
	it.Short = fmt.Sprintf("masked %s", sizeLabel(size))
	it.Warn = "disasm-masked (" + level + "): " + note
	if left > 0 {
		it.Warn += fmt.Sprintf("; %s of the code %s not in it: more than %d bytes from the rest (g y's rule has every part, as strings of its own)",
			sizeLabel(left), isAre(left), MaxMasked)
	}
	return it
}

// near is the run of parts with the most bytes in which no part starts
// more than MaxMasked bytes after the one before it ends (a jump that
// long is no pattern), and how many bytes the others hold.
func near(parts []evidence.Span) (kept []evidence.Span, left int64) {
	best, bestN := parts, int64(-1)
	for i := 0; i < len(parts); {
		j := i + 1
		for j < len(parts) && parts[j].Offset-parts[j-1].End() <= MaxMasked {
			j++
		}
		if n := spanBytes(parts[i:j]); n > bestN {
			best, bestN = parts[i:j], n
		}
		i = j
	}
	return best, spanBytes(parts) - max(bestN, 0)
}

func isAre(n int64) string {
	if n == 1 {
		return "is"
	}
	return "are"
}

func sizeLabel(n int64) string {
	switch {
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MB", float64(n)/(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%.1f KB", float64(n)/(1<<10))
	}
	return fmt.Sprintf("%d B", n)
}

// stringItem renders a string: the literal with ascii or wide, or a hex
// pattern of its UTF-16LE bytes when the text is not plain ASCII. A
// string only a deobfuscation built, whose building instructions are
// known, is those instructions' bytes (builtItem).
func stringItem(it Item, ev *evidence.Evidence, env Env) Item {
	it.Kind = KindString
	if ev == nil {
		it.Pending, it.Short = "waiting for the string's evidence", "string"
		return it
	}
	text, enc := ev.Value, ev.Meta["encoding"]
	it.Short = shortText(text)
	switch enc {
	case evidence.EncUTF16LE:
		if isASCII(text) {
			it.Body, it.Mods = Quote([]byte(text)), []string{"wide"}
		} else {
			it.Body = HexPattern(utf16le(text))
			it.Warn = "non-ASCII wide text: written as its UTF-16LE bytes"
		}
	case evidence.EncASCII:
		it.Body, it.Mods = Quote([]byte(text)), []string{"ascii"}
	default: // utf-8 and anything else: the bytes as found
		it.Body = Quote([]byte(text))
	}
	it.Snippet = strings.Join(append([]string{it.Body}, it.Mods...), " ")
	// A string the file holds as is (a static one, FLOSS's among them)
	// is a static string, however else it was found.
	if typ := ev.StringType(); !ev.InFile() {
		it.FLOSS = typ
		if b, ok := builtItem(it, ev, env); ok {
			return b
		}
		it.Warn = joinWarn(it.Warn, "FLOSS "+typ+" string: the plaintext is not in the file as is (the wizard picks xor/base64)")
	}
	return it
}

// builtItem is a stack or tight string as the bytes of the instructions
// that build it: the plaintext is not in the file,
// so the literal matches nothing, and these bytes hold its characters
// in the instructions' immediates.
//
// It writes every run of instructions the string was built by
// (evidence.BuildParts), as one pattern with a jump between two runs:
// a string two runs built, or whose head an
// SSE load brought, was its first span alone. The bytes the file's data
// holds lie elsewhere in the file and cannot be in that pattern: they
// are the item whose span is theirs (BuiltData, which c adds with the
// string). An item with a span of its own that is one of the string's
// writes that span.
//
// Instructions are written masked at FrameMask:
// a stack offset or an address in them is
// this build's, and a rule holding it misses the next. When they cannot
// be masked (no decoder, not code, too little left fixed: the store of
// an SSE register holds nothing of the string) the item is the string's
// first bytes in the file's data, if it has some, else the exact bytes
// of the first run when no longer than MaxHex. Bytes of the file's data
// are always exact.
//
// It is false, and the item stays the plaintext with its warning, when
// no build span is known (FLOSS names one byte, or the call to the
// decoder is all that was found), when it is too long, or when it
// cannot be read.
func builtItem(it Item, ev *evidence.Evidence, env Env) (Item, bool) {
	code, data := ev.BuildParts()
	if f := it.Span; f != nil && f.Length > 1 && !strings.HasSuffix(f.Label, evidence.AtCall) {
		// The call to a decoder holds nothing of the string (evidence.AtCall).
		for i := range ev.Children {
			if !slices.Contains(ev.Children[i].Spans, *f) {
				continue
			}
			if strings.HasSuffix(f.Label, evidence.FromData) {
				code, data = nil, []evidence.Span{*f}
			} else {
				code, data = []evidence.Span{*f}, nil
			}
		}
	}
	if it.FLOSS == evidence.Copied {
		// Plain text the function copies: every span is the file's data.
		code, data = nil, slices.Concat(code, data)
	}
	usable := func(sps []evidence.Span) bool {
		for _, sp := range sps {
			if sp.BufferID != env.Sample || env.Size > 0 && !sp.Valid(env.Size) {
				return false
			}
		}
		return len(sps) > 0
	}
	if env.Read == nil || !usable(slices.Concat(code, data)) {
		return it, false
	}
	short := cmp.Or(it.FLOSS, "stack") + " " + shortText(ev.Value)
	text := Quote([]byte(shortText(ev.Value)))
	hex, note, masked := maskedBuild(code, env)
	if len(data) > 0 && !masked {
		// No instructions, or none worth a pattern (the store of an SSE
		// register is the same five bytes everywhere): the data.
		sp := data[0]
		b, ok := env.Read(sp)
		if !ok || sp.Length > MaxHex || len(b) < minAtom {
			return it, false
		}
		it.Kind, it.Span, it.Mods = KindHex, &sp, nil
		it.Body = HexPattern(b)
		it.Snippet = it.Body
		it.Short = short
		it.Warn = fmt.Sprintf("the %d bytes of the file's data that %s is built from, as the file holds them (under a key, if the string has one)", len(b), text)
		if it.FLOSS == evidence.Copied {
			// Plain text the function copies: these
			// bytes are it, or one of the pieces it was joined from.
			it.Warn = fmt.Sprintf("the %d bytes of the file's data that %s was copied from: plain text, part of a longer string there (one piece of it, if it was joined from several)", len(b), text)
		}
		return it, true
	}
	runs := ""
	if masked {
		// Instructions: what the next build changes is wildcarded.
		if len(code) > 1 {
			runs = fmt.Sprintf(" in %d runs,", len(code))
		}
		// What the pattern does not hold: the part the file's data has.
		rest := ""
		if n := spanBytes(data); n > 0 {
			rest = fmt.Sprintf("; the %d bytes of it the code takes from the file's data @%#x are not in this pattern: c on the string adds them as an item of their own", n, data[0].Offset)
		}
		first := code[0]
		it.Kind, it.Span, it.Mods = KindHex, &first, nil
		it.Body = hex
		it.Snippet = it.Body
		it.Short = short
		it.Warn = fmt.Sprintf("the instructions that build %s,%s their stack offsets and addresses wildcarded and what is between them skipped (%s); the registers and the order of the stores are this build's (Mutations writes the loose forms)%s",
			text, runs, note, rest)
		return it, true
	}
	sp := code[0]
	b, ok := env.Read(sp)
	if !ok || sp.Length > MaxHex || len(b) < minAtom {
		return it, false
	}
	it.Kind, it.Span, it.Mods = KindHex, &sp, nil
	it.Body = HexPattern(b)
	it.Snippet = it.Body
	it.Short = short
	if len(code) > 1 {
		runs = fmt.Sprintf(" (the first of the %d runs that build it: they could not be masked and joined)", len(code))
	}
	it.Warn = fmt.Sprintf("the %d bytes of the instructions that build %s%s: exact, with this build's registers and stack offsets (Mutations writes the loose forms)",
		len(b), text, runs)
	return it, true
}

// maskedBuild is the runs of instructions that build a string as one
// masked pattern (Env.Masked at FrameMask); false when there are none,
// no masker, too much code, or too little of it left fixed.
func maskedBuild(code []evidence.Span, env Env) (hex, note string, ok bool) {
	if len(code) == 0 || env.Masked == nil || spanBytes(code) > MaxMasked {
		return "", "", false
	}
	return env.Masked(code, FrameMask)
}

// BuiltData are the spans of a built string's bytes in the file's data
// that its own item does not write (builtItem): each is one more cart
// item, on the string's key with that span. They are all of them when
// the item is the instructions, the rest when it is the first of them
// (no instructions worth a pattern), and none for a string the file
// holds as is or a copy of plain text.
func BuiltData(ev *evidence.Evidence, env Env) []evidence.Span {
	if ev == nil || ev.Kind != evidence.KindString || ev.InFile() || ev.StringType() == evidence.Copied {
		return nil
	}
	code, data := ev.BuildParts()
	if len(data) == 0 {
		return nil
	}
	if _, _, ok := maskedBuild(code, env); !ok {
		return data[1:]
	}
	return data
}

func spanBytes(sps []evidence.Span) (n int64) {
	for _, sp := range sps {
		n += sp.Length
	}
	return n
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

func utf16le(s string) []byte {
	units := utf16.Encode([]rune(s))
	out := make([]byte, 0, 2*len(units))
	for _, u := range units {
		out = binary.LittleEndian.AppendUint16(out, u)
	}
	return out
}

// ruleItem copies an existing rule.
func ruleItem(it Item, k evidence.Key, env Env) Item {
	it.Kind, it.Short = KindRule, k.Name
	if env.Rule == nil {
		it.Problem = "rule sources are not available (no staticbench home)"
		return it
	}
	src, pending, err := env.Rule(it.Key)
	switch {
	case pending:
		it.Pending = "loading rule source…"
	case err != "":
		it.Problem = err
	case src != nil:
		it.Snippet = fmt.Sprintf("// copy of %s (%s:%d)\n%s", it.Key, src.File, src.Line, src.Text)
	default:
		it.Pending = "loading rule source…"
	}
	return it
}

// --- literals ---

const upperHex = "0123456789ABCDEF"

// HexPattern is "{ 4D 5A 90 00 }".
func HexPattern(b []byte) string {
	var s strings.Builder
	s.Grow(3*len(b) + 4)
	s.WriteString("{ ")
	for _, c := range b {
		s.WriteByte(upperHex[c>>4])
		s.WriteByte(upperHex[c&15])
		s.WriteByte(' ')
	}
	s.WriteByte('}')
	return s.String()
}

// Quote is a YARA-X text string literal: printable ASCII as is, \" \\
// \t \n \r escaped, every other byte as \xHH.
func Quote(b []byte) string {
	var s strings.Builder
	s.Grow(len(b) + 2)
	s.WriteByte('"')
	for _, c := range b {
		switch {
		case c == '"' || c == '\\':
			s.WriteByte('\\')
			s.WriteByte(c)
		case c == '\t':
			s.WriteString(`\t`)
		case c == '\n':
			s.WriteString(`\n`)
		case c == '\r':
			s.WriteString(`\r`)
		case c >= 0x20 && c < 0x7f:
			s.WriteByte(c)
		default:
			s.WriteString(`\x`)
			s.WriteByte(upperHex[c>>4])
			s.WriteByte(upperHex[c&15])
		}
	}
	s.WriteByte('"')
	return s.String()
}

// shortText is a string's tray label: its first 12 characters.
func shortText(s string) string {
	r := []rune(s)
	if len(r) > 12 {
		return string(r[:11]) + "…"
	}
	return s
}

func shortHex(b []byte) string {
	n := min(len(b), 4)
	s := strings.ReplaceAll(strings.TrimSuffix(strings.TrimPrefix(HexPattern(b[:n]), "{ "), " }"), " ", "")
	if len(b) > n {
		s += "…"
	}
	return s
}

// Hoods are the distinct neighborhoods the items came with, in order.
func Hoods(items []Item) []string {
	var out []string
	for _, it := range items {
		if it.Hood != "" && !slices.Contains(out, it.Hood) {
			out = append(out, it.Hood)
		}
	}
	return out
}

// Summary is the tray's list: the items' short labels, comma-separated,
// in order.
func Summary(items []Item) string {
	parts := make([]string, 0, len(items))
	for _, it := range items {
		parts = append(parts, it.Short)
	}
	return strings.Join(parts, ", ")
}
