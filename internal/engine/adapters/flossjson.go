package adapters

import (
	"cmp"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"

	"staticbench/internal/addr"
	"staticbench/internal/evidence"
	"staticbench/internal/parsers/obj"
	"staticbench/internal/strx"
)

// FLOSSDoc is the part of FLOSS's JSON result document (floss/results.py
// ResultDocument, FLOSS 3.2.0 and 4.0.0a2) the adapter reads. Unknown
// fields are ignored, so additions upstream do not break parsing, and a
// field a version lacks stays empty: 3.x has no tags, section, structure
// or layout. Addresses are VAs in FLOSS's (vivisect's) address space,
// based at Metadata.ImageBase.
//
// Checked against both releases' -j output on a real x86 PE (Nov 23
// 2026): 4.0.0a2's static strings carry "tags" (sorted: "#common",
// "#winapi", "#code", "#reloc", "#code-junk", "#duplicate", "#msvc",
// "#capa", "#<library>"), "section" (the top layout node: "header",
// ".text", "Authenticode digital signature" under the overlay…) and
// "structure" ("import table", "section header", "rich header", "export
// table" or ""). Its stack, tight and decoded strings carry no tags.
// "layout" is the tree the static strings came from, null when FLOSS's
// layout pass failed (then the static strings are its classic ones, with
// no tags); its strings' encodings are "ascii"/"unicode", not the
// static strings' "ASCII"/"UTF-16LE". decoding_function_scores' xrefs_to
// is an int in a fresh run and a float in a run FLOSS 4 read back from
// its own result cache.
type FLOSSDoc struct {
	Metadata struct {
		Version         string       `json:"version"`
		ImageBase       uint64       `json:"imagebase"`
		Language        string       `json:"language"`
		LanguageVersion string       `json:"language_version"`
		Runtime         FLOSSRuntime `json:"runtime"`
	} `json:"metadata"`
	Analysis struct {
		EnableStatic  bool `json:"enable_static_strings"`
		EnableStack   bool `json:"enable_stack_strings"`
		EnableTight   bool `json:"enable_tight_strings"`
		EnableDecoded bool `json:"enable_decoded_strings"`
		Functions     struct {
			// DecodingFunctionScores is keyed by the function's VA in
			// decimal.
			DecodingFunctionScores map[string]FLOSSDecoderScore `json:"decoding_function_scores"`
		} `json:"functions"`
	} `json:"analysis"`
	Strings struct {
		Stack    []FLOSSStackString   `json:"stack_strings"`
		Tight    []FLOSSStackString   `json:"tight_strings"`
		Decoded  []FLOSSDecodedString `json:"decoded_strings"`
		Language []FLOSSStaticString  `json:"language_strings"`
		Static   []FLOSSStaticString  `json:"static_strings"`
		// language_strings_missed is not read.
	} `json:"strings"`
	Layout *FLOSSLayout `json:"layout"`
	// Flogg is FLOSS-GO's own section, which FLOSS has none of. Only the
	// strings of its -xor pass are read (checked against
	// flogg f9b24d440501's -j output, schema_version 3, Nov 28 2026).
	Flogg struct {
		XorStrings    []FLOSSXorString `json:"xor_strings"`
		RecoveredTags struct {
			// Xor are the tags of XorStrings, by index.
			Xor [][]string `json:"xor"`
		} `json:"recovered_tags"`
	} `json:"flogg"`
}

// FLOSSXorString is a string FLOSS-GO's -xor pass found (pkg/flogg
// XorString): the Length bytes at Offset are String under one key byte.
// Method is xor, add, sub, rol or ror, and Key its operand (the bits, for
// a rotation). Source is "data" (Offset is in the file) or
// "stack_string" (Offset is in a stack string of Function, not the
// file). It is a guess by what the text reads like, with Score from 0 to
// 1: flogg keeps it out of decoded_strings for that reason.
type FLOSSXorString struct {
	Offset   int64   `json:"offset"`
	Length   int64   `json:"length"`
	Method   string  `json:"method"`
	Key      int     `json:"key"`
	String   string  `json:"string"`
	Encoding string  `json:"encoding"`
	Score    float64 `json:"score"`
	Source   string  `json:"source"`
	Function uint64  `json:"function"`
}

// FLOSSRuntime is how long each phase of the run took, in seconds
// (results.py Runtime).
type FLOSSRuntime struct {
	StartDate       string  `json:"start_date"`
	Total           float64 `json:"total"`
	Vivisect        float64 `json:"vivisect"`
	FindFeatures    float64 `json:"find_features"`
	StaticStrings   float64 `json:"static_strings"`
	Layout          float64 `json:"layout"`
	Tags            float64 `json:"tags"`
	LanguageStrings float64 `json:"language_strings"`
	StackStrings    float64 `json:"stack_strings"`
	DecodedStrings  float64 `json:"decoded_strings"`
	TightStrings    float64 `json:"tight_strings"`
}

// FLOSSDecoderScore is FLOSS's score of a function as a decoding routine.
type FLOSSDecoderScore struct {
	Score   float64 `json:"score"`
	XrefsTo float64 `json:"xrefs_to"`
}

// FLOSSLayout is a node of FLOSS 4's layout tree (results.py
// ResultLayout): the file, its sections, their parts.
type FLOSSLayout struct {
	Name     string              `json:"name"`
	Offset   int64               `json:"offset"`
	Length   int64               `json:"length"`
	Strings  []FLOSSLayoutString `json:"strings"`
	Children []*FLOSSLayout      `json:"children"`
}

// FLOSSLayoutString is a string of a layout node (results.py
// ResultString).
type FLOSSLayoutString struct {
	String    string   `json:"string"`
	Offset    int64    `json:"offset"`
	Tags      []string `json:"tags"`
	Structure string   `json:"structure"`
}

// FLOSSStackString is a stack or tight string (results.py StackString).
type FLOSSStackString struct {
	Function       uint64 `json:"function"`
	String         string `json:"string"`
	Encoding       string `json:"encoding"`
	ProgramCounter uint64 `json:"program_counter"`
}

// FLOSSDecodedString is a string a decoding routine produced (results.py
// DecodedString).
type FLOSSDecodedString struct {
	Address         uint64 `json:"address"`
	AddressType     string `json:"address_type"` // STACK, GLOBAL, HEAP
	String          string `json:"string"`
	Encoding        string `json:"encoding"`
	DecodedAt       uint64 `json:"decoded_at"`
	DecodingRoutine uint64 `json:"decoding_routine"`
}

// FLOSSStaticString is a string at a file offset (results.py
// StaticString). Tags, Section and Structure are FLOSS 4's.
type FLOSSStaticString struct {
	String    string   `json:"string"`
	Offset    int64    `json:"offset"`
	Encoding  string   `json:"encoding"`
	Tags      []string `json:"tags"`
	Section   string   `json:"section"`
	Structure string   `json:"structure"`
}

// ParseFLOSS decodes FLOSS's `-j` output.
func ParseFLOSS(data []byte) (*FLOSSDoc, error) {
	var d FLOSSDoc
	if err := json.Unmarshal(data, &d); err != nil {
		return nil, fmt.Errorf("floss: bad JSON output: %w", err)
	}
	return &d, nil
}

// The Meta FLOSS's static strings carry.
const (
	// MetaTags is FLOSS's tags of a string, space separated and
	// sanitised: "#common #winapi".
	MetaTags = "tags"
	// MetaSection is the layout section FLOSS found the string in.
	MetaSection = "section"
	// MetaStructure is the structure inside it ("import table").
	MetaStructure = "structure"
	// MetaSource marks a string only a FLOSS install found, with the
	// install's name.
	MetaSource = "source"
)

// Caps on what one string carries from FLOSS.
const (
	maxFLOSSTags    = 8
	maxFLOSSTagLen  = 32
	maxFLOSSNameLen = 80
	// MaxFLOSSStatic caps FLOSS's static string occurrences taken from
	// one result, apart from MaxFLOSSStrings so a file full of static
	// strings never crowds out its stack and decoded ones.
	MaxFLOSSStatic = 200_000
	// MaxFLOSSDecoders caps the decoder candidates kept of a run.
	MaxFLOSSDecoders = 64
	maxLayoutDepth   = 32
)

// FLOSSTags sanitises FLOSS's tags: lower case, only [#a-z0-9-], a
// leading '#', at most 8 of at most 32 bytes, in FLOSS's order without
// repeats, joined by spaces. A tag is a sample-independent word in
// FLOSS's own vocabulary, so nothing a sample holds can reach the screen
// through one.
func FLOSSTags(tags []string) string {
	var out []string
	for _, t := range tags {
		var b strings.Builder
		for _, r := range strings.ToLower(t) {
			if r == '#' && b.Len() == 0 || r == '-' || r >= 'a' && r <= 'z' || r >= '0' && r <= '9' {
				b.WriteRune(r)
			}
		}
		s := strings.TrimLeft(b.String(), "#")
		if s == "" {
			continue
		}
		s = "#" + s
		if len(s) > maxFLOSSTagLen {
			s = s[:maxFLOSSTagLen]
		}
		if slices.Contains(out, s) {
			continue
		}
		if out = append(out, s); len(out) == maxFLOSSTags {
			break
		}
	}
	return strings.Join(out, " ")
}

// flossName is a section or structure name, valid UTF-8, cut to 80
// bytes. It may hold a sample's text (a section's name): views escape
// it.
func flossName(s string) string {
	s = strings.ToValidUTF8(s, "�")
	if len(s) > maxFLOSSNameLen {
		s = s[:maxFLOSSNameLen]
		for !utf8.ValidString(s) {
			s = s[:len(s)-1]
		}
	}
	return s
}

// flossEncoding maps FLOSS's StringEncoding to the evidence encodings.
func flossEncoding(s string) string {
	switch s {
	case "ASCII", "ascii":
		return evidence.EncASCII
	case "UTF-16LE", "unicode":
		return evidence.EncUTF16LE
	case "UTF-8":
		return evidence.EncUTF8
	}
	return strings.ToLower(s)
}

// encodedLen is the byte length of text in enc.
func encodedLen(enc, text string) int64 {
	if enc == evidence.EncUTF16LE {
		n := 0
		for _, r := range text {
			n += utf16.RuneLen(r)
		}
		return int64(2 * n)
	}
	return int64(len(text))
}

// flossSpace is the address space FLOSS's VAs live in: vivisect's, based at
// flossBase. Shellcode loads flat at that base (0 unless told otherwise),
// so VA - base is the offset. A PE is
// the native parse's space, rebased when vivisect relocated the image. Any
// other input maps nothing.
func flossSpace(file *obj.File, shellcode bool, flossBase uint64, size int64) *addr.Space {
	switch {
	case shellcode:
		return addr.Flat(flossBase, size)
	case file != nil:
		sp := file.Space()
		if flossBase != 0 {
			sp = sp.Rebase(flossBase)
		}
		return sp
	}
	return nil
}

// MetaAddressOffset is the file offset of a decoded string's GLOBAL
// address, set only when it maps into the file.
const MetaAddressOffset = "address_offset"

func hexVA(va uint64) string { return "0x" + strconv.FormatUint(va, 16) }

// FLOSSFacts is what a FLOSS run says about itself, beside its strings:
// kept by the adapter for the Inspector (FLOSS.Facts), never evidence.
type FLOSSFacts struct {
	Version         string
	Dialect         string
	Path            string // the install's resolved path
	Language        string
	LanguageVersion string
	Runtime         FLOSSRuntime
	// Decoders are FLOSS's decoding-routine candidates, best score first,
	// at most MaxFLOSSDecoders.
	Decoders []FLOSSDecoder
	// The counts of each kind of string in the result.
	Static, Stack, Tight, Decoded, LangStrings int
	// Xor is how many strings FLOSS-GO's -xor pass found.
	Xor    int
	Layout bool // FLOSS's layout pass ran: tags, sections, structures
}

// FLOSSDecoder is one decoding-routine candidate.
type FLOSSDecoder struct {
	VA     uint64
	Offset int64 // its file offset; -1 when it maps to none
	Score  float64
	Xrefs  int
}

// flossFacts is doc's facts; m maps the decoders' VAs.
func flossFacts(doc *FLOSSDoc, m *addr.Space, size int64) FLOSSFacts {
	f := FLOSSFacts{
		Version: doc.Metadata.Version, Language: flossName(doc.Metadata.Language), LanguageVersion: flossName(doc.Metadata.LanguageVersion),
		Runtime: doc.Metadata.Runtime,
		Static:  len(doc.Strings.Static), Stack: len(doc.Strings.Stack), Tight: len(doc.Strings.Tight),
		Decoded: len(doc.Strings.Decoded), LangStrings: len(doc.Strings.Language), Layout: doc.Layout != nil,
		Xor: len(doc.Flogg.XorStrings),
	}
	f.Version = flossName(f.Version)
	f.Runtime.StartDate = flossName(f.Runtime.StartDate)
	for k, sc := range doc.Analysis.Functions.DecodingFunctionScores {
		va, err := strconv.ParseUint(k, 10, 64)
		if err != nil || math.IsNaN(sc.Score) {
			continue
		}
		d := FLOSSDecoder{VA: va, Offset: -1, Score: sc.Score}
		if x := sc.XrefsTo; x > 0 && x < 1<<31 {
			d.Xrefs = int(x)
		}
		if off, ok := m.VAToOffset(va); ok && off >= 0 && off < size {
			d.Offset = off
		}
		f.Decoders = append(f.Decoders, d)
	}
	slices.SortFunc(f.Decoders, func(a, b FLOSSDecoder) int {
		if c := cmp.Compare(b.Score, a.Score); c != 0 {
			return c
		}
		return cmp.Compare(a.VA, b.VA)
	})
	if len(f.Decoders) > MaxFLOSSDecoders {
		f.Decoders = f.Decoders[:MaxFLOSSDecoders]
	}
	return f
}

// flossEvidence maps a FLOSS result to Evidence: the deobfuscated strings
// as children of their string's Evidence, language strings as static
// spans, and FLOSS's static strings as "static" children carrying its
// tags, section and structure (a new Evidence for one strx did not
// find). static is what the static phase already emitted. It returns
// partial gaps for skipped deobfuscation and the string caps.
func flossEvidence(buf *evidence.Buffer, file *obj.File, fi evidence.FormatInfo, doc *FLOSSDoc, static *stringSet) ([]evidence.Evidence, []*evidence.Gap) {
	b, gaps := flossBuild(buf, file, fi, doc, static, "floss")
	return b.ev, gaps
}

// flossBuild is flossEvidence with its builder, which counts what the
// caps dropped. source is the install's name: the Source of every
// Evidence and child, and (after "floss.") the engine of the gaps.
func flossBuild(buf *evidence.Buffer, file *obj.File, fi evidence.FormatInfo, doc *FLOSSDoc, static *stringSet, source string) (*flossBuilder, []*evidence.Gap) {
	m := flossSpace(file, fi.Format == FormatShellcode, doc.Metadata.ImageBase, buf.Size)
	slot := FLOSSSlot(source)
	b := &flossBuilder{source: source, id: buf.ID, size: buf.Size, data: buf.Data, static: static, opts: staticOptionsOf(buf, file), at: map[string]int{}, seen: map[string]bool{}, metas: map[string]map[string]string{}}
	var gaps []*evidence.Gap

	for _, s := range doc.Strings.Language {
		if b.full() {
			continue
		}
		b.language(s, doc.Metadata.Language)
	}
	for _, list := range []struct {
		typ string
		ss  []FLOSSStackString
	}{{StringStack, doc.Strings.Stack}, {StringTight, doc.Strings.Tight}} {
		for _, s := range list.ss {
			if b.full() {
				continue
			}
			// Meta type marks a deobfuscated stack or tight string for
			// triage, whichever adapter found it.
			c := evidence.Evidence{Kind: evidence.KindString, Source: b.source, Value: list.typ,
				Meta: map[string]string{"type": list.typ, "function": hexVA(s.Function), "pc": hexVA(s.ProgramCounter)}}
			b.locate(&c, m, s.ProgramCounter, list.typ+" in "+hexVA(s.Function))
			b.child(flossEncoding(s.Encoding), s.String, list.typ, c)
		}
	}
	for _, s := range doc.Strings.Decoded {
		if b.full() {
			continue
		}
		c := evidence.Evidence{Kind: evidence.KindString, Source: b.source, Value: StringDecoded,
			Meta: map[string]string{
				"decoder":      hexVA(s.DecodingRoutine),
				"decoded_at":   hexVA(s.DecodedAt),
				"address":      hexVA(s.Address),
				"address_type": strings.ToLower(s.AddressType),
			}}
		b.locate(&c, m, s.DecodedAt, "decoded by "+hexVA(s.DecodingRoutine))
		b.locate(&c, m, s.DecodingRoutine, "decoder")
		// A GLOBAL buffer that maps into the file may be decoded in place:
		// its offset is a jump target, not a span (FLOSS does not say where
		// the encoded bytes are).
		if strings.EqualFold(s.AddressType, "GLOBAL") {
			if off, ok := m.VAToOffset(s.Address); ok && off >= 0 && off < buf.Size {
				c.Meta[MetaAddressOffset] = hexVA(uint64(off))
			}
		}
		b.child(flossEncoding(s.Encoding), s.String, StringDecoded, c)
	}
	for i, s := range doc.Flogg.XorStrings {
		if b.full() {
			continue
		}
		var tags []string
		if i < len(doc.Flogg.RecoveredTags.Xor) {
			tags = doc.Flogg.RecoveredTags.Xor[i]
		}
		b.xorString(s, tags)
	}
	// Static strings last, under their own cap: they are the many.
	fill := layoutIndex(doc.Layout)
	for _, s := range doc.Strings.Static {
		b.staticString(s, fill)
	}

	a := doc.Analysis
	if !(a.EnableStack && a.EnableTight && a.EnableDecoded) {
		why := "FLOSS skipped deobfuscation"
		if doc.Metadata.Language != "" && doc.Metadata.Language != "unknown" {
			why += " for " + flossName(doc.Metadata.Language)
		}
		g := GapStaticOnly(why)
		g.Engine = slot
		gaps = append(gaps, g)
	}
	if b.dropped > 0 {
		gaps = append(gaps, &evidence.Gap{Engine: slot, Reason: evidence.GapPartial,
			Detail: fmt.Sprintf("FLOSS strings capped at %d (%d dropped)", MaxFLOSSStrings, b.dropped)})
	}
	if b.sDropped > 0 {
		gaps = append(gaps, &evidence.Gap{Engine: slot, Reason: evidence.GapPartial,
			Detail: fmt.Sprintf("FLOSS static strings capped at %d (%d dropped)", MaxFLOSSStatic, b.sDropped)})
	}
	return b, gaps
}

// layoutPlace is where FLOSS's layout put a string.
type layoutPlace struct{ section, structure string }

// layoutIndex maps (offset, text) to its layout place, for a static
// string that does not carry its own. A section is a child of the root,
// or of a Mach-O fat-arch wrapper ("macho: x86_64"), as FLOSS's
// render/filter.py has it; deeper nodes keep their section.
func layoutIndex(root *FLOSSLayout) map[string]layoutPlace {
	if root == nil {
		return nil
	}
	idx := map[string]layoutPlace{}
	var walk func(n *FLOSSLayout, section string, depth int, wrapper bool)
	walk = func(n *FLOSSLayout, section string, depth int, wrapper bool) {
		if n == nil || depth > maxLayoutDepth {
			return
		}
		for _, s := range n.Strings {
			k := strconv.FormatInt(s.Offset, 10) + "\x00" + s.String
			if _, ok := idx[k]; !ok {
				idx[k] = layoutPlace{section, s.Structure}
			}
		}
		for _, c := range n.Children {
			if c == nil {
				continue
			}
			isWrap := strings.HasPrefix(c.Name, "macho:")
			sec := section
			if !isWrap && (depth == 0 || wrapper) {
				sec = c.Name
			}
			walk(c, sec, depth+1, isWrap)
		}
	}
	walk(root, "", 0, false)
	return idx
}

// flossBuilder collects the FLOSS phase's Evidence.
type flossBuilder struct {
	source string // the install's name
	id     evidence.BufferID
	size   int64
	data   []byte // the buffer's bytes, to check a static string's offset
	// opts are strx's options for the buffer: a UTF-16LE static string
	// of FLOSS's that strx would not report there (a big-endian file, an
	// ELF's code, a table, no zero unit after it in an ELF or a Mach-O)
	// is not taken from FLOSS either.
	opts     strx.Options
	static   *stringSet
	ev       []evidence.Evidence
	at       map[string]int  // key -> index in ev
	seen     map[string]bool // dedupe of identical occurrences
	n        int             // occurrences taken
	dropped  int
	sn       int // static occurrences taken
	sDropped int
	// metas interns the static children's Meta: many strings share one
	// (tags, section, structure), and a Meta is never written once made.
	metas map[string]map[string]string
}

func (b *flossBuilder) full() bool {
	if b.n >= MaxFLOSSStrings {
		b.dropped++
		return true
	}
	return false
}

// entry returns the FLOSS-phase Evidence for (enc, text). A string strx
// already emitted gets a keyed Evidence with no Meta, carrying only what
// FLOSS adds; a new one gets Meta type typ.
func (b *flossBuilder) entry(enc, text, typ string) *evidence.Evidence {
	k := evidence.StringValueKey(enc, text)
	ks := k.String()
	if i, ok := b.at[ks]; ok {
		return &b.ev[i]
	}
	e := evidence.New(k, b.source, text)
	if !b.static.has(enc, text) {
		e.Meta = map[string]string{"type": typ, "encoding": enc}
	}
	b.at[ks] = len(b.ev)
	b.ev = append(b.ev, e)
	return &b.ev[len(b.ev)-1]
}

func validText(s string) bool { return s != "" && utf8.ValidString(s) }

// language adds a Go or Rust string FLOSS found at a file offset.
func (b *flossBuilder) language(s FLOSSStaticString, lang string) {
	enc := flossEncoding(s.Encoding)
	if !validText(s.String) {
		return
	}
	sp := evidence.Span{BufferID: b.id, Offset: s.Offset, Length: encodedLen(enc, s.String), Label: enc}
	if !sp.Valid(b.size) {
		return
	}
	dk := "L" + enc + "\x00" + s.String + "\x00" + strconv.FormatInt(s.Offset, 10)
	if b.seen[dk] {
		return
	}
	b.seen[dk] = true
	b.n++
	e := b.entry(enc, s.String, StringStatic)
	if e.Meta != nil && lang != "" {
		e.Meta["language"] = flossName(lang)
	}
	if len(e.Spans) < MaxSpansPerString {
		e.Spans = append(e.Spans, sp)
	}
}

// staticString adds one of FLOSS's static strings: a "static" child
// with its tags, section and structure, spanning its bytes. A string
// strx did not find is a new Evidence (Meta type static, source floss)
// spanning them too, so it can be jumped to like any static string.
func (b *flossBuilder) staticString(s FLOSSStaticString, fill map[string]layoutPlace) {
	enc := flossEncoding(s.Encoding)
	if !validText(s.String) {
		return
	}
	sp := evidence.Span{BufferID: b.id, Offset: s.Offset, Length: encodedLen(enc, s.String), Label: "floss " + enc}
	if !sp.Valid(b.size) || !b.at0(sp, enc, s.String) {
		return
	}
	if enc == evidence.EncUTF16LE && b.opts.BarsWide(b.data, s.Offset, s.String) {
		return
	}
	dk := "S" + enc + "\x00" + s.String + "\x00" + strconv.FormatInt(s.Offset, 10)
	if b.seen[dk] {
		return
	}
	if b.sn >= MaxFLOSSStatic {
		b.sDropped++
		return
	}
	b.seen[dk] = true
	b.sn++
	section, structure := s.Section, s.Structure
	if section == "" || structure == "" {
		if p, ok := fill[strconv.FormatInt(s.Offset, 10)+"\x00"+s.String]; ok {
			section, structure = cmp.Or(section, p.section), cmp.Or(structure, p.structure)
		}
	}
	c := evidence.Evidence{Kind: evidence.KindString, Source: b.source, Value: StringStatic,
		Meta:  b.meta(FLOSSTags(s.Tags), flossName(section), flossName(structure)),
		Spans: []evidence.Span{sp}}
	e := b.entry(enc, s.String, StringStatic)
	if e.Meta != nil { // strx did not find it
		e.Meta[MetaSource] = b.source
		if len(e.Spans) < MaxSpansPerString && !slices.ContainsFunc(e.Spans, func(x evidence.Span) bool { return x.Offset == sp.Offset }) {
			e.Spans = append(e.Spans, sp)
		}
	}
	if len(e.Children) < MaxSpansPerString {
		e.Children = append(e.Children, c)
	}
}

// at0 reports whether the buffer holds text in enc at sp: a static
// string FLOSS names at an offset that does not hold it is dropped
// (FLOSS's word is not taken over the file's bytes).
func (b *flossBuilder) at0(sp evidence.Span, enc, text string) bool {
	if b.data == nil {
		return true
	}
	if sp.Offset+sp.Length > int64(len(b.data)) {
		return false
	}
	got := b.data[sp.Offset : sp.Offset+sp.Length]
	if enc != evidence.EncUTF16LE {
		return string(got) == text
	}
	i := 0
	for _, u := range utf16.Encode([]rune(text)) {
		if binary.LittleEndian.Uint16(got[i:]) != u {
			return false
		}
		i += 2
	}
	return true
}

// meta is the interned Meta of a static child: nil when FLOSS said
// nothing of it.
func (b *flossBuilder) meta(tags, section, structure string) map[string]string {
	if tags == "" && section == "" && structure == "" {
		return nil
	}
	k := tags + "\x00" + section + "\x00" + structure
	if m, ok := b.metas[k]; ok {
		return m
	}
	m := map[string]string{}
	for _, kv := range [][2]string{{MetaTags, tags}, {MetaSection, section}, {MetaStructure, structure}} {
		if kv[1] != "" {
			m[kv[0]] = kv[1]
		}
	}
	b.metas[k] = m
	return m
}

// locate adds a 1-byte span at va to child c, or records va in
// Meta["va"] when it is not in the file ("not in file" in the UI).
func (b *flossBuilder) locate(c *evidence.Evidence, m *addr.Space, va uint64, label string) {
	if off, ok := m.VAToOffset(va); ok && off >= 0 && off < b.size {
		c.Spans = append(c.Spans, evidence.Span{BufferID: b.id, Offset: off, Length: 1, Label: label})
		return
	}
	if _, ok := c.Meta["va"]; !ok {
		c.Meta["va"] = hexVA(va)
	}
}

// xorString adds a string of FLOSS-GO's -xor pass: type decoded, with a
// child that says a scan found it (Meta from evidence.FromScan) and
// under what key ("xor 0xa1", "add 0x05", "rol 3"). One found in the
// file's data has a span over its encoded bytes; one found inside a
// stack string has none, and names the string's function. A method or
// key that is not one of flogg's is another program's word: dropped.
func (b *flossBuilder) xorString(s FLOSSXorString, tags []string) {
	var key string
	switch s.Method {
	case "xor", "add", "sub":
		if s.Key < 1 || s.Key > 255 {
			return
		}
		key = fmt.Sprintf("%s %#02x", s.Method, s.Key)
	case "rol", "ror":
		if s.Key < 1 || s.Key > 7 {
			return
		}
		key = fmt.Sprintf("%s %d", s.Method, s.Key)
	default:
		return
	}
	c := evidence.Evidence{Kind: evidence.KindString, Source: b.source, Value: StringDecoded,
		Meta: map[string]string{"from": evidence.FromScan, "key": key}}
	if t := FLOSSTags(tags); t != "" {
		c.Meta["tags"] = t
	}
	if !math.IsNaN(s.Score) && s.Score >= 0 && s.Score <= 1 {
		c.Meta["score"] = strconv.FormatFloat(s.Score, 'f', 2, 64)
	}
	switch s.Source {
	case "data":
		if s.Offset < 0 || s.Length <= 0 || s.Length > b.size || s.Offset > b.size-s.Length {
			return // not in the file
		}
		c.Spans = []evidence.Span{{BufferID: b.id, Offset: s.Offset, Length: s.Length, Label: "encoded under " + key + evidence.FromData}}
	case "stack_string":
		c.Meta["function"] = hexVA(s.Function)
	default:
		return
	}
	b.child(flossEncoding(s.Encoding), s.String, StringDecoded, c)
}

// child adds one deobfuscated occurrence of (enc, text).
func (b *flossBuilder) child(enc, text, typ string, c evidence.Evidence) {
	if !validText(text) {
		return
	}
	var dk strings.Builder
	dk.WriteString(typ + "\x00" + enc + "\x00" + text)
	for _, k := range []string{"function", "pc", "decoder", "decoded_at", "address", "key"} {
		dk.WriteString("\x00" + c.Meta[k])
	}
	if c.Meta["from"] == evidence.FromScan && len(c.Spans) > 0 {
		dk.WriteString("\x00" + strconv.FormatInt(c.Spans[0].Offset, 16)) // the same text at another place
	}
	if b.seen[dk.String()] {
		return
	}
	b.seen[dk.String()] = true
	b.n++
	e := b.entry(enc, text, typ)
	if len(e.Children) < MaxSpansPerString {
		e.Children = append(e.Children, c)
	}
}
