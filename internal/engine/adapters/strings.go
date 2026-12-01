package adapters

import (
	"context"
	"fmt"
	"hash/maphash"
	"maps"
	"strconv"
	"strings"
	"unsafe"

	"staticbench/internal/engine"
	"staticbench/internal/evidence"
	"staticbench/internal/format"
	"staticbench/internal/parsers"
	"staticbench/internal/parsers/obj"
	"staticbench/internal/runlog"
	"staticbench/internal/strx"
)

// SlotStrings is the strings slot: the
// native strx extractor, always, so a file's static strings arrive at
// once. Each FLOSS install has a slot of its
// own beside it (FLOSSSlot).
const SlotStrings = "strings"

// StrxVersion versions the static string Evidence that strx and the FLOSS
// adapter's static phase emit. Bump it when strx or the mapping changes,
// so cached string results are recomputed.
//
// 2: strx.Options.Unicode: UTF-16LE text beyond ASCII and UTF-8 text
// (encoding utf-8) are found too, besides every string version 1 found.
// 3: a .NET PE's #US heap entries, every one (Meta type "us").
// 4: anchored ASCII text (three words or more) may hold Latin-1 and
// punctuation characters freely, so a command with a mojibake file name
// comes out whole; and an ASCII or ASCII-wide piece inside a Unicode
// string of its encoding is no longer reported there (one command, one
// row), so a piece found nowhere else is gone. #US strings are not strx's
// and are never dropped.
// 5: no UTF-16LE string from a big-endian file or
// from an ELF's executable sections (obj.File.StringBars), and none that is
// a rising table of 16-bit numbers (strx's risingTable). They were tables
// read one byte off and instruction words read as CJK.
// 6: in an ELF or a Mach-O a UTF-16LE string has a
// zero code unit after it; no UTF-8 string starts in the code of an ELF or
// of a PE that is not .NET (its ASCII pieces are ASCII strings again);
// a wide run of one character, or one that never falls or never rises,
// is a table; so are six letters of another script in order. A fat
// Mach-O is judged slice by slice: version 5 took its big-endian header
// for the file's and gave it no wide string at all (obj.File.StringBars).
const StrxVersion = "6"

// MaxSpansPerString caps the spans one string contributes. A string that
// occurs more often (padding, a repeated table) keeps its first
// occurrences and records the total in Meta["occurrences"].
const MaxSpansPerString = 4096

// String Meta["type"] values: how the string was found.
const (
	StringStatic  = "static"
	StringStack   = "stack"
	StringTight   = "tight"
	StringDecoded = "decoded"
)

// staticOptions are the strx options both strings adapters use, so a
// string's static evidence is the same whichever adapter the router picks.
var staticOptions = strx.Options{MinLen: strx.DefaultMinLen, MaxLen: strx.DefaultMaxLen, Unicode: true}

// staticOptionsFor is staticOptions for one buffer: with what its format
// says of UTF-16LE and UTF-8 in it (obj.File.StringBars). Only an object
// file is parsed for it, and a parse that fails bars nothing.
func staticOptionsFor(buf *evidence.Buffer) strx.Options {
	switch buf.Format.Format {
	case format.PE, format.ELF, format.MachO, format.MachOFat:
		f, _ := parsers.Parse(buf.Data)
		return barred(f)
	}
	return staticOptions
}

// barred is staticOptions with file's StringBars.
func barred(file *obj.File) strx.Options {
	o, b := staticOptions, file.StringBars()
	o.SkipWide, o.NoWide, o.WideNUL, o.NoUTF8 = b.SkipWide, b.NoWide, b.WideNUL, b.NoUTF8
	return o
}

// staticOptionsOf is staticOptionsFor with the buffer's parse when the
// caller has it.
func staticOptionsOf(buf *evidence.Buffer, file *obj.File) strx.Options {
	if file == nil {
		return staticOptionsFor(buf)
	}
	return barred(file)
}

// staticConfig is the part of Config() that describes static extraction.
func staticConfig() string {
	return fmt.Sprintf("strx=%s,min=%d,max=%d,unicode=%t", StrxVersion, staticOptions.MinLen, staticOptions.MaxLen, staticOptions.Unicode)
}

// Strx is the native strings adapter (slot "strings", name "strx"): every
// printable ASCII and UTF-16LE run of 5+ characters, and the UTF-16LE and
// UTF-8 text in other scripts strx's Unicode rule keeps, one KindString
// Evidence per unique string per encoding with a span per occurrence. It
// covers every buffer. It does no deobfuscation, and says nothing of
// that: what built the strings a file hides is in the FLOSS installs'
// slots and the detectors' steps.
type Strx struct{}

// NewStrx returns the native strings adapter.
func NewStrx() *Strx { return &Strx{} }

// Info implements engine.Engine.
func (*Strx) Info() engine.Info {
	return engine.Info{Slot: SlotStrings, Name: "strx", Version: StrxVersion}
}

// Config implements engine.Engine.
func (*Strx) Config() string { return staticConfig() }

// GapStaticOnly is the partial gap of a run without deobfuscation;
// detail, when set, says why ("FLOSS skipped deobfuscation for dotnet").
func GapStaticOnly(detail string) *evidence.Gap {
	d := "static only"
	if detail != "" {
		d += " (" + detail + ")"
	}
	return &evidence.Gap{Engine: SlotStrings, Reason: evidence.GapStaticOnly, Detail: d}
}

// Run implements engine.Engine.
func (*Strx) Run(ctx context.Context, buf *evidence.Buffer, _ engine.Hints, emit engine.Emit) error {
	set, err := staticStrings(ctx, buf)
	if err != nil {
		return err
	}
	if err := set.emit(emit); err != nil {
		return err
	}
	return emit(engine.Batch{Steps: []runlog.Step{strxStep(set)}})
}

// emitAll emits ev in batches of at most engine.ReplayBatch, so applying a
// batch on the UI goroutine stays inside a frame.
func emitAll(emit engine.Emit, ev []evidence.Evidence) error {
	for len(ev) > 0 {
		n := min(len(ev), engine.ReplayBatch)
		if err := emit(engine.Batch{Evidence: ev[:n]}); err != nil {
			return err
		}
		ev = ev[n:]
	}
	return nil
}

// stringSet collects one string per (encoding, text), in first-seen
// order, with a span per occurrence. A 500 MB file has millions, all held
// until they are emitted, so the set holds no pointers the collector must
// follow: the text in pages, the occurrences in flat slices, and a map of
// integers from a hash of (encoding, text) to the string
// (2.4 M Evidence held here made every collection mark them,
// and the UI goroutine paid for it in assists). Evidence is made a batch
// at a time (batches), each string's Meta shared by every string of its
// type and encoding.
type stringSet struct {
	id     evidence.BufferID
	source string

	pages [][]byte // text, written once
	txt   []uint64 // page<<32 | offset
	tlen  []uint32
	kind  []uint8 // index into kinds: (type, encoding)
	first []int32 // first occurrence (index into occ), -1: none
	last  []int32
	count []int32 // occurrences, spans capped

	occOff  []int64
	occLen  []int64
	occNext []int32

	at    map[uint64]int32 // hash -> string; a collision probes hash+1…
	seed  maphash.Seed
	kinds [][2]string         // (type, encoding)
	metas []map[string]string // kinds' shared Meta, never written

	// us are a .NET PE's user strings (userStrings), emitted before the
	// set so a string that is both keeps the type "us".
	us []evidence.Evidence
}

const setPage = 1 << 20

func newStringSet(id evidence.BufferID, source string) *stringSet {
	return &stringSet{id: id, source: source, at: map[uint64]int32{}, seed: maphash.MakeSeed()}
}

// Len is the number of strings.
func (s *stringSet) Len() int { return len(s.txt) }

func (s *stringSet) text(i int32) string {
	t := s.txt[i]
	p := s.pages[t>>32]
	o := uint32(t)                                                //nolint:gosec // the low half
	return unsafe.String(unsafe.SliceData(p[o:]), int(s.tlen[i])) //nolint:gosec // pages are written once
}

func (s *stringSet) put(text string) uint64 {
	if len(s.pages) == 0 || len(s.pages[len(s.pages)-1])+len(text) > max(setPage, len(text)) {
		s.pages = append(s.pages, make([]byte, 0, max(setPage, len(text))))
	}
	last := len(s.pages) - 1
	o := len(s.pages[last])
	s.pages[last] = append(s.pages[last], text...)
	return uint64(last)<<32 | uint64(o) //nolint:gosec // o < a page
}

func (s *stringSet) kindOf(typ, enc string) uint8 {
	for i, k := range s.kinds {
		if k[0] == typ && k[1] == enc {
			return uint8(i) //nolint:gosec // a handful
		}
	}
	s.kinds = append(s.kinds, [2]string{typ, enc})
	s.metas = append(s.metas, map[string]string{"type": typ, "encoding": enc})
	return uint8(len(s.kinds) - 1) //nolint:gosec // a handful
}

// find is the string (enc, text), and the hash slot it is or would be at.
func (s *stringSet) find(enc, text string) (int32, uint64, bool) {
	var h maphash.Hash
	h.SetSeed(s.seed)
	_, _ = h.WriteString(enc) // a maphash.Hash never fails
	_ = h.WriteByte(0)
	_, _ = h.WriteString(text)
	k := h.Sum64()
	for {
		i, ok := s.at[k]
		if !ok {
			return 0, k, false
		}
		if s.text(i) == text && s.kinds[s.kind[i]][1] == enc {
			return i, k, true
		}
		k++
	}
}

// has reports whether the set holds (enc, text).
func (s *stringSet) has(enc, text string) bool {
	_, _, ok := s.find(enc, text)
	return ok
}

// addSpan records one occurrence of (enc, text) at [off, off+n).
func (s *stringSet) addSpan(enc, text, typ string, off, n int64) {
	i, k, ok := s.find(enc, text)
	if !ok {
		i = int32(len(s.txt)) //nolint:gosec // strings are 5+ bytes: under 2^31 a buffer
		s.at[k] = i
		s.txt = append(s.txt, s.put(text))
		s.tlen = append(s.tlen, uint32(len(text))) //nolint:gosec // <= strx's max
		s.kind = append(s.kind, s.kindOf(typ, enc))
		s.first = append(s.first, -1)
		s.last = append(s.last, -1)
		s.count = append(s.count, 0)
	}
	s.count[i]++
	if s.count[i] > MaxSpansPerString {
		return
	}
	o := int32(len(s.occOff)) //nolint:gosec // occurrences of 5+ bytes
	s.occOff = append(s.occOff, off)
	s.occLen = append(s.occLen, n)
	s.occNext = append(s.occNext, -1)
	if s.first[i] < 0 {
		s.first[i] = o
	} else {
		s.occNext[s.last[i]] = o
	}
	s.last[i] = o
}

// evidence is string i as Evidence: a span per occurrence labelled with
// its encoding, and Meta["occurrences"] when the spans were capped.
func (s *stringSet) evidence(i int32) evidence.Evidence {
	kd := s.kinds[s.kind[i]]
	text := strings.Clone(s.text(i))
	e := evidence.New(evidence.StringValueKey(kd[1], text), s.source, text)
	e.Meta = s.metas[s.kind[i]]
	n := min(int(s.count[i]), MaxSpansPerString)
	e.Spans = make([]evidence.Span, 0, n)
	for o := s.first[i]; o >= 0; o = s.occNext[o] {
		e.Spans = append(e.Spans, evidence.Span{BufferID: s.id, Offset: s.occOff[o], Length: s.occLen[o], Label: kd[1]})
	}
	if s.count[i] > MaxSpansPerString {
		e.Meta = maps.Clone(e.Meta)
		e.Meta["occurrences"] = strconv.Itoa(int(s.count[i]))
	}
	return e
}

// batches calls fn with the set's Evidence, at most engine.ReplayBatch at
// a time, so applying a batch on the UI goroutine stays inside a frame.
func (s *stringSet) batches(fn func([]evidence.Evidence) error) error {
	for from := 0; from < s.Len(); from += engine.ReplayBatch {
		to := min(from+engine.ReplayBatch, s.Len())
		ev := make([]evidence.Evidence, 0, to-from)
		for i := from; i < to; i++ {
			ev = append(ev, s.evidence(int32(i))) //nolint:gosec // see addSpan
		}
		if err := fn(ev); err != nil {
			return err
		}
	}
	return nil
}

// emit emits the set's Evidence in batches.
func (s *stringSet) emit(emit engine.Emit) error {
	if err := emitAll(emit, s.us); err != nil {
		return err
	}
	return s.batches(func(ev []evidence.Evidence) error { return emit(engine.Batch{Evidence: ev}) })
}

// Encoding is the evidence encoding of a strx kind.
func Encoding(k strx.Kind) string {
	switch k {
	case strx.Wide:
		return evidence.EncUTF16LE
	case strx.UTF8:
		return evidence.EncUTF8
	}
	return evidence.EncASCII
}

// staticStrings runs strx over buf: one Evidence per unique string per
// encoding, Meta type "static", a span per occurrence labelled with the
// encoding; and, for a .NET PE, its user strings (Meta type "us").
func staticStrings(ctx context.Context, buf *evidence.Buffer) (*stringSet, error) {
	set := newStringSet(buf.ID, "strx")
	set.us = userStrings(buf, "strx")
	total := int64(len(buf.Data))
	err := strx.Extract(ctx, buf.Data, staticOptionsFor(buf), func(b strx.Batch) error {
		engine.Report(ctx, b.End, total) // the jobs tray's percent
		for _, s := range b.Strings {
			set.addSpan(Encoding(s.Kind), s.Value, StringStatic, s.Offset, s.Len)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return set, nil
}
