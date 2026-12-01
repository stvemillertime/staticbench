package triage

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"unicode/utf16"

	"staticbench/internal/buffer"
	"staticbench/internal/bus"
	"staticbench/internal/code"
	"staticbench/internal/code/boiler"
	"staticbench/internal/code/cryptoconst"
	"staticbench/internal/code/funcmap"
	"staticbench/internal/code/hood"
	"staticbench/internal/code/rustmeta"
	"staticbench/internal/code/stackstr"
	"staticbench/internal/code/xref"
	"staticbench/internal/disasm"
	"staticbench/internal/evidence"
	"staticbench/internal/parsers/obj"
	"staticbench/internal/session"
)

// The code steps of an open that end in Evidence:
// the function map, the xref scan with its neighborhoods and
// data tables, and the quick detectors. The TUI runs each as a job and
// keeps the models for its views; a headless run calls them in the same
// order (CodeEvidence). Either way the records come from the functions
// here, so they cannot differ.

// The engine names the store files the code steps' evidence under.
const (
	SlotXrefs     = "xrefs"     // data tables: region:table:<sha256>
	SlotDetectors = "detectors" // constants (region:const:<sha256>) and stack strings
	codeImpl      = "staticbench"
	codeVersion   = "m3a"
)

// FuncMaps is a file's code model: function ranges, seeds and import
// slots, or why there is none.
type FuncMaps struct {
	Model *code.Model
	Err   error
	// Slices are a fat Mach-O's maps, one per slice:
	// Model is nil and Err is funcmap.ErrFat.
	Slices []*code.Model
}

// BuildFuncMaps builds the function map and seed list from the native
// parse. It stops when ctx ends,
// with Err set to ctx's error.
func BuildFuncMaps(ctx context.Context, data []byte, file *obj.File) FuncMaps {
	m, err := funcmap.Build(ctx, data, file)
	fm := FuncMaps{Model: m, Err: err}
	if errors.Is(err, funcmap.ErrFat) {
		for _, sl := range file.Slices {
			sm, _ := funcmap.Build(ctx, data, sl) // a slice that will not map gets heuristic functions only
			fm.Slices = append(fm.Slices, sm)
		}
	}
	return fm
}

// Xrefs is a file's xref index (one per fat slice in Slices) and what is
// built over it.
type Xrefs struct {
	Index  *xref.Index
	Slices []*xref.Index
	Err    error
	// Rust is the crate labeller's result over the index, nil
	// when the file is not Rust; RustSlices is one per fat slice.
	Rust       *rustmeta.Result
	RustSlices []*rustmeta.Result
	// Hoods are the string neighborhoods over the index, one
	// set per fat slice in HoodSlices; Tables the data tables as region
	// Evidence.
	Hoods      *hood.Set
	HoodSlices []*hood.Set
	Tables     []evidence.Evidence
}

// ScanXrefs is the index of file (or of each fat slice) over the map fm
// carries, the crate labels, the neighborhoods and the table Evidence,
// whose spans are in buffer id.
//
// It stops between its steps and slices once ctx is done (a closed tab,
// ADR 0001), with Err set to ctx's error.
func ScanXrefs(ctx context.Context, id evidence.BufferID, fm FuncMaps, data []byte, file *obj.File) Xrefs {
	var x Xrefs
	if file.Slices == nil {
		x.Index, x.Err = xref.Scan(data, file, fm.Model)
		if err := ctx.Err(); err != nil {
			return Xrefs{Err: err}
		}
		x.Rust = LabelCrates(data, file, fm.Model, x.Index)
		if err := ctx.Err(); err != nil {
			return Xrefs{Err: err}
		}
		m := WithCrates(fm.Model.WithSeeds(XrefSeeds(x.Index, file, fm.Model)), x.Rust) // the model the TUI installs
		x.Hoods = BuildHoods(data, file, m, x.Index)
		x.Tables = tableEvidence(id, x.Hoods, x.Index, nil, nil)
		return x
	}
	for i, sl := range file.Slices {
		if err := ctx.Err(); err != nil {
			return Xrefs{Err: err}
		}
		var m *code.Model
		if i < len(fm.Slices) {
			m = fm.Slices[i]
		}
		xi, _ := xref.Scan(data, sl, m) // a slice that will not scan has no xrefs
		x.Slices = append(x.Slices, xi)
		r := LabelCrates(data, sl, m, xi)
		x.RustSlices = append(x.RustSlices, r)
		x.HoodSlices = append(x.HoodSlices, BuildHoods(data, sl, WithCrates(m.WithSeeds(XrefSeeds(xi, sl, m)), r), xi))
	}
	x.Tables = tableEvidence(id, nil, nil, x.HoodSlices, x.Slices)
	return x
}

// LabelCrates runs the Rust crate labeller: it needs the index
// to know which functions load each panic Location. A file that is not
// Rust costs one scan for its markers.
func LabelCrates(data []byte, f *obj.File, m *code.Model, x *xref.Index) *rustmeta.Result {
	if f == nil {
		return nil
	}
	var r *rustmeta.Result
	if gerr := buffer.Guard(func() { r = rustmeta.Label(data, f, m, x) }); gerr != nil {
		return nil // a truncated mapping: no labels, as for any engine fault
	}
	return r
}

// WithCrates puts r's crate labels on m (a new model, like WithSeeds).
func WithCrates(m *code.Model, r *rustmeta.Result) *code.Model {
	if r == nil {
		return m
	}
	return m.WithCrates(r.Crates, r.Info)
}

// XrefSeeds are the starts x found, as seeds for m: the code pointers in
// data and the targets of direct calls. A call target inside a
// function whose extent m states is left out: the map knows better.
func XrefSeeds(x *xref.Index, f *obj.File, m *code.Model) []code.Seed {
	if x == nil || f == nil {
		return nil
	}
	sp := f.Space()
	out := make([]code.Seed, 0, len(x.CodePtrs)+len(x.CallTargets))
	for _, p := range x.CodePtrs {
		if off, ok := sp.VAToOffset(p.VA); ok {
			out = append(out, code.Seed{VA: p.VA, Offset: off, Source: code.SrcDataPtr})
		}
	}
	for _, p := range x.CallTargets {
		if fn, in := m.FuncAt(p.VA); in && fn.Start != p.VA {
			continue
		}
		if off, ok := sp.VAToOffset(p.VA); ok {
			out = append(out, code.Seed{VA: p.VA, Offset: off, Source: code.SrcCall})
		}
	}
	return out
}

// BuildHoods runs hood.Build under buffer.Guard.
func BuildHoods(data []byte, f *obj.File, m *code.Model, x *xref.Index) *hood.Set {
	if f == nil || m == nil || x == nil {
		return nil
	}
	var s *hood.Set
	if gerr := buffer.Guard(func() { s = hood.Build(data, f, m, x) }); gerr != nil {
		return nil // a truncated mapping: no neighborhoods
	}
	return s
}

// tableEvidence is the tables of x (and of each fat slice) as Evidence.
func tableEvidence(id evidence.BufferID, s *hood.Set, x *xref.Index, sls []*hood.Set, xs []*xref.Index) []evidence.Evidence {
	out := s.TableEvidence(id, x)
	for i, sl := range sls {
		if i < len(xs) {
			out = append(out, sl.TableEvidence(id, xs[i])...)
		}
	}
	return out
}

// Detected is what the quick detectors found.
type Detected struct {
	Stack  *stackstr.Result
	Consts *cryptoconst.Result
	// ConstEv is the constants as Evidence; the stack strings become
	// Evidence against a store (StackEvidence).
	ConstEv      []evidence.Evidence
	Boiler       *boiler.Result
	BoilerSlices []*boiler.Result
	// FuncLabels names the functions the stack strings sit in.
	FuncLabels map[uint64]string
	// Image is the sample, for the decoded strings StackEvidence locates.
	Image Image
}

// Image is the sample as the locator of FLOSS's decoded strings reads
// it: the bytes at a GLOBAL address, the function a decoder was called
// in, the call itself. Data is the tab's
// mapping, read under buffer.Guard and never kept. The zero Image
// locates no decoded string.
type Image struct {
	Data  []byte
	File  *obj.File
	Model *code.Model
}

// Detect runs the quick detectors over the seeded and crate-labelled
// model, after the xref scan they link through. A nil file (no native
// parser) or a truncated mapping has no detectors.
//
// Once ctx is done (a closed tab, ADR 0001) it stops between detectors
// and slices and returns nothing.
func Detect(ctx context.Context, id evidence.BufferID, fm FuncMaps, xm Xrefs, data []byte, file *obj.File) Detected {
	var d Detected
	if file == nil || ctx.Err() != nil {
		return d
	}
	m := WithCrates(fm.Model.WithSeeds(XrefSeeds(xm.Index, file, fm.Model)), xm.Rust) // the model the TUI installs
	gerr := buffer.Guard(func() {
		d.Stack = stackstr.Find(data, file, m)
		d.Stack.KeepReads(data, file, xm.Index)
		if ctx.Err() != nil {
			return
		}
		d.Consts = cryptoconst.Find(data, file, m, xm.Index)
		if ctx.Err() != nil {
			return
		}
		if file.Slices == nil {
			d.Boiler = boiler.Classify(data, file, m, xm.Rust.Deps())
		} else {
			for i, sl := range file.Slices {
				if ctx.Err() != nil {
					return
				}
				var sm *code.Model
				if i < len(fm.Slices) {
					sm = fm.Slices[i]
				}
				var r *rustmeta.Result
				if i < len(xm.RustSlices) {
					r = xm.RustSlices[i]
				}
				d.BoilerSlices = append(d.BoilerSlices, boiler.Classify(data, sl, WithCrates(sm, r), r.Deps()))
			}
		}
		d.ConstEv = constEvidence(id, data, d.Consts, m)
	})
	if gerr != nil || ctx.Err() != nil {
		return Detected{} // a truncated mapping (no detectors), or a closed tab
	}
	d.Image = Image{Data: data, File: file, Model: m}
	d.FuncLabels = map[uint64]string{}
	if d.Stack != nil {
		for _, s := range d.Stack.Strings {
			if s.HasFunc {
				if f, ok := m.FuncAt(s.Func); ok {
					d.FuncLabels[s.Func] = f.Label()
				}
			}
		}
	}
	return d
}

// constEvidence is the constants as region:const:<sha256> Evidence: one
// per distinct bytes, a span per copy, the functions using it in Meta.
func constEvidence(id evidence.BufferID, data []byte, r *cryptoconst.Result, m *code.Model) []evidence.Evidence {
	if r == nil {
		return nil
	}
	var out []evidence.Evidence
	at := map[string]int{}
	sigs := cryptoconst.Sigs()
	for _, h := range r.Hits {
		if h.Off < 0 || h.Off+h.Len > int64(len(data)) {
			continue
		}
		b := data[h.Off : h.Off+h.Len]
		k, err := evidence.RegionKey("const", b)
		if err != nil {
			continue
		}
		key := k.String()
		sg := sigs[h.Sig]
		i, ok := at[key]
		if !ok {
			i = len(out)
			at[key] = i
			e := evidence.New(k, SlotDetectors, sg.Name)
			e.Meta = map[string]string{"const": sg.Name, "algo": sg.Algo, "form": sg.Kind.String(), "bytes": fmt.Sprint(h.Len)}
			out = append(out, e)
		}
		e := &out[i]
		e.Spans = append(e.Spans, evidence.Span{BufferID: id, Offset: h.Off, Length: h.Len, Label: sg.Name})
		var names []string
		if prev := e.Meta["functions"]; prev != "" {
			names = strings.Split(prev, ", ")
		}
		for _, fs := range h.Funcs {
			if f, ok := m.FuncAt(fs); ok && !slices.Contains(names, f.Label()) && len(names) < 8 {
				names = append(names, f.Label())
			}
		}
		if len(names) > 0 {
			e.Meta["functions"] = strings.Join(names, ", ")
		}
		if h.Refs > 0 {
			e.Meta["refs"] = fmt.Sprint(h.Refs)
		}
	}
	return out
}

// flossStack reports whether e has a stack or tight string child from a
// FLOSS install's deobfuscation: its Meta type says so (triage's own
// stack children have none). The children are what say a FLOSS built the
// string, whichever install it was and however its run ended: a run that
// crashed left none (FlossRan, which read the slot's gaps, said yes).
func flossStack(e *session.Entry) bool {
	for _, c := range e.Children {
		if t := c.Meta["type"]; t == "stack" || t == "tight" {
			return true
		}
	}
	return false
}

// StackEvidence is d's stack strings as string Evidence for store st:
// the strings engine's key, a child per run that builds the string (spans
// over its instructions), Meta type "stack" for a string the strings slot
// did not find statically. A string FLOSS found as a stack or tight
// string gets the child too (dup counts those; kept is the rest): FLOSS
// says only the instruction it saw the string at, one byte, and the
// run's span is what Hex shows and the cart writes.
// It reads the store, so it runs once strx and every FLOSS install have
// settled (StringsEnded).
func StackEvidence(st *session.Store, d *Detected, id evidence.BufferID) (out []evidence.Evidence, kept, dup int) {
	if d == nil || d.Stack == nil {
		return nil, 0, 0
	}
	at := map[string]int{}
	for _, s := range d.Stack.Strings {
		k := evidence.StringValueKey(s.Enc, s.Text)
		key := k.String()
		i, ok := at[key]
		if !ok {
			i = len(out)
			at[key] = i
			e := evidence.New(k, "stackstr", s.Text)
			have, known := st.Key(key)
			if !known {
				e.Meta = map[string]string{"type": "stack", "encoding": s.Enc}
			}
			out = append(out, e)
			if known && flossStack(have) {
				dup++
			} else {
				kept++
			}
		}
		label := "stack"
		meta := map[string]string{"pc": fmt.Sprintf("%#x", s.VA)}
		if s.HasFunc {
			meta["function"] = fmt.Sprintf("%#x", s.Func)
			name := d.FuncLabels[s.Func]
			if name == "" {
				name = fmt.Sprintf("sub_%x", s.Func)
			}
			label = "stack in " + name
		}
		if k := max(s.Key, s.DataKey); k != 0 {
			meta["key"] = fmt.Sprintf("%s %#02x", stackstr.KeyXOR, k)
			if s.Key == 0 {
				meta["key"] = "data " + meta["key"]
			}
			label += ", built " + meta["key"]
		}
		spans := []evidence.Span{{BufferID: id, Offset: s.Off, Length: s.Len, Label: label}}
		if len(s.Parts) > 0 {
			spans = pieceSpans(id, s.Parts, label)
		}
		out[i].Children = append(out[i].Children, evidence.Evidence{
			Kind: evidence.KindString, Source: "stackstr", Value: "stack", Meta: meta, Spans: spans,
		})
	}
	// Whatever FLOSS's run says of itself: a floss-go without its
	// emulator is "static only" and still lists stack and tight strings.
	built := encodedBuilds(st, d, id, at)
	out, folded := foldEncoded(out, built)
	return append(out, built...), kept - folded, dup
}

// foldEncoded drops from ev (the detector's strings) the encoded forms
// of strings built under a key: the stores of a tight string hold its
// bytes XORed, and where those happen to be printable the detector reads
// them as a stack string of its own ("':60&&U" for onProcess under 0x55).
// One goes when every span of it overlaps a span of a keyed string (in
// ev or in built; its own takes in the store of the NUL) and its text is
// in that string's bytes under the key, the NUL after them too. It returns what is left and how many went.
// Checked on gallium_tool 6f690ccf…: 11 of 12 go; "11'0&&U" stays, the
// encoded form of a string nothing decoded.
func foldEncoded(ev, built []evidence.Evidence) ([]evidence.Evidence, int) {
	type keyedStr struct {
		enc   []byte
		spans []evidence.Span
	}
	var ks []keyedStr
	for _, set := range [][]evidence.Evidence{ev, built} {
		for i := range set {
			e := &set[i]
			for j := range e.Children {
				c := &e.Children[j]
				kind, hex, ok := strings.Cut(c.Meta["key"], " ")
				k, err := strconv.ParseUint(strings.TrimPrefix(hex, "0x"), 16, 8)
				if !ok || err != nil || k == 0 || kind != stackstr.KeyXOR && kind != stackstr.KeyAdd {
					continue // no key, or a key of the data parts alone
				}
				enc := append([]byte(e.Value), 0)
				for x := range enc {
					if kind == stackstr.KeyXOR {
						enc[x] ^= byte(k)
					} else {
						enc[x] += byte(k)
					}
				}
				ks = append(ks, keyedStr{enc, c.Spans})
			}
		}
	}
	if len(ks) == 0 {
		return ev, 0
	}
	inside := func(sp evidence.Span, text []byte) bool {
		for _, k := range ks {
			if !bytes.Contains(k.enc, text) {
				continue
			}
			for _, o := range k.spans {
				if sp.Offset < o.Offset+o.Length && o.Offset < sp.Offset+sp.Length {
					return true
				}
			}
		}
		return false
	}
	out := ev[:0]
	folded := 0
	for _, e := range ev {
		plain := len(e.Children) > 0
		for j := range e.Children {
			c := &e.Children[j]
			plain = plain && c.Meta["key"] == "" && len(c.Spans) == 1 && inside(c.Spans[0], []byte(e.Value))
		}
		if plain {
			folded++
			continue
		}
		out = append(out, e)
	}
	return out, folded
}

// encodedBuilds finds, for each stack or tight string FLOSS reported
// that the detector did not rebuild as text (have), the stores that
// build it encoded: a tight string is put on the stack under a one-byte
// key and decoded by a loop, so its text is in no instruction, and FLOSS
// names only the instruction it saw the result at. The run that wrote
// the encoded bytes lies between FLOSS's function and that instruction
// (stackstr.Result.Locate). Each found is one more child of the string,
// with the span Hex shows and the cart writes.
// Checked on gallium_tool 6f690ccf…: LoadLibraryA, advapi32.dll and
// nine more tight strings, all XOR 0x55, were one byte at 0x850 before.
//
// A decoded string gets a child the same way (decodedBuild).
func encodedBuilds(st *session.Store, d *Detected, id evidence.BufferID, have map[string]int) []evidence.Evidence {
	res := d.Stack
	var out []evidence.Evidence
	var sc session.Scratch
	st.EachString(&sc, func(_ session.SID, e *session.Entry) bool {
		if _, ok := have[e.Key]; ok || len(e.Children) == 0 {
			return true
		}
		// FLOSS reads UTF-16 off a buffer's odd byte as big-endian: in the
		// file it is little-endian all the same.
		want, unit := []byte(e.Value), 1
		if enc := e.Meta["encoding"]; enc == evidence.EncUTF16LE || enc == "utf-16be" {
			want, unit = want[:0:0], 2
			for _, u := range utf16.Encode([]rune(e.Value)) {
				want = binary.LittleEndian.AppendUint16(want, u)
			}
		}
		var kids, calls []evidence.Evidence
		seen := map[stackstr.Piece]bool{}
		unplaced := map[string]bool{}
		for i := range e.Children {
			c := &e.Children[i]
			if c.Source == "stackstr" {
				continue // one of these, from an earlier pass
			}
			if c.Meta["from"] == evidence.FromScan {
				continue // a scan's find: it has its bytes, and no decoder to look in
			}
			if c.Value == "decoded" {
				// A string the file holds as it is has its span already.
				if len(e.Spans) > 0 {
					continue
				}
				if kid, ok := d.decodedBuild(c, id, want, unit); ok && !seen[kid.piece] {
					seen[kid.piece] = true
					if kid.Meta["from"] == "call" {
						calls = append(calls, kid.Evidence)
					} else {
						kids = append(kids, kid.Evidence)
					}
				}
				continue
			}
			if t := c.Meta["type"]; t != "stack" && t != "tight" {
				continue
			}
			fn, ok1 := parseVA(c.Meta["function"])
			pc, ok2 := parseVA(c.Meta["pc"])
			if !ok1 || !ok2 || pc < fn {
				continue
			}
			how := c.Meta["type"]
			meta := map[string]string{"function": c.Meta["function"]}
			ps, kind, key, ok := res.Locate(want, fn, pc)
			if !ok {
				// Not built from immediates: copied from the data the
				// function refers to (stackstr.LocateData).
				if ps, kind, key, ok = res.LocateData(want, unit, fn, pc); ok {
					meta["from"] = "data"
					// Under no key it is the plain text: the function
					// copies a literal, and builds nothing.
					// FLOSS says stack of anything
					// it sees on the stack at a call.
					if key == 0 {
						how = evidence.Copied
					}
				}
			}
			if !ok {
				// Looked for and not found: the string is FLOSS's word
				// alone, and the child says so. One for a function, and
				// only for addresses the file holds: the detector read
				// no other, so of those it has nothing to say.
				if inFile(d, fn) && inFile(d, pc) && !unplaced[c.Meta["function"]] {
					unplaced[c.Meta["function"]] = true
					kids = append(kids, evidence.Evidence{Kind: evidence.KindString, Source: "stackstr", Value: evidence.Unplaced, Meta: meta})
				}
				continue
			}
			if seen[ps[0]] {
				continue
			}
			seen[ps[0]] = true
			label := how + " in " + c.Meta["function"]
			if key != 0 {
				meta["key"] = fmt.Sprintf("%s %#02x", kind, key)
				label += ", built " + meta["key"]
			}
			kids = append(kids, evidence.Evidence{
				Kind: evidence.KindString, Source: "stackstr", Value: how, Meta: meta,
				Spans: pieceSpans(id, ps, label),
			})
		}
		// The call is shown only for a string nothing else places.
		if len(kids) == 0 {
			kids = calls
		}
		if len(kids) > 0 {
			out = append(out, evidence.Evidence{Key: e.Key, Kind: evidence.KindString, Source: "stackstr", Value: e.Value, Children: kids})
		}
		return true
	})
	copiedOf(st, out)
	return out
}

// inFile reports whether va is an address of d's file, bytes and all.
func inFile(d *Detected, va uint64) bool {
	if d.Image.File == nil {
		return false
	}
	_, ok := d.Image.File.Space().VAToOffset(va)
	return ok
}

// copiedOf says, of each copied child in ev, which strings of the file
// its pieces are part of (Meta "of": each in quotes, in the pieces' order),
// so the Inspector can name them: "\tapi32" is part of
// "\system32\tapi32.dll". A piece no longer string of the store covers
// names none. It reads the store, outside EachString.
func copiedOf(st *session.Store, ev []evidence.Evidence) {
	for i := range ev {
		for j := range ev[i].Children {
			c := &ev[i].Children[j]
			if c.Value != evidence.Copied {
				continue
			}
			var of []string
			for _, sp := range c.Spans {
				for _, h := range st.Overlapping(sp.Offset, sp.End()) {
					if h.Entry == nil || h.Entry.Kind != evidence.KindString || h.Entry.Key == ev[i].Key ||
						h.Span.Offset > sp.Offset || h.Span.End() < sp.End() || h.Span.Length <= sp.Length && len(c.Spans) == 1 {
						continue
					}
					// In plain quotes: a view escapes it as it does any text of the sample.
					if q := `"` + h.Entry.Value + `"`; !slices.Contains(of, q) {
						of = append(of, q)
					}
					break
				}
			}
			if len(of) > 0 {
				c.Meta["of"] = strings.Join(of, ", ")
			}
		}
	}
}

// The labels FLOSS's adapter gives a decoded string's two spans: the
// instruction it was decoded at ("decoded by 0x401000"), and the routine.
const (
	decodedAt   = "decoded by "
	decoderSpan = "decoder"
)

// builtKid is one located build of a string: the child, and its first
// piece (two occurrences FLOSS reports of one build are one child).
type builtKid struct {
	evidence.Evidence
	piece stackstr.Piece
}

// decodedBuild locates c, a decoded string FLOSS reported, whose bytes
// in the file are want (unit bytes a character). FLOSS says the routine,
// the call it saw the string after and the address it was at, one byte
// each:
//
//   - at a GLOBAL address that maps into the file, the string was
//     decoded in place: the file's bytes there are the encoded ones,
//     and the plaintext gives the key (stackstr.RecoverKey);
//   - else it is looked for as a tight string is, built on the stack
//     (Locate) or in the data the code refers to (LocateData): between
//     the start of the function that calls the decoder and the call,
//     then in the decoding routine, whose stack an emulator reads after
//     it returns;
//   - else the GLOBAL bytes stand with no key, when they are not blank
//     (a key that changes as it goes);
//   - else the span is the call, the whole instruction, and says so
//     (evidence.AtCall): Hex shows it, and it is no build span.
//
// Checked on cca1850725f2… with floss-go's Unicorn worker: ntoskrnl.exe
// is 24 bytes at .rdata 0x26a8 under xor 66 00; three registry strings
// are their .data bytes with no key; "ddkP" and "ddki" are the calls at
// 0x672 and 0x150a. On gallium_tool 6f690ccf… the 18 STACK strings are
// the stack and tight strings' own stores, in the routine (the call at
// 0x140001694 is in another function), and get no second child.
func (d *Detected) decodedBuild(c *evidence.Evidence, id evidence.BufferID, want []byte, unit int) (kid builtKid, ok bool) {
	im := d.Image
	if im.File == nil || im.File.Slices != nil || len(want) == 0 {
		return kid, false
	}
	label := decodedAt + c.Meta["decoder"]
	meta := map[string]string{"decoder": c.Meta["decoder"], "decoded_at": c.Meta["decoded_at"]}
	done := func(ps []stackstr.Piece, from, kind string, key []byte, tail string) (builtKid, bool) {
		meta["from"] = from
		if len(key) == 1 && key[0] != 0 {
			meta["key"] = fmt.Sprintf("%s %#02x", kind, key[0])
		} else if len(key) > 1 {
			meta["key"] = fmt.Sprintf("%s %#x", kind, key)
		}
		how := "decoded"
		if k := meta["key"]; k != "" {
			label += ", built " + k
		} else if from == "data" {
			// The plain text, in the data the code reads: the routine
			// copied it, and decoded nothing.
			how = evidence.Copied
			label = evidence.Copied + " by " + c.Meta["decoder"]
		}
		return builtKid{evidence.Evidence{
			Kind: evidence.KindString, Source: "stackstr", Value: how, Meta: meta,
			Spans: pieceSpans(id, ps, label+tail),
		}, ps[0]}, true
	}

	size, n := int64(len(im.Data)), int64(len(want))
	global := int64(-1)
	g, err := strconv.ParseInt(strings.TrimPrefix(c.Meta["address_offset"], "0x"), 16, 64)
	if err == nil && c.Meta["address_type"] == "global" && g >= 0 && g <= size-n {
		var kind string
		var key []byte
		var keyed, blank bool
		if gerr := buffer.Guard(func() {
			enc := im.Data[g : g+n]
			kind, key, keyed = stackstr.RecoverKey(enc, want)
			blank = bytes.Count(enc, enc[:1]) == len(enc) || bytes.Equal(enc, want)
		}); gerr == nil {
			if keyed {
				return done([]stackstr.Piece{{Off: g, Len: n, Data: true}}, "global", kind, key, "")
			}
			if !blank {
				global = g
			}
		}
	}

	// The call: the adapter's span of decoded_at, so a rebased image is
	// read where the file has it.
	at, va, hasAt := int64(0), uint64(0), false
	var in [][2]uint64 // the code looked through: [first, last] addresses
	for _, sp := range c.Spans {
		v, ok := im.File.Space().OffsetToVA(sp.Offset)
		if !ok {
			continue
		}
		fn, isFn := im.Model.FuncAt(v)
		switch {
		case strings.HasPrefix(sp.Label, decodedAt) && !hasAt:
			at, va, hasAt = sp.Offset, v, true
			if isFn && fn.Start <= v {
				in = slices.Insert(in, 0, [2]uint64{fn.Start, v})
			}
		case sp.Label == decoderSpan && isFn && fn.End > fn.Start:
			in = append(in, [2]uint64{fn.Start, fn.End - 1})
		}
	}
	for _, r := range in {
		if ps, kind, key, ok := d.Stack.Locate(want, r[0], r[1]); ok {
			return done(ps, "stack", kind, []byte{key}, "")
		}
		if ps, kind, key, ok := d.Stack.LocateData(want, unit, r[0], r[1]); ok {
			return done(ps, "data", kind, []byte{key}, "")
		}
	}
	if global >= 0 {
		return done([]stackstr.Piece{{Off: global, Len: n, Data: true}}, "global", "", nil, ", key not found")
	}
	if !hasAt || at < 0 || at >= size {
		return kid, false
	}
	dec, hasDec := disasm.For(disasm.Key(im.File.Arch, im.File.Endian))
	if !hasDec {
		return kid, false
	}
	var inst disasm.Inst
	if gerr := buffer.Guard(func() {
		inst, err = dec.Decode(im.Data[at:min(at+int64(dec.MaxLen()), size)], va)
	}); gerr != nil || err != nil || inst.Flow != disasm.Call || inst.Len <= 1 {
		return kid, false
	}
	return done([]stackstr.Piece{{Off: at, Len: int64(inst.Len)}}, "call", "", nil, evidence.AtCall)
}

// pieceSpans are a built string's file ranges as spans: the bytes the
// file's data holds say so in their label (evidence.FromData), the rest
// are the instructions that build it.
func pieceSpans(id evidence.BufferID, ps []stackstr.Piece, label string) []evidence.Span {
	out := make([]evidence.Span, 0, len(ps))
	for _, p := range ps {
		l := label
		if p.Data {
			l += evidence.FromData
		}
		out = append(out, evidence.Span{BufferID: id, Offset: p.Off, Length: p.Len, Label: l})
	}
	return out
}

// parseVA reads an address as the strings slot writes it ("0x140001000").
func parseVA(s string) (uint64, bool) {
	h, ok := strings.CutPrefix(s, "0x")
	if !ok {
		return 0, false
	}
	v, err := strconv.ParseUint(h, 16, 64)
	return v, err == nil
}

// Rebuffer copies ev with every span in buffer id (a provisional sample's
// ID changes when its sha256 lands).
func Rebuffer(ev []evidence.Evidence, id evidence.BufferID) []evidence.Evidence {
	out := make([]evidence.Evidence, len(ev))
	for i, e := range ev {
		e.Spans = slices.Clone(e.Spans)
		for k := range e.Spans {
			e.Spans[k].BufferID = id
		}
		out[i] = e
	}
	return out
}

// CodeBatch is a code step's Evidence as the batch the store takes.
func CodeBatch(id evidence.BufferID, slot string, ev []evidence.Evidence) bus.EvidenceBatch {
	return bus.EvidenceBatch{Buffer: id, Engine: slot, Impl: codeImpl, Version: codeVersion, Evidence: ev, Done: true}
}
