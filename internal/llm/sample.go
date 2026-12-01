package llm

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"sort"
	"sync"

	"staticbench/internal/addr"
	"staticbench/internal/buffer"
	"staticbench/internal/code"
	"staticbench/internal/code/codesig"
	"staticbench/internal/code/descent"
	"staticbench/internal/code/funcmap"
	"staticbench/internal/code/hood"
	"staticbench/internal/code/xref"
	"staticbench/internal/deadline"
	"staticbench/internal/disasm"
	"staticbench/internal/evidence"
	"staticbench/internal/parsers"
	"staticbench/internal/parsers/obj"
	"staticbench/internal/session"
	"staticbench/internal/triage"
)

// Sample is what the packet and the tools read: one opened sample's bytes,
// the store internal/triage filled (what the TUI holds), and its code model,
// built on first use by the same functions the TUI's jobs call.
//
// A Sample is used by one ask at a time; nothing here is shared with the UI
// goroutine.
type Sample struct {
	Buf   *evidence.Buffer
	Store *session.Store // nil: no evidence
	Path  string

	once sync.Once
	code *Code
}

// NewSample wraps a buffer and its store (nil allowed).
func NewSample(buf *evidence.Buffer, st *session.Store) *Sample {
	return &Sample{Buf: buf, Store: st}
}

// FromTriage is a triage run's sample.
func FromTriage(r *triage.Result) *Sample {
	return &Sample{Buf: r.Buffer, Store: r.Store, Path: r.Path}
}

// Code is a sample's code model: the native parse, the function map seeded
// and crate-labelled as the TUI installs it, the xref index and the
// neighborhoods.
type Code struct {
	File  *obj.File
	Model *code.Model
	Xrefs *xref.Index
	Hoods *hood.Set
	Err   error // why there is none
}

// ErrNoCode is a sample with no native parse to read code from.
var ErrNoCode = errors.New("llm: no code model (not an object file a native parser reads)")

// UseCode gives the sample a code model built for the same buffer (by an
// earlier Sample's Code), so the asks of one open sample build it once.
// It does nothing once the sample has one.
func (s *Sample) UseCode(c *Code) {
	if c != nil {
		s.once.Do(func() { s.code = c })
	}
}

// Code builds the code model on first use.
func (s *Sample) Code() *Code {
	s.once.Do(func() { s.code = buildCode(s.Buf.ID, s.Buf.Data) })
	return s.code
}

func buildCode(id evidence.BufferID, data []byte) *Code {
	// The agent's code model is built once per sample, under the sample's
	// deadline: a hostile file's map ends in an error.
	ctx, cancel := deadline.Sample(context.Background(), 0)
	defer cancel()
	c := &Code{}
	gerr := buffer.Guard(func() {
		f, _ := parsers.ParseCtx(ctx, data)
		if f != nil && f.Slices != nil { // a fat File has no sections of its own
			c.Err = errors.New("llm: a fat Mach-O: ask about one slice (open it as a derived buffer)")
			return
		}
		if f == nil || len(f.Sections) == 0 && len(f.Mappings) == 0 {
			c.Err = ErrNoCode
			return
		}
		fm := triage.BuildFuncMaps(ctx, data, f)
		xm := triage.ScanXrefs(ctx, id, fm, data, f)
		c.File, c.Xrefs, c.Hoods = f, xm.Index, xm.Hoods
		c.Model = triage.WithCrates(fm.Model.WithSeeds(triage.XrefSeeds(xm.Index, f, fm.Model)), xm.Rust)
		if fm.Err != nil && c.Model == nil {
			c.Err = fm.Err
		}
	})
	if gerr != nil {
		return &Code{Err: gerr}
	}
	return c
}

// FuncRef is a function named by its start.
type FuncRef struct {
	VA    uint64 `json:"va"`
	Label string `json:"label"`
	// Site is the calling instruction, for a caller.
	Site uint64 `json:"site,omitempty"`
}

// UsedString is a string a function references.
type UsedString struct {
	Text string `json:"text"`
	Wide bool   `json:"wide,omitempty"`
}

// Enc is its evidence encoding.
func (u UsedString) Enc() string {
	if u.Wide {
		return evidence.EncUTF16LE
	}
	return evidence.EncASCII
}

// FuncInfo is one function after descent, as the packet and function_info
// give it.
type FuncInfo struct {
	Key      string       `json:"key"` // func:<sha256 of the masked code pattern>
	Label    string       `json:"label"`
	Start    uint64       `json:"start"`
	End      uint64       `json:"end"`
	Offset   int64        `json:"offset"`
	Boundary string       `json:"boundary"`
	Blocks   int          `json:"blocks"`
	Insts    int          `json:"insts"`
	Callers  []FuncRef    `json:"callers"`
	Callees  []FuncRef    `json:"callees"`
	Strings  []UsedString `json:"strings"`
	Imports  []string     `json:"imports"`
	Tables   []string     `json:"tables"`
	// Pattern is the masked code (hex with ?? wildcards), cut at
	// maxPatternText; Key hashes all of it.
	Pattern string `json:"pattern"`
	Note    string `json:"note,omitempty"`

	Graph   *code.Graph    `json:"-"`
	Listing disasm.Listing `json:"-"`
}

const (
	maxRefs        = 32
	maxPatternText = 1024
)

// FuncContaining descends the function holding file offset off.
func (s *Sample) FuncContaining(off int64) (*FuncInfo, error) {
	c := s.Code()
	if c.Err != nil {
		return nil, c.Err
	}
	sp := c.File.Space()
	va, ok := sp.OffsetToVA(off)
	if !ok {
		return nil, fmt.Errorf("llm: offset %#x is not loaded", off)
	}
	return s.funcAt(va, false)
}

// FuncAtVA descends the function holding va (start: the one starting at va).
func (s *Sample) FuncAtVA(va uint64, start bool) (*FuncInfo, error) {
	if c := s.Code(); c.Err != nil {
		return nil, c.Err
	}
	return s.funcAt(va, start)
}

// descend is the function holding va (start: starting at it) and its key.
func (s *Sample) descend(va uint64, start bool) (*descent.Result, string, string, error) {
	c := s.code
	sp := c.File.Space()
	off, ok := sp.VAToOffset(va)
	if !ok {
		return nil, "", "", fmt.Errorf("llm: %#x is not in the file", va)
	}
	if _, isCode := funcmap.ExecSpan(c.File, off); !isCode {
		return nil, "", "", fmt.Errorf("llm: %#x is not in executable code", va)
	}
	dec, dsp, err := disasm.ForFile(c.File, off)
	if err != nil {
		return nil, "", "", err
	}
	in := descent.Input{Data: s.Buf.Data, File: c.File, Space: dsp, Dec: dec, Model: c.Model}
	ctx, cancel := deadline.Sample(context.Background(), 0)
	defer cancel()
	var res *descent.Result
	if start {
		res, err = descent.At(ctx, in, va)
	} else {
		res, err = descent.Containing(ctx, in, va)
	}
	if err != nil {
		return nil, "", "", err
	}
	pat := s.masked(res.Graph, sp)
	h := sha256.Sum256([]byte(c.File.Arch + ":" + pat))
	return res, "func:" + hex.EncodeToString(h[:]), pat, nil
}

func (s *Sample) funcAt(va uint64, start bool) (*FuncInfo, error) {
	res, key, pat, err := s.descend(va, start)
	if err != nil {
		return nil, err
	}
	c := s.code
	g := res.Graph
	fi := &FuncInfo{
		Label: g.Func.Label(), Start: g.Func.Start, End: g.Func.End, Offset: g.Func.Offset,
		Boundary: g.Func.Source.Boundary(), Blocks: len(g.Blocks), Insts: g.Insts, Note: res.Note,
		Graph: g, Listing: res.Listing, Key: key,
	}
	fi.Pattern = pat
	if len(pat) > maxPatternText {
		fi.Pattern = pat[:maxPatternText] + " …"
	}
	for _, t := range g.Calls {
		if len(fi.Callees) == maxRefs {
			break
		}
		fi.Callees = append(fi.Callees, FuncRef{VA: t, Label: s.label(t)})
	}
	fi.Callers = s.callers(g.Func.Start)
	if c.Hoods != nil {
		if hd, ok := c.Hoods.At(g.Func.Start); ok {
			for _, u := range hd.Members {
				if int(u.Obj) >= len(c.Hoods.Objs) {
					continue
				}
				o := c.Hoods.Objs[u.Obj]
				switch o.Kind {
				case hood.KString:
					if len(fi.Strings) < maxRefs {
						fi.Strings = append(fi.Strings, UsedString{Text: o.Raw, Wide: o.Wide})
					}
				case hood.KImport:
					if len(fi.Imports) < maxRefs {
						fi.Imports = append(fi.Imports, o.Text)
					}
				case hood.KTable:
					if len(fi.Tables) < maxRefs {
						fi.Tables = append(fi.Tables, o.Text)
					}
				}
			}
		}
	}
	return fi, nil
}

// masked is the function's code at the default masking level, block by
// block in address order: what changes with the load address or a relink
// is wildcarded, so the same routine in another sample gives the same
// text (and so the same func: key).
func (s *Sample) masked(g *code.Graph, sp *addr.Space) string {
	c := s.code
	n := codesig.Normalizer{Arch: c.File.Arch, Level: codesig.MaskOperands, Refs: codesig.RefsFrom(c.Xrefs), IsAddr: func(v uint64) bool {
		_, st := sp.Resolve(v)
		return st != addr.Unmapped
	}}
	var all codesig.Pattern
	data := s.Buf.Data
	blocks := slices.Clone(g.Blocks)
	sort.Slice(blocks, func(i, j int) bool { return blocks[i].Start < blocks[j].Start })
	for _, b := range blocks {
		if b.End <= b.Start || b.End-b.Start > uint64(len(data)) {
			continue
		}
		ln := int64(b.End - b.Start) //nolint:gosec // bounded by len(data) above
		if b.Offset < 0 || b.Offset > int64(len(data)) || ln > int64(len(data))-b.Offset {
			continue
		}
		p, _ := n.Linear(data[b.Offset:b.Offset+ln], b.Start)
		all.Append(p)
	}
	return all.Hex()
}

// label is a function's label at va.
func (s *Sample) label(va uint64) string {
	m := s.code.Model
	if m != nil {
		if f, ok := m.FuncAt(va); ok && f.Start == va {
			return f.Label()
		}
	}
	if s.code.Xrefs != nil {
		if d := s.code.Xrefs.Describe(va); d != "" {
			return d
		}
	}
	return fmt.Sprintf("sub_%x", va)
}

// containing names the function a site is in.
func (s *Sample) containing(va uint64) FuncRef {
	if m := s.code.Model; m != nil {
		if f, ok := m.FuncAt(va); ok {
			return FuncRef{VA: f.Start, Label: f.Label(), Site: va}
		}
	}
	if h := s.code.Hoods; h != nil {
		if i, ok := h.Containing(va); ok {
			hd := h.Hoods[i]
			return FuncRef{VA: hd.Func.Start, Label: hd.Label(), Site: va}
		}
	}
	return FuncRef{Label: "?", Site: va}
}

// callers are the sites that call or reference start: direct calls found
// by pattern in the executable sections (x86 call rel32, ARM64 bl) and the
// xref index's references to it (code pointers, RIP-relative loads).
func (s *Sample) callers(start uint64) []FuncRef {
	c := s.code
	sp := c.File.Space()
	data := s.Buf.Data
	var out []FuncRef
	seen := map[uint64]bool{}
	add := func(site uint64) bool {
		if !seen[site] {
			seen[site] = true
			out = append(out, s.containing(site))
		}
		return len(out) < maxRefs
	}
	if c.Xrefs != nil {
		for _, r := range c.Xrefs.To(start, start+1) {
			if !add(r.From) {
				return out
			}
		}
	}
	_ = buffer.Guard(func() {
		for _, r := range execRanges(c.File) {
			lo, hi := r.Offset, min(r.End(), int64(len(data)))
			switch c.File.Arch {
			case "x86", "x86_64":
				for i := lo; i+5 <= hi; i++ {
					if data[i] != 0xe8 {
						continue
					}
					va, ok := sp.OffsetToVA(i)
					if !ok {
						continue
					}
					rel := int64(int32(binary.LittleEndian.Uint32(data[i+1:]))) //nolint:gosec // rel32
					if uint64(int64(va)+5+rel) == start && !add(va) {           //nolint:gosec // VA arithmetic
						return
					}
				}
			case "arm64":
				for i := lo + (4-lo%4)%4; i+4 <= hi; i += 4 {
					w := binary.LittleEndian.Uint32(data[i:])
					if w>>26 != 0b100101 {
						continue
					}
					va, ok := sp.OffsetToVA(i)
					if !ok {
						continue
					}
					imm := int64(int32(w<<6) >> 6)                    //nolint:gosec // imm26, sign-extended
					if uint64(int64(va)+imm*4) == start && !add(va) { //nolint:gosec // VA arithmetic
						return
					}
				}
			}
		}
	})
	sort.Slice(out, func(i, j int) bool { return out[i].Site < out[j].Site })
	return out
}

// execRanges are f's executable file ranges, once each.
func execRanges(f *obj.File) []obj.Range {
	var out []obj.Range
	try := func(off int64) {
		if r, ok := funcmap.ExecSpan(f, off); ok && !slices.Contains(out, r) {
			out = append(out, r)
		}
	}
	for _, s := range f.Sections {
		if s.Size > 0 {
			try(s.Offset)
		}
	}
	if len(f.Sections) == 0 {
		for _, m := range f.Mappings {
			if m.Size > 0 {
				try(m.Offset)
			}
		}
	}
	return out
}

// Section names the section holding off ("" when none).
func (s *Sample) Section(off int64) string {
	c := s.Code()
	if c.File == nil {
		return ""
	}
	for _, sec := range c.File.Sections {
		if sec.Size > 0 && off >= sec.Offset && off < sec.Offset+sec.Size {
			return sec.Name
		}
	}
	return ""
}

// MaxFunctionKeys bounds FunctionKeys: past it a sample's later functions
// are not looked at.
const MaxFunctionKeys = 4096

// FunctionKey is the func: key of the function starting at va, without
// the rest of FuncInfo (callers, strings): what a lookup needs.
func (s *Sample) FunctionKey(va uint64) (string, error) {
	if c := s.Code(); c.Err != nil {
		return "", c.Err
	}
	_, key, _, err := s.descend(va, true)
	return key, err
}

// FunctionKeys is the func: key of every function the code model knows
// (its maps' starts and its seeds, MaxFunctionKeys at most) with the start
// it was found at, the lowest when two share a key: the subject lookup
// for kept function answers.
func (s *Sample) FunctionKeys() (map[string]uint64, error) {
	c := s.Code()
	if c.Err != nil {
		return nil, c.Err
	}
	var starts []uint64
	if c.Model != nil {
		for _, f := range c.Model.Funcs {
			starts = append(starts, f.Start)
		}
		for _, sd := range c.Model.Seeds {
			starts = append(starts, sd.VA)
		}
	}
	slices.Sort(starts)
	starts = slices.Compact(starts)
	if len(starts) > MaxFunctionKeys {
		starts = starts[:MaxFunctionKeys]
	}
	out := make(map[string]uint64, len(starts))
	for _, va := range starts {
		var key string
		var err error
		if gerr := buffer.Guard(func() { _, key, _, err = s.descend(va, true) }); gerr != nil || err != nil {
			continue
		}
		if _, ok := out[key]; !ok {
			out[key] = va
		}
	}
	return out, nil
}
