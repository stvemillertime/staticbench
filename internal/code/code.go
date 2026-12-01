// Package code is the per-sample code model:
// function ranges, seeds for recursive descent and import
// slots, built from the native parse by internal/code/funcmap. Blocks,
// edges and xrefs join it in later M3a branches.
//
// The model is not Evidence and never enters index.db. It lives in memory
// for the session (and, later, in an optional per-sample sidecar).
package code

import (
	"fmt"
	"slices"
	"sort"
	"strings"

	"staticbench/internal/parsers/obj"
)

// Source says how a function boundary or seed was found. A Func or Seed
// found more than one way carries every source.
type Source uint16

const (
	SrcEntry   Source = 1 << iota // the entry point
	SrcExport                     // an export (PE export table)
	SrcTLS                        // a PE TLS callback
	SrcPdata                      // a PE x64 .pdata RUNTIME_FUNCTION
	SrcFDE                        // an ELF .eh_frame FDE
	SrcSymbol                     // a symbol table entry naming code (ELF STT_FUNC)
	SrcPLT                        // an ELF PLT stub
	SrcHandler                    // a PE x64 exception or termination handler from unwind info
	SrcDataPtr                    // a code pointer found in data by the xref scanners
	SrcPclntab                    // a Go pclntab functab entry
	SrcCall                       // the target of a direct call (x86 call rel32, ARM64 bl), from the xref scan
)

var srcNames = []string{"entry", "export", "tls", "pdata", "fde", "symbol", "plt", "handler", "dataptr", "pclntab", "call"}

func (s Source) String() string {
	if s == 0 {
		return "none"
	}
	var parts []string
	for i, n := range srcNames {
		if s&(1<<i) != 0 {
			parts = append(parts, n)
		}
	}
	if s&SrcHeuristic != 0 {
		parts = append(parts, "heuristic")
	}
	return strings.Join(parts, "+")
}

// Exact reports whether s includes a source that states the function's
// extent (unwind metadata, a sized symbol, a PLT stub or a Go pclntab
// entry), as opposed to a start alone.
func (s Source) Exact() bool { return s&(SrcPdata|SrcFDE|SrcSymbol|SrcPLT|SrcPclntab) != 0 }

// Chunk is a half-open VA range [Start, End).
type Chunk struct {
	Start, End uint64
}

// Contains reports whether va is in c.
func (c Chunk) Contains(va uint64) bool { return va >= c.Start && va < c.End }

// Func is one function with a known extent.
type Func struct {
	Start, End uint64 // the primary range, [Start, End)
	Offset     int64  // file offset of Start
	Name       string // from an export, a symbol, a PLT relocation or the Go pclntab; "" when unnamed
	Source     Source
	// Crate is the Rust crate the function belongs to: from its
	// mangled symbol, or from the panic locations its code references.
	// "" when unknown or not Rust.
	Crate string
	// Chunks are further ranges of the same function: PE x64 chained
	// unwind info (a hot/cold split) attributes each fragment to its
	// primary RUNTIME_FUNCTION. Sorted by Start; never includes the
	// primary range.
	Chunks []Chunk
}

// Label is the function's name, or sub_<va> when it has none, prefixed
// with its Rust crate when one is known and the name does not already
// carry it (tokio::sub_4012a0, tokio::entry; a mangled _ZN5tokio… stays
// as it is), so fn: finds a crate's functions and a CODE_<label> rule
// says where it came from.
func (f Func) Label() string {
	name := f.Name
	if name == "" {
		name = fmt.Sprintf("sub_%x", f.Start)
	}
	if f.Crate != "" && !strings.Contains(name, f.Crate) {
		return f.Crate + "::" + name
	}
	return name
}

// Contains reports whether va is in the primary range or a chunk.
func (f Func) Contains(va uint64) bool {
	if va >= f.Start && va < f.End {
		return true
	}
	for _, c := range f.Chunks {
		if c.Contains(va) {
			return true
		}
	}
	return false
}

// Seed is an address where recursive descent may start.
type Seed struct {
	VA     uint64
	Offset int64 // file offset of VA; seeds that are not in the file are dropped
	Name   string
	Source Source
	// NotExec is set when VA is not in an executable section: a TLS
	// callback or export pointing into data is a known anti-analysis
	// trick, so the seed is kept and marked rather than dropped.
	NotExec bool
}

// Slot is an import slot: a PE IAT entry or an ELF GOT entry a dynamic
// relocation names. The import-call scanner resolves calls
// through these.
type Slot struct {
	VA     uint64
	Offset int64 // -1 when the slot is not in the file (bss)
	Name   string
	Lib    string // PE: the DLL; ELF: ""
}

// Model is one sample's code model.
type Model struct {
	Arch  string
	Funcs []Func // sorted by Start, one per Start
	Seeds []Seed // sorted by VA, one per VA
	Slots []Slot // sorted by VA
	// Anomalies are what the function-map parsers found malformed; the
	// maps keep everything that still made sense.
	Anomalies []obj.Anomaly
	// Capped names the tables cut at a work cap.
	Capped []string
	// Go describes the Go pclntab the map read, when there is one.
	Go *GoInfo
	// Rust describes the Rust metadata the crate labeller found,
	// set by WithCrates after the xref scan.
	Rust *RustInfo
	// Graphs are the functions recursive descent has built, added
	// by the UI goroutine as descent jobs land; nothing else writes them,
	// and a descent job reads only Funcs and Seeds.
	Graphs Graphs

	spans []span // every primary range and chunk, sorted by lo, for FuncAt
}

type span struct {
	lo, hi uint64
	fn     int
}

// Index builds the lookup FuncAt uses. funcmap.Build calls it; a Model
// built by hand calls it once Funcs is final.
func (m *Model) Index() {
	n := len(m.Funcs)
	for _, f := range m.Funcs {
		n += len(f.Chunks)
	}
	m.spans = make([]span, 0, n)
	for i, f := range m.Funcs {
		m.spans = append(m.spans, span{f.Start, f.End, i})
		for _, c := range f.Chunks {
			m.spans = append(m.spans, span{c.Start, c.End, i})
		}
	}
	slices.SortFunc(m.spans, func(a, b span) int {
		switch {
		case a.lo < b.lo:
			return -1
		case a.lo > b.lo:
			return 1
		}
		return 0
	})
}

// maxNest bounds how far FuncAt walks back over ranges that start before
// va: nested or overlapping ranges deeper than this are not searched.
const maxNest = 64

// FuncAt returns the function whose range or chunk holds va. When ranges
// overlap, the one starting closest below va wins (the innermost).
func (m *Model) FuncAt(va uint64) (Func, bool) {
	if m == nil {
		return Func{}, false
	}
	i := sort.Search(len(m.spans), func(i int) bool { return m.spans[i].lo > va })
	for j := i - 1; j >= 0 && j >= i-maxNest; j-- {
		if s := m.spans[j]; va < s.hi {
			return m.Funcs[s.fn], true
		}
	}
	return Func{}, false
}

// SeedAt returns the seed at va.
func (m *Model) SeedAt(va uint64) (Seed, bool) {
	if m == nil {
		return Seed{}, false
	}
	i := sort.Search(len(m.Seeds), func(i int) bool { return m.Seeds[i].VA >= va })
	if i < len(m.Seeds) && m.Seeds[i].VA == va {
		return m.Seeds[i], true
	}
	return Seed{}, false
}

// Summary is a one-line description for the status line.
func (m *Model) Summary() string {
	if m == nil {
		return "no function map"
	}
	s := fmt.Sprintf("%d functions, %d seeds", len(m.Funcs), len(m.Seeds))
	if len(m.Slots) > 0 {
		s += fmt.Sprintf(", %d import slots", len(m.Slots))
	}
	if m.Go != nil {
		s += fmt.Sprintf(", Go pclntab %s", m.Go.Version)
	}
	if m.Rust != nil {
		s += ", " + m.Rust.Summary()
	}
	if len(m.Anomalies) > 0 {
		s += fmt.Sprintf(", %d anomalies", len(m.Anomalies))
	}
	return s
}

// SrcHeuristic marks a function whose start was found by walking back to
// a likely prologue (no .pdata, FDE or symbol covers it, as in a
// 32-bit PE or a stripped ELF) and whose extent is only what recursive
// descent reached. It never appears in Model.Funcs, only on a Graph.
const SrcHeuristic Source = 1 << 15

// Boundary says, for the function view's header, how the function's
// boundary was found: ".pdata", "FDE", "symbol", "PLT", "heuristic", or
// the seed kind when only the start is known.
func (s Source) Boundary() string {
	switch {
	case s&SrcHeuristic != 0:
		return "heuristic"
	case s&SrcPdata != 0:
		return ".pdata"
	case s&SrcFDE != 0:
		return "FDE"
	case s&SrcPLT != 0:
		return "PLT"
	case s&SrcSymbol != 0:
		return "symbol"
	case s&SrcPclntab != 0:
		return "pclntab"
	case s&SrcExport != 0:
		return "export"
	case s&SrcTLS != 0:
		return "TLS callback"
	case s&SrcEntry != 0:
		return "entry"
	case s&SrcHandler != 0:
		return "handler"
	case s&SrcDataPtr != 0:
		return "data pointer"
	case s&SrcCall != 0:
		return "call target"
	}
	return "seed"
}

// EdgeKind says how control goes from one block to the next.
type EdgeKind uint8

const (
	EdgeFall  EdgeKind = iota // falls into the next block (a leader split it)
	EdgeJump                  // an unconditional direct jump
	EdgeTrue                  // a conditional branch, taken
	EdgeFalse                 // a conditional branch, not taken (the fallthrough)
	EdgeOut                   // a jump that leaves the function (a tail call); To is outside it
)

var edgeNames = [...]string{"fall", "jump", "true", "false", "out"}

func (k EdgeKind) String() string {
	if int(k) < len(edgeNames) {
		return edgeNames[k]
	}
	return "edge?"
}

// Edge is a control-flow edge between blocks, by block start VA.
type Edge struct {
	From, To uint64
	Kind     EdgeKind
}

// Block is a basic block: instructions back to back from Start to End,
// entered only at Start and left only at its last instruction.
type Block struct {
	Start, End uint64 // [Start, End)
	Offset     int64  // file offset of Start
	Insts      int
	// Unreached is set on a block recursive descent did not reach but that
	// was decoded anyway because the hit that opened the function lies in
	// it (code reached through a jump table, say).
	Unreached bool
}

// Contains reports whether va is in b.
func (b Block) Contains(va uint64) bool { return va >= b.Start && va < b.End }

// Graph is one function after recursive descent: its blocks and
// edges, the calls it makes, and how its boundary was found. A Graph's
// Func.End is the end of the function's range when a map states it, else
// the end of the highest block decoded.
type Graph struct {
	Func   Func
	Blocks []Block // sorted by Start
	Edges  []Edge  // sorted by From, then To
	Calls  []uint64
	Insts  int
	// Stops counts how blocks ended, by flow: returns, unresolved indirect
	// jumps, traps, invalid bytes, and the end of the function's range.
	Returns, Indirects, Traps, Invalids, AtEnd int
	// Capped is set when a work cap stopped the descent.
	Capped bool
	// Overlaps counts instructions that start inside another one (a jump
	// into the middle of an instruction: obfuscation, or a wrong start).
	Overlaps int
}

// BlockAt returns the index of the block holding va.
func (g *Graph) BlockAt(va uint64) (int, bool) {
	if g == nil {
		return 0, false
	}
	i := sort.Search(len(g.Blocks), func(i int) bool { return g.Blocks[i].Start > va })
	for j := i - 1; j >= 0 && j >= i-4; j-- {
		if g.Blocks[j].Contains(va) {
			return j, true
		}
	}
	return 0, false
}

// Contains reports whether a block of g holds va.
func (g *Graph) Contains(va uint64) bool {
	_, ok := g.BlockAt(va)
	return ok
}

// Graphs caches the functions recursive descent has built for a sample,
// keyed by start. It belongs to the UI goroutine: descent jobs return a
// Graph and the UI adds it, so the job never writes the model.
type Graphs struct {
	m map[uint64]*Graph
}

// Add caches g, replacing a graph with the same start.
func (gs *Graphs) Add(g *Graph) {
	if g == nil {
		return
	}
	if gs.m == nil {
		gs.m = map[uint64]*Graph{}
	}
	gs.m[g.Func.Start] = g
}

// Get returns the graph that starts at va.
func (gs *Graphs) Get(va uint64) (*Graph, bool) {
	g, ok := gs.m[va]
	return g, ok
}

// At returns a cached graph with a block holding va; the one starting
// closest below va wins.
func (gs *Graphs) At(va uint64) (*Graph, bool) {
	var best *Graph
	for _, g := range gs.m {
		if g.Func.Start <= va && g.Contains(va) && (best == nil || g.Func.Start > best.Func.Start) {
			best = g
		}
	}
	return best, best != nil
}

// Len is the number of cached graphs.
func (gs *Graphs) Len() int { return len(gs.m) }

// WithSeeds returns a copy of m with extra seeds merged in (code
// pointers the xref scanners found in data). m itself is not changed, so
// a descent job still reading it sees a consistent model; the caller
// swaps the copy in on the UI goroutine. A seed at a VA m already has
// only adds its source. Funcs, Slots and the FuncAt index are shared.
func (m *Model) WithSeeds(extra []Seed) *Model {
	if m == nil || len(extra) == 0 {
		return m
	}
	n := *m
	seeds := make([]Seed, 0, len(m.Seeds)+len(extra))
	seeds = append(seeds, m.Seeds...)
	seeds = append(seeds, extra...)
	slices.SortStableFunc(seeds, func(a, b Seed) int {
		switch {
		case a.VA < b.VA:
			return -1
		case a.VA > b.VA:
			return 1
		}
		return 0
	})
	out := seeds[:0]
	for _, s := range seeds {
		if k := len(out) - 1; k >= 0 && out[k].VA == s.VA {
			out[k].Source |= s.Source
			if out[k].Name == "" {
				out[k].Name = s.Name
			}
			continue
		}
		out = append(out, s)
	}
	n.Seeds = slices.Clip(out)
	return &n
}

// GoInfo describes a Go pclntab.
type GoInfo struct {
	// Version is the pclntab layout: "go1.2", "go1.16", "go1.18" or
	// "go1.20" (each covers the releases up to the next).
	Version string
	Offset  int64  // file offset of the pclntab header
	VA      uint64 // its VA; 0 when it is not mapped
	// Found says how it was found: the section name (".gopclntab",
	// "__gopclntab") or "magic" for a scan of a stripped binary.
	Found     string
	Funcs     int    // functab entries read
	TextStart uint64 // the base 1.18+ entry offsets are added to
}

// RustInfo describes what the crate labeller found.
type RustInfo struct {
	Commit string         // the rustc commit hash from /rustc/<hash>/ paths; "" when none
	Crates map[string]int // functions labelled per crate
	// Labelled counts functions labelled from symbols and from panic
	// locations.
	FromSymbols, FromPanics int
}

// Summary is "Rust (rustc 1a2b3c4d), 12 crates".
func (r *RustInfo) Summary() string {
	s := "Rust"
	if len(r.Commit) >= 8 {
		s += " (rustc " + r.Commit[:8] + ")"
	}
	if n := len(r.Crates); n > 0 {
		s += fmt.Sprintf(", %d crates", n)
	}
	return s
}

// WithCrates returns a copy of m with Rust crate labels on the functions
// that start at the map's keys, and info as m.Rust. Like
// WithSeeds, m is not changed: a descent job may still be reading it, and
// the caller swaps the copy in on the UI goroutine. A function that
// already has a crate keeps it.
func (m *Model) WithCrates(crates map[uint64]string, info *RustInfo) *Model {
	if m == nil || (len(crates) == 0 && info == nil) {
		return m
	}
	n := *m
	n.Rust = info
	if len(crates) > 0 {
		n.Funcs = slices.Clone(m.Funcs)
		for i := range n.Funcs {
			if c, ok := crates[n.Funcs[i].Start]; ok && n.Funcs[i].Crate == "" {
				n.Funcs[i].Crate = c
			}
		}
	}
	return &n
}
