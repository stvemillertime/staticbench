package tui

import (
	"cmp"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"staticbench/internal/addr"
	"staticbench/internal/evidence"
	"staticbench/internal/parsers/obj"
	"staticbench/internal/session"
)

// Typed jump targets in the palette's goto mode:
// a file offset (0x1a40 or 6720), rva:2640,
// va:180002640, sym:DllRegisterServer, sec:.ndata and
// ev:yara:prod/Qak_Loader_A. RVAs and VAs are hex, with or without 0x.
// rva:, va:, sym: and sec: read the native parse the structure job made
// (the tab's obj.File); ev: reads the tab's evidence store.
// fn: opens a function in the function view by name (an
// export, a symbol, a PLT stub) or as sub_<va>.

// gotoCap is the most candidates one typed target lists.
const gotoCap = 50

// gotoKinds are the typed prefixes, in the order the hint lists them.
var gotoKinds = []string{"rva", "va", "sym", "sec", "fn", "ev"}

func hintItem(s string) paletteItem { return paletteItem{PaletteEntry: PaletteEntry{Title: s}} }

func jumpItem(title string, args Args) paletteItem {
	args.HasOffset = args.Key == "" && args.Item == 0
	return paletteItem{PaletteEntry: PaletteEntry{Command: "jump.to", Title: title, Args: args}, runnable: true}
}

// gotoItems resolves a goto query into palette entries: one jump for an
// offset, RVA or VA, the matching symbols, sections or evidence keys, or a
// hint saying why there is nothing to jump to.
func (a *App) gotoItems(target string) []paletteItem {
	if target == "" {
		return []paletteItem{hintItem("goto: 0x1a40 · rva: · va: · sym: · sec: · fn: · ev: · profile · filter · recipe")}
	}
	if items, ok := a.profileGoto(target); ok {
		return items
	}
	kind, rest, typed := strings.Cut(target, ":")
	if !typed || !slices.Contains(gotoKinds, strings.ToLower(kind)) {
		off, err := parseOffset(target)
		if err != nil {
			return []paletteItem{hintItem(fmt.Sprintf("goto: %q is not an offset or a typed target (rva: va: sym: sec: fn: ev:)", target))}
		}
		return []paletteItem{jumpItem(fmt.Sprintf("goto %#x", off), Args{Offset: off})}
	}
	rest = strings.TrimSpace(rest)
	if kind = strings.ToLower(kind); kind == "ev" {
		return a.gotoEvidence(rest)
	}
	if a.buf == nil {
		return []paletteItem{hintItem("goto: no sample open")}
	}
	if a.file == nil {
		if a.structView != nil && a.structView.Ready() {
			return []paletteItem{hintItem(kind + ": no native parse of this file (see the Structures view)")}
		}
		return []paletteItem{hintItem(kind + ": parsing…")}
	}
	switch kind {
	case "rva", "va":
		return a.gotoAddress(kind, rest)
	case "sym":
		return a.gotoSymbol(rest)
	case "fn":
		return a.gotoFunc(rest)
	default: // sec
		return a.gotoSection(rest)
	}
}

// parseHexAddr reads an RVA or VA: hex, 0x optional, _ separators allowed.
func parseHexAddr(s string) (uint64, error) {
	s = strings.ReplaceAll(strings.ToLower(s), "_", "")
	s = strings.TrimPrefix(s, "0x")
	return strconv.ParseUint(s, 16, 64)
}

// files is f and, for a fat Mach-O, its slices: the order addresses,
// symbols and sections are looked up in.
func files(f *obj.File) []*obj.File {
	return append([]*obj.File{f}, f.Slices...)
}

// sectionName names where off is, for titles and breadcrumbs ("" when no
// section holds it).
func sectionName(f *obj.File, off int64) string {
	if f == nil {
		return ""
	}
	for _, g := range files(f) {
		if s, ok := g.SectionAt(off); ok {
			return cmp.Or(s.Name, s.Segment)
		}
	}
	return ""
}

func (a *App) gotoAddress(kind, rest string) []paletteItem {
	if rest == "" {
		return []paletteItem{hintItem(kind + ": type a hex address (" + map[string]string{"rva": "rva:2640", "va": "va:180002640"}[kind] + ")")}
	}
	n, err := parseHexAddr(rest)
	if err != nil {
		return []paletteItem{hintItem(fmt.Sprintf("%s: %q is not a hex address", kind, rest))}
	}
	bss := false
	for _, f := range files(a.file) {
		if f.Slices != nil {
			continue // a fat head: each slice is tried with its own base
		}
		sp := f.Space()
		va := n
		if kind == "rva" {
			va = sp.RVAToVA(n)
		}
		off, st := sp.Resolve(va)
		if st != addr.InFile || off < 0 || off >= a.buf.Size {
			bss = bss || st == addr.NotInFile
			continue
		}
		title := fmt.Sprintf("goto %s:%#x → %#x", kind, n, off)
		if kind == "rva" {
			title = fmt.Sprintf("goto rva:%#x (va %#x) → %#x", n, va, off)
		}
		if s := sectionName(a.file, off); s != "" {
			title += " " + s
		}
		return []paletteItem{jumpItem(title, Args{Offset: off})}
	}
	if bss {
		return []paletteItem{hintItem(fmt.Sprintf("%s:%#x is loaded but not in the file (bss)", kind, n))}
	}
	return []paletteItem{hintItem(fmt.Sprintf("%s:%#x is not backed by file bytes", kind, n))}
}

// gotoSymbol lists the exports, imports and symbols whose name contains
// q (case-insensitive): exact names first, then prefixes, then the rest,
// each in file order. A symbol with no file offset is listed as a hint.
func (a *App) gotoSymbol(q string) []paletteItem {
	if q == "" {
		return []paletteItem{hintItem("sym: type part of an export, import or symbol name")}
	}
	lq := strings.ToLower(q)
	type cand struct {
		s    obj.Symbol
		rank int
	}
	var cs []cand
	for _, f := range files(a.file) {
		for _, s := range f.Symbols {
			ln := strings.ToLower(s.Name)
			rank := 2
			switch {
			case ln == lq:
				rank = 0
			case strings.HasPrefix(ln, lq):
				rank = 1
			case !strings.Contains(ln, lq):
				continue
			}
			cs = append(cs, cand{s, rank})
		}
	}
	if len(cs) == 0 {
		return []paletteItem{hintItem(fmt.Sprintf("sym: no symbol matches %q", q))}
	}
	slices.SortStableFunc(cs, func(x, y cand) int { return cmp.Compare(x.rank, y.rank) })
	var out []paletteItem
	for _, c := range cs[:min(len(cs), gotoCap)] {
		s := c.s
		name := s.Name
		if s.Library != "" {
			name = s.Library + "!" + s.Name
		}
		what := s.Kind.String()
		if s.Kind == obj.SymImport && s.Offset >= 0 {
			what = "import, IAT slot"
		}
		if s.Offset < 0 || s.Offset >= a.buf.Size {
			out = append(out, hintItem(fmt.Sprintf("sym %s (%s): not in file", name, what)))
			continue
		}
		n := max(min(s.Size, a.buf.Size-s.Offset), 1)
		out = append(out, jumpItem(fmt.Sprintf("sym %s → %#x (%s)", name, s.Offset, what), Args{Offset: s.Offset, Length: n}))
	}
	if len(cs) > gotoCap {
		out = append(out, hintItem(fmt.Sprintf("… %d more: type more of the name", len(cs)-gotoCap)))
	}
	return out
}

// gotoSection lists the sections whose name contains q; a jump selects
// the section's raw data, as Enter on a Structure section does.
func (a *App) gotoSection(q string) []paletteItem {
	lq := strings.ToLower(q)
	var exact, rest []paletteItem
	for _, f := range files(a.file) {
		for _, s := range f.Sections {
			name := s.Name
			if s.Segment != "" {
				name = s.Segment + "," + s.Name
			}
			ln := strings.ToLower(name)
			if lq != "" && !strings.Contains(ln, lq) {
				continue
			}
			var it paletteItem
			if s.Size <= 0 || s.Offset < 0 || s.Offset >= a.buf.Size {
				it = hintItem(fmt.Sprintf("sec %s: no bytes in the file", name))
			} else {
				n := min(s.Size, a.buf.Size-s.Offset)
				it = jumpItem(fmt.Sprintf("sec %s → %#x +%d", name, s.Offset, n), Args{Offset: s.Offset, Length: n})
			}
			if strings.EqualFold(s.Name, q) {
				exact = append(exact, it)
			} else {
				rest = append(rest, it)
			}
		}
	}
	out := slices.Concat(exact, rest)
	if len(out) == 0 {
		return []paletteItem{hintItem(fmt.Sprintf("sec: no section matches %q", q))}
	}
	return out[:min(len(out), gotoCap)]
}

// gotoEvidence lists the evidence whose key or value contains q
// (case-insensitive; a string's key is a hash, so its text is searched),
// exact matches first, then prefixes; a jump selects the evidence and goes to its first
// match, as n / N do.
func (a *App) gotoEvidence(q string) []paletteItem {
	if a.ev == nil {
		return []paletteItem{hintItem("ev: no evidence yet")}
	}
	if q == "" {
		return []paletteItem{hintItem("ev: type part of an evidence key (ev:yara:prod/Qak_Loader_A)")}
	}
	lq := strings.ToLower(q)
	var exact, prefix, rest []paletteItem
	more := 0
	var sc session.Scratch
	a.ev.Each(&sc, func(e *session.Entry) bool {
		lk, lv := strings.ToLower(e.Key), strings.ToLower(e.Value)
		if !strings.Contains(lk, lq) && !strings.Contains(lv, lq) {
			return true
		}
		if len(exact)+len(prefix)+len(rest) >= gotoCap && lk != lq {
			more++
			return true
		}
		lk, lv = strings.Clone(lk), strings.Clone(lv) // a string's are in sc's room
		e = a.ev.Own(e, &sc)
		title := "ev " + e.Key
		if e.Kind == evidence.KindString { // the key is a hash: show the text
			title += " " + evidenceCrumb(e)
		}
		it := jumpItem(title, Args{Key: e.Key})
		switch {
		case lk == lq || lv == lq:
			exact = append(exact, it)
		case strings.HasPrefix(lk, lq) || strings.HasPrefix(lv, lq):
			prefix = append(prefix, it)
		default:
			rest = append(rest, it)
		}
		return true
	})
	out := slices.Concat(exact, prefix, rest)
	if len(out) == 0 {
		return []paletteItem{hintItem(fmt.Sprintf("ev: no evidence key matches %q", q))}
	}
	if more > 0 {
		out = append(out, hintItem(fmt.Sprintf("… %d more: type more of the key", more)))
	}
	return out
}

// selectEvidence selects key in the Evidence panel (unfolding its section)
// and jumps to its first match, as n / N do.
func (a *App) selectEvidence(key string) {
	if a.ev == nil {
		a.status = "no evidence yet"
		return
	}
	if _, ok := a.ev.Key(key); !ok {
		a.status = "no evidence " + key
		return
	}
	if isRegionKey(key) {
		a.jumpEvidence(key)         // the hex cursor on its first span, as for any evidence
		if a.showRegion(key, nil) { // and its one home, its Structures row
			return
		}
	}
	if a.evPanel != nil {
		a.evPanel.SelectKey(key)
	}
	a.jumpEvidence(key)
}
