package evlist

import (
	"fmt"
	"strings"

	"github.com/charmbracelet/x/ansi"

	"staticbench/internal/evidence"
	"staticbench/internal/session"
	"staticbench/internal/termsafe"
	"staticbench/internal/tui/views"
)

// A feature row in the 26-cell panel has room for a dozen cells of path
// and value beside its counts. Cut to its first three
// characters, dotnet.assembly.name and dotnet.assembly_refs.name both
// read "ass…name". So the path is shortened by a rule that keeps what
// tells two paths of one module apart: its last segment whole (where the
// paths of a message differ), and each segment before it written with
// the short words below (assembly_refs.name is asm_refs.name,
// classes.methods.parameters.name is cls.mth.par.name). No two paths of
// one module's schema shorten alike (TestAbbrevPathUnique). When even
// the short form has no room, its end is kept ("…refs.name"). Hovering
// the row shows the whole path; the Inspector has the key and value.
//
// Whole or short is chosen for a group of paths, not for a row:
// signatures.issuer had room and was
// written whole beside sig.cert.issuer, and read as another structure.
// When one row of a group has no room for its path whole, every row of
// the group is in short words (shortGroups).

// shortWords are the words a path's segments are written with before its
// last one. A word not listed keeps its first four letters when it is
// longer than five.
var shortWords = map[string]string{
	"assembly":          "asm",
	"attributes":        "attr",
	"certificates":      "cert",
	"characteristics":   "chr",
	"classes":           "cls",
	"commands":          "cmd",
	"countersignatures": "csig",
	"data":              "data",
	"delayed":           "dly",
	"directories":       "dir",
	"dynamic":           "dyn",
	"entitlements":      "ent",
	"export":            "exp",
	"exports":           "exp",
	"fields":            "fld",
	"functions":         "fn",
	"generic":           "gen",
	"header":            "hdr",
	"import":            "imp",
	"library":           "lib",
	"imports":           "imp",
	"methods":           "mth",
	"number":            "n",
	"parameters":        "par",
	"resources":         "res",
	"rich":              "rich",
	"sections":          "sec",
	"segments":          "seg",
	"signature":         "sig",
	"signatures":        "sig",
	"signer":            "sgn",
	"symbols":           "sym",
	"version":           "ver",
}

// abbrevPath is a feature path (its module already dropped) as a row
// writes it: each segment but the last in short words, the last whole
// but for a leading number_of_ (n_).
func abbrevPath(p string) string {
	segs := strings.Split(p, ".")
	for i, s := range segs {
		if i == len(segs)-1 {
			if rest, ok := strings.CutPrefix(s, "number_of_"); ok {
				segs[i] = "n_" + rest
			}
			break
		}
		segs[i] = shortWordsOf(s, true)
	}
	return strings.Join(segs, ".")
}

// abbrevAll is abbrevPath with the listed words of the last segment
// short too (dll_characteristics is dll_chr), but not cut to four
// letters, where the last segments of one message differ
// (classes.name, classes.namespace): what a row with no room for the
// last segment whole writes. It is unique in a module as well.
func abbrevAll(p string) string {
	segs := strings.Split(p, ".")
	for i, s := range segs {
		segs[i] = shortWordsOf(s, i < len(segs)-1)
	}
	return strings.Join(segs, ".")
}

// shortWordsOf writes one segment in short words; cut also cuts a word
// not listed to its first four letters when it is longer than five.
func shortWordsOf(s string, cut bool) string {
	words := strings.Split(s, "_")
	out := words[:0]
	for _, w := range words {
		switch short, ok := shortWords[w]; {
		case w == "of" || w == "details" && len(out) > 0:
			continue // number_of_x: n_x; import_details: imp
		case ok:
			w = short
		case cut && len(w) > 5:
			w = w[:4]
		}
		out = append(out, w)
	}
	return strings.Join(out, "_")
}

// fitPath is the path for a row of w cells whose value is vw cells: the
// path whole (unless short: a row of its group has no room for that),
// else in short words (abbrevPath, then abbrevAll), else the end of the
// shortest. The
// path keeps all of its short form while the value has minVal cells
// left; past that it gives up its front.
func fitPath(path string, vw, w int, short bool) string {
	if !short && fitsWhole(path, vw, w) {
		return path
	}
	room := max(w-1-min(vw, minVal), 3)
	p := abbrevPath(path)
	if pw := ansi.StringWidth(p); pw+1+vw <= w || pw <= room {
		return p
	}
	p = abbrevAll(path)
	pw := ansi.StringWidth(p)
	if pw <= room {
		return p
	}
	return "…" + ansi.TruncateLeft(p, pw-(room-1), "")
}

// fitsWhole reports whether a row of w cells has room for path whole
// beside a value of vw cells.
func fitsWhole(path string, vw, w int) bool {
	return ansi.StringWidth(path)+1+vw <= w
}

// pathGroup is what the paths of one structure share, and what whole or
// short is chosen for: the first part of a path whose module is dropped
// (signatures, of signatures.issuer and signatures.certificates.issuer).
func pathGroup(p string) string {
	g, _, _ := strings.Cut(p, ".")
	return g
}

// shortStamp is what shortGroups was worked out from: the rows, and the
// prevalence that widens their counts.
type shortStamp struct {
	gen  uint64
	prev int
	ok   bool
}

// shortGroups works out v.short for a panel w cells wide: the groups
// with a row that has no room for its path whole. It reads every row
// of the list, not the frame's, so a group is written one way however
// far the list is scrolled, and only when the rows or their counts
// changed. The room is the least a row can have (the widest counts of
// the list), so a row the frame gives more is in short words too when
// its group is.
func (v *View) shortGroups(esc func(string) string, w int) {
	at := shortStamp{gen: v.gen, ok: true}
	if st := v.store(); st != nil {
		at.prev = st.Changes().Prevalence
	}
	if at == v.shortAt {
		return
	}
	v.shortAt = at
	clear(v.short)
	if v.short == nil {
		v.short = map[string]bool{}
	}
	room := w - 1
	if bw := v.measure(0, len(v.rows)).w; bw > 0 {
		room = w - bw - 2
	}
	room = max(room, 1)
	for i := range v.rows {
		r := &v.rows[i]
		if r.kind == rowPath {
			p := dropModule(r.text)
			right := views.Commas(r.count) + " " + PathFolded
			if !fitsWhole(p, 0, max(w-ansi.StringWidth(right)-2, 1)) {
				v.short[pathGroup(p)] = true
			}
			continue
		}
		e := r.entry
		if r.kind == rowDerived {
			e = r.dent
		}
		if e == nil || e.Kind != evidence.KindFeature || r.in {
			continue
		}
		g := pathGroup(dropModule(featurePath(e)))
		if !v.short[g] && !labelWhole(e, labelWith(esc, e), room) {
			v.short[g] = true
		}
	}
}

// labelWhole reports whether a feature's label s has its path whole in a
// row of w cells: what cutLabel writes when nothing makes it short.
func labelWhole(e *session.Entry, s string, w int) bool {
	if ansi.StringWidth(s) <= w {
		return true
	}
	path, value, _ := strings.Cut(s, " ")
	vw := ansi.StringWidth(value)
	if _, ok := e.TimeText(); ok {
		vw = min(vw, 10) // cutLabel: a time gives way down to its date
	}
	return fitsWhole(path, vw, w)
}

// minVal is the least a feature row keeps for its value before its path
// gives up its front.
const minVal = 4

// cutValue fits a value into w cells: cut in the middle, so its start
// and its end are both there ("kernel32.dll!Sleep" as "kern…Sleep"), or
// at the right when w is too small for both.
func cutValue(v string, w int) string {
	n := ansi.StringWidth(v)
	if n <= w {
		return v
	}
	if w < 5 {
		return ansi.Truncate(v, max(w, 1), "…")
	}
	left := (w - 1) * 3 / 5
	right := w - 1 - left
	return ansi.Truncate(v, left, "") + "…" + ansi.TruncateLeft(v, n-right, "")
}

// TipAt implements views.Tipper: over a feature's row or a path's row,
// the whole path, which the row may have shortened. The badge's counts
// are the glossary's.
func (v *View) TipAt(p views.Point) (title, text string, ok bool) {
	v.sync()
	for _, c := range v.headChips {
		if c.zone != views.ZoneEvProfile || p.Y != c.y || p.X < c.x0 || p.X >= c.x1 {
			continue
		}
		if c.kind == evidence.KindString {
			h := v.strFilters().Hide
			return h.Label(), views.StringsFilterTip, true
		}
		l := v.lensFor(c.kind)
		if l == nil {
			break
		}
		text := fmt.Sprintf("The filter of %s, its profile: it decides which of this section's rows are listed and in what order. Each section has its own chip, in the same words (all, no goodware, rare). Click it to step to the next (] P with the cursor in the section; [ P steps back).", SectionTitle(c.kind))
		if d := l.Profile().Description; d != "" {
			text += " This one: " + termsafe.Line(d) + "."
		}
		if l.Modified() {
			text += " The * says :filter changed it since it was picked: stepping the chip, or \\ \\, puts it back; g s saves it as a profile of its own."
		}
		return l.LabelFor(c.kind), text, true
	}
	if p.Y < chipRows || v.onRail(p.Y) || (v.sticky >= 0 && p.Y == chipRows) {
		return "", "", false
	}
	r, ok := v.nav.RowAt(p.Y, chipRows)
	if !ok {
		return "", "", false
	}
	row := v.rows[r]
	switch {
	case row.kind == rowPath:
		return row.text, fmt.Sprintf("A feature path with %s values in this file: Space or a click lists them under it (▾), or folds them (▸). ", views.Commas(row.count)) + shortTip, true
	case row.kind == rowEntry && row.entry.Kind == evidence.KindFeature:
		if v.cols.w > 0 && p.X >= v.width-v.cols.w {
			return "", "", false // the counts
		}
		return featurePath(row.entry), "A feature: a fact about the file at this path, from a YARA-X module or a native parser. " + shortTip, true
	}
	return "", "", false
}

// KeyAt implements views.KeyPointer: the evidence of the row at p.
func (v *View) KeyAt(p views.Point) (string, bool) {
	v.sync()
	if p.Y < chipRows || v.onRail(p.Y) || (v.sticky >= 0 && p.Y == chipRows) {
		return "", false
	}
	r, ok := v.nav.RowAt(p.Y, chipRows)
	if !ok || v.rows[r].kind != rowEntry || v.rows[r].entry == nil {
		return "", false
	}
	return v.rows[r].entry.Key, true
}

// shortTip says how a feature row shortens its path.
const shortTip = "The row drops the module and, when it or another row of its group (signatures, sections) has no room, writes each part of the path but the last in short words (asm assembly, cls classes, mth methods, par parameters, sig signatures, csig countersignatures, cert certificates, sec sections, imp import, n_ number_of_), or keeps only its end after a …. The Inspector has the whole key and value."
