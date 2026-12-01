// Package lnk parses Windows shell links ([MS-SHLLINK]) into the
// document model of internal/parsers/obj: the header, the target ID
// list's shell items, the LinkInfo, the StringData strings, every
// ExtraData block and the overlay after the terminal block, each located
// in the file, with the sb.lnk.* features.
//
// The fields YARA-X's lnk module reports are read the way it reads them
// (lib/src/modules/lnk/parser.rs, yara-x 1.25.0), so a mirrored value
// (obj.Feature.Mirror) is the one yr dump prints: StringData counts cut
// at 260 characters except the arguments, UTF-16 strings ended at their
// first NUL, the parse stopped where a structure runs past the end. An
// ANSI string is kept as its bytes, since the code page it was written
// in is not in the file; one that is not UTF-8 has no mirror, because
// YARA-X reads it as lossy UTF-8. Shell items and ExtraData blocks are
// decoded after Joachim Metz's libfwsi and liblnk notes where Microsoft
// does not define them. Nothing is resolved, executed or written.
package lnk

import (
	"context"
	"encoding/binary"
	"fmt"
	"strconv"
	"strings"
	"unicode/utf8"

	"staticbench/internal/buffer"
	"staticbench/internal/evidence"
	"staticbench/internal/format"
	"staticbench/internal/parsers/obj"
)

const (
	headerSize = 0x4c
	// maxText caps the text of an sb.lnk value with no mirror (obj.Clip).
	maxText = 512
	// maxValues caps the distinct values of one feature path, maxSpans
	// the places recorded for one, maxRows the rows of one list.
	maxValues = 1024
	maxSpans  = 16
	maxRows   = 512
	// maxStringCount is the StringData count Windows reads for every
	// string but the arguments (YARA-X issue 379; LnkParse3).
	maxStringCount = 260
	// argsChunk is how many characters one row of a long command line
	// shows.
	argsChunk = 96
	// hugeOverlay is the overlay size called huge.
	hugeOverlay = 64 << 10
)

var le = binary.LittleEndian

// Parse parses data as a shell link. It returns a nil File only when
// data does not start with a shell link header; otherwise err (wrapping
// obj.ErrMalformed) lists the anomalies of a File that is still useful.
func Parse(data []byte) (*obj.File, error) { return ParseCtx(context.Background(), data) }

// ParseCtx is Parse that stops when ctx ends: the File
// holds what was read by then and is marked Capped "deadline".
func ParseCtx(ctx context.Context, data []byte) (*obj.File, error) {
	var f *obj.File
	gerr := buffer.Guard(func() { f = parse(data, obj.Stop(ctx)); f.Finish() })
	if gerr != nil {
		return nil, gerr
	}
	if f.Format == "" {
		return nil, &obj.MalformedError{Format: format.LNK, Anomalies: f.Anomalies}
	}
	return f, f.Err()
}

type parser struct {
	f       *obj.File
	d       []byte
	size    int64
	vals    map[string]int
	perPath map[string]int
	capped  map[string]bool
	flags   uint32
	unicode bool

	// What the anomaly checks compare.
	args                str
	icon, iconEnv       string
	envTarget           string
	idPath, infoPath    string
	relPath             string
	codepage            uint32
	trackers            []tracker
	overlayAt, overlayN int64
}

// str is one StringData string as read.
type str struct {
	set      bool
	text     string // UTF-16 to its first NUL, or the ANSI bytes
	at, n    int64  // its characters' bytes
	count    int    // the characters the count states
	ansi     bool
	afterNUL int // characters after a NUL inside a UTF-16 string
}

func parse(data []byte, stop func() bool) *obj.File {
	f := obj.NewFileStop(int64(len(data)), stop)
	if !format.LNKHeader(data) || len(data) < headerSize {
		f.Anomaly("no-header", 0, "does not start with a shell link header (0x4C and the shell link CLSID)")
		return f
	}
	p := &parser{f: f, d: data, size: int64(len(data)), vals: map[string]int{}, perPath: map[string]int{}, capped: map[string]bool{}}
	f.Format, f.Title = format.LNK, "Windows shortcut (LNK)"
	p.header()
	off, ok := int64(headerSize), true
	if p.flags&flagIDList != 0 {
		off, ok = p.idList(off)
	}
	if ok && p.flags&flagLinkInfo != 0 {
		off, ok = p.linkInfo(off)
	}
	if ok {
		off, ok = p.stringData(off)
	}
	if ok {
		p.extraData(off)
	}
	p.emitTrackers()
	p.checks()
	for path := range p.capped {
		f.Capped = append(f.Capped, path)
	}
	f.AddAnomalyFeatures("sb.lnk.anomaly", 0, p.size)
	return f
}

// add records a feature value once, with up to maxSpans spans.
func (p *parser) add(path, value, mirror string, spans ...obj.Loc) {
	if value == "" {
		return
	}
	k := path + "\x00" + value + "\x00" + mirror
	if i, ok := p.vals[k]; ok {
		ft := &p.f.Features[i]
		for _, s := range spans {
			if len(ft.Spans) < maxSpans && s.Length > 0 && s.Offset >= 0 {
				ft.Spans = append(ft.Spans, s)
			}
		}
		return
	}
	if p.perPath[path] >= maxValues {
		p.capped[path] = true
		return
	}
	p.perPath[path]++
	p.vals[k] = len(p.f.Features)
	p.f.Add(path, value, mirror, spans...)
}

// text records a value with no mirror, cut at maxText characters.
func (p *parser) text(path, value string, spans ...obj.Loc) {
	v, full := obj.Clip(value, maxText)
	n := len(p.f.Features)
	p.add(path, v, "", spans...)
	if full > 0 && len(p.f.Features) > n {
		p.f.Features[n].Len = full
	}
}

// mirrored records a value YARA-X reports at lnk.<field> too.
func (p *parser) mirrored(field, value string, spans ...obj.Loc) {
	p.add("sb.lnk."+field, value, "lnk."+field, spans...)
}

// u16, u32, u64 read inside the buffer; ok is false past its end.
func (p *parser) u16(off int64) (uint16, bool) {
	b, ok := obj.Bytes(p.d, obj.U64(off), 2)
	if !ok || off < 0 {
		return 0, false
	}
	return le.Uint16(b), true
}

func (p *parser) u32(off int64) (uint32, bool) {
	b, ok := obj.Bytes(p.d, obj.U64(off), 4)
	if !ok || off < 0 {
		return 0, false
	}
	return le.Uint32(b), true
}

func (p *parser) bytes(off, n int64) []byte {
	if off < 0 || n < 0 {
		return nil
	}
	b, _ := obj.Bytes(p.d, obj.U64(off), obj.U64(n))
	return b
}

func (p *parser) header() {
	d := p.d
	p.flags = le.Uint32(d[0x14:])
	p.unicode = p.flags&flagUnicode != 0
	attrs := le.Uint32(d[0x18:])
	size := le.Uint32(d[0x34:])
	iconIndex := le.Uint32(d[0x38:])
	show := le.Uint32(d[0x3c:])
	hotkey := le.Uint16(d[0x40:])
	hdr := obj.Part{Label: "header", Range: obj.Range{Offset: 0, Length: headerSize}, Cells: []string{"0x0", sizeText(headerSize)}, Right: []bool{false, false}}
	row := func(label, cell, detail string, off, n int64, path, value string) {
		hdr.Children = append(hdr.Children, obj.Part{Label: label, Cells: []string{cell}, Detail: detail, Range: obj.Range{Offset: off, Length: n}, Path: path, Value: value})
	}
	names := flagNames(p.flags)
	for _, n := range names {
		p.add("sb.lnk.flags", n, "", obj.L(0x14, 4, "LinkFlags"))
	}
	row("flags", fmt.Sprintf("%#08x", p.flags), strings.Join(names, ", "), 0x14, 4, "", "")
	if p.flags&^knownFlags != 0 {
		p.f.Anomaly("unknown-flags", 0x14, "flag bits %#x are not defined", p.flags&^knownFlags)
	}
	av := strconv.FormatUint(uint64(attrs), 10)
	p.mirrored("file_attributes", av, obj.L(0x18, 4, "FileAttributes"))
	row("attributes", fmt.Sprintf("%#x", attrs), strings.Join(attrNames(attrs), ", "), 0x18, 4, "sb.lnk.file_attributes", av)
	for i, name := range []string{"created", "accessed", "modified"} {
		off := int64(0x1c + 8*i)
		field := []string{"creation_time", "access_time", "write_time"}[i]
		ft := le.Uint64(d[off:])
		unix, ok := unixTime(ft)
		if !ok {
			row(name, "not set", "", off, 8, "", "")
			continue
		}
		v := strconv.FormatInt(unix, 10)
		p.mirrored(field, v, obj.L(off, 8, name))
		row(name, fileTimeText(ft), "", off, 8, "sb.lnk."+field, v)
	}
	sv := strconv.FormatUint(uint64(size), 10)
	p.mirrored("file_size", sv, obj.L(0x34, 4, "FileSize"))
	row("target size", sv, "bytes, as the target had when the link was made", 0x34, 4, "sb.lnk.file_size", sv)
	iv := strconv.FormatUint(uint64(iconIndex), 10)
	p.mirrored("icon_index", iv, obj.L(0x38, 4, "IconIndex"))
	row("icon index", iv, "", 0x38, 4, "sb.lnk.icon_index", iv)
	showV, showD := showCommand(show)
	if showV != "" {
		p.mirrored("show_command", showV, obj.L(0x3c, 4, "ShowCommand"))
	}
	row("show command", strconv.FormatUint(uint64(show), 10), showD, 0x3c, 4, "sb.lnk.show_command", showV)
	hk := hotkeyText(hotkey)
	if hotkey != 0 {
		p.add("sb.lnk.hotkey", hk, "", obj.L(0x40, 2, "HotKey"))
		row("hotkey", hk, "", 0x40, 2, "sb.lnk.hotkey", hk)
	} else {
		row("hotkey", "none", "", 0x40, 2, "", "")
	}
	if le.Uint16(d[0x42:]) != 0 || le.Uint32(d[0x44:]) != 0 || le.Uint32(d[0x48:]) != 0 {
		p.f.Anomaly("reserved-not-zero", 0x42, "the header's reserved fields are not zero")
	}
	p.f.Parts = append(p.f.Parts, hdr)
}

// unixTime is a FILETIME in unix seconds, as YARA-X converts it: none
// for 0 or a time before 1970.
func unixTime(ft uint64) (int64, bool) {
	s := ft / 10_000_000
	if s < 11644473600 {
		return 0, false
	}
	return int64(s - 11644473600), true //nolint:gosec // at most 1.8e12
}

// fileTimeText draws a FILETIME to its 100 ns (evidence.StampTime).
func fileTimeText(ft uint64) string {
	if t, ok := evidence.Filetime(ft); ok {
		return evidence.StampTime(t)
	}
	u, _ := unixTime(ft)
	return evidence.Stamp(u)
}

// stringData reads the five StringData strings the flags name.
func (p *parser) stringData(off int64) (int64, bool) {
	part := obj.Part{Label: "strings", Open: true, Right: []bool{true}}
	start := off
	n := 0
	for i, sf := range stringFields {
		if p.flags&sf.flag == 0 {
			continue
		}
		count, ok := p.u16(off)
		if !ok {
			p.f.Anomaly("string-past-eof", off, "the %s string's count is past the end", sf.label)
			p.endStrings(&part, start, off, n)
			return off, false
		}
		c := int(count)
		if sf.field != "cmd_line_args" && c > maxStringCount {
			p.f.Anomaly("string-over-260", off, "the %s string's count is %d characters: Windows reads %d and what follows is read as the next field", sf.label, c, maxStringCount)
			c = maxStringCount
		}
		nb := int64(c)
		if p.unicode {
			nb *= 2
		}
		b := p.bytes(off+2, nb)
		if b == nil {
			p.f.Anomaly("string-past-eof", off, "the %s string (%d characters) runs past the end", sf.label, c)
			p.endStrings(&part, start, off, n)
			return off, false
		}
		s := str{set: true, at: off + 2, n: nb, count: int(count), ansi: !p.unicode}
		if p.unicode {
			s.text, s.afterNUL = utf16z(b)
		} else {
			s.text = string(b)
		}
		row := p.stringRow(i, s)
		part.Children = append(part.Children, row)
		n++
		off += 2 + nb
	}
	p.endStrings(&part, start, off, n)
	return off, true
}

func (p *parser) endStrings(part *obj.Part, start, end int64, n int) {
	if n == 0 {
		return
	}
	part.Label = fmt.Sprintf("strings (%d)", n)
	part.Range = obj.Range{Offset: start, Length: end - start}
	p.f.Parts = append(p.f.Parts, *part)
}

type stringField struct {
	flag         uint32
	field, label string
}

var stringFields = []stringField{
	{flagName, "name", "name"},
	{flagRelativePath, "relative_path", "relative path"},
	{flagWorkingDir, "working_dir", "working dir"},
	{flagArguments, "cmd_line_args", "arguments"},
	{flagIconLocation, "icon_location", "icon location"},
}

// stringRow records one string's features and returns its row.
func (p *parser) stringRow(i int, s str) obj.Part {
	sf := stringFields[i]
	loc := obj.L(s.at, s.n, sf.label)
	path := "sb.lnk." + sf.field
	if s.ansi && !utf8.ValidString(s.text) {
		// YARA-X reads it as lossy UTF-8: its value differs, so this
		// one is staticbench's alone.
		p.text(path, s.text, loc)
	} else {
		p.mirrored(sf.field, s.text, loc)
	}
	value := s.text
	if s.ansi && !utf8.ValidString(s.text) {
		value, _ = obj.Clip(s.text, maxText)
	}
	row := obj.Part{Label: sf.label, Cells: []string{strconv.Itoa(utf8.RuneCountInString(s.text))}, Detail: s.text,
		Range: obj.Range{Offset: s.at, Length: s.n}, Path: path, Value: value}
	if s.text == "" {
		row.Path, row.Value = "", ""
	}
	var notes []string
	if s.ansi {
		notes = append(notes, "ANSI, code page unknown")
		if p.codepage != 0 {
			notes = append(notes, fmt.Sprintf("console code page %d", p.codepage))
		}
	}
	if s.afterNUL > 0 {
		notes = append(notes, fmt.Sprintf("%d characters after a NUL", s.afterNUL))
		p.f.Anomaly("string-has-nul", s.at, "the %s string has a NUL with %d characters after it, which a reader that stops there does not show", sf.label, s.afterNUL)
	}
	switch sf.field {
	case "cmd_line_args":
		p.args = s
		pad, what := padding(s.text)
		rest := s.text
		if pad > 0 {
			rest = string([]rune(s.text)[pad:])
			p.add("sb.lnk.padding", strconv.Itoa(pad), "", loc)
			notes = append(notes, fmt.Sprintf("%d leading padding characters (%s)", pad, what))
		}
		row.Detail = strings.Join(append(notes, rest), " · ")
		notes = nil
		row.Children = p.argChunks(s, pad)
	case "icon_location":
		p.icon = s.text
	case "relative_path":
		p.relPath = s.text
	}
	if len(notes) > 0 {
		row.Detail = strings.Join(append(notes, s.text), " · ")
	}
	return row
}

// argChunks splits a long command line, its padding left out, into
// rows of argsChunk characters located at their bytes.
func (p *parser) argChunks(s str, skip int) []obj.Part {
	runes := []rune(s.text)
	if len(runes)-skip <= argsChunk {
		return nil
	}
	var rows []obj.Part
	at := s.at
	for i, r := range runes {
		if i >= skip {
			break
		}
		at += runeBytes(r, s.ansi)
	}
	for i := skip; i < len(runes) && len(rows) < maxRows; i += argsChunk {
		j := min(i+argsChunk, len(runes))
		var n int64
		for _, r := range runes[i:j] {
			n += runeBytes(r, s.ansi)
		}
		n = min(n, s.at+s.n-at)
		rows = append(rows, obj.Part{Label: string(runes[i:j]), Range: obj.Range{Offset: at, Length: n}})
		at += n
	}
	return rows
}

// runeBytes is how many bytes r took in the string.
func runeBytes(r rune, ansi bool) int64 {
	switch {
	case ansi:
		if r == utf8.RuneError {
			return 1
		}
		return int64(utf8.RuneLen(r))
	case r >= 0x10000:
		return 4
	}
	return 2
}

// padding counts the leading whitespace and control characters, and
// names them ("0x1c ×300").
func padding(s string) (int, string) {
	n := 0
	counts := map[rune]int{}
	var order []rune
	for _, r := range s {
		if !isPad(r) {
			break
		}
		if counts[r] == 0 {
			order = append(order, r)
		}
		counts[r]++
		n++
	}
	if n == 0 {
		return 0, ""
	}
	var parts []string
	for i, r := range order {
		if i == 4 {
			parts = append(parts, "…")
			break
		}
		parts = append(parts, fmt.Sprintf("%#x ×%d", r, counts[r]))
	}
	return n, strings.Join(parts, ", ")
}

func isPad(r rune) bool {
	switch {
	case r < 0x20, r == 0x7f, r == ' ', r == 0xa0, r == 0x85, r == 0x1680, r >= 0x2000 && r <= 0x200f,
		r == 0x2028, r == 0x2029, r == 0x202f, r == 0x205f, r == 0x3000, r == 0xfeff:
		return true
	}
	return false
}

// utf16z decodes UTF-16LE to its first NUL, as YARA-X does, and counts
// the characters past the NUL that are not NUL themselves.
func utf16z(b []byte) (string, int) {
	for i := 0; i+1 < len(b); i += 2 {
		if b[i] == 0 && b[i+1] == 0 {
			after := 0
			for j := i + 2; j+1 < len(b); j += 2 {
				if b[j] != 0 || b[j+1] != 0 {
					after++
				}
			}
			return obj.UTF16(b[:i]), after
		}
	}
	return obj.UTF16(b), 0
}

// cstr is the bytes up to the first NUL.
func cstr(b []byte) string {
	for i, c := range b {
		if c == 0 {
			return string(b[:i])
		}
	}
	return string(b)
}

// mirrorText records a value YARA-X reads as lossy UTF-8: mirrored when
// it is UTF-8, staticbench's alone when it is not.
func (p *parser) mirrorText(field, value string, spans ...obj.Loc) {
	if utf8.ValidString(value) {
		p.mirrored(field, value, spans...)
		return
	}
	p.text("sb.lnk."+field, value, spans...)
}

func sizeText(n int64) string {
	switch {
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MB", float64(n)/(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%d KB", n>>10)
	}
	return fmt.Sprintf("%d B", n)
}

func hexOff(off int64) string { return fmt.Sprintf("%#x", off) }

func plural(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return strconv.Itoa(n) + " " + many
}
