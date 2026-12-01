// Package rtf parses RTF documents into the document model of
// internal/parsers/obj: every embedded object's \objdata located in the
// file, and the sb.rtf.* features.
//
// It tokenizes groups and control words in one pass and reads the first
// kilobytes of each object's hex data for its OLE 1.0 header: the class,
// and what the native data starts as. Nothing is executed or rendered,
// and nothing is written.
package rtf

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"strconv"
	"strings"
	"unicode/utf8"

	"staticbench/internal/buffer"
	"staticbench/internal/derive/transform"
	"staticbench/internal/format"
	"staticbench/internal/parsers/obj"
	"staticbench/internal/parsers/ole"
)

const (
	// maxDepth bounds the group stack; deeper groups are still balanced.
	maxDepth = 1024
	// maxHead is how much of an object's data is decoded for its header.
	maxHead = 4096
	// maxText bounds a captured text value.
	maxText = 512
	// maxValues caps the distinct values of one feature path, maxSpans
	// the places recorded for one.
	maxValues = 1024
	maxSpans  = 16
)

// watched are the control words worth a feature: what embeds, links,
// updates on open, or carries raw bytes.
var watched = map[string]bool{
	"object": true, "objdata": true, "objemb": true, "objlink": true, "objautlink": true, "objocx": true, "objhtml": true,
	"objupdate": true, "objclass": true, "bin": true, "ddeauto": true, "dde": true, "template": true, "datastore": true,
	"pict": true, "field": true, "fldinst": true, "datafield": true, "themedata": true, "macpict": true,
}

// captured are the destinations whose text becomes a feature.
var captured = map[string]string{
	"fldinst": "sb.rtf.fields", "template": "sb.rtf.template", "generator": "sb.rtf.generator", "objclass": "sb.rtf.objects.objclass",
	"author": "sb.rtf.info.author", "operator": "sb.rtf.info.operator", "title": "sb.rtf.info.title", "company": "sb.rtf.info.company",
}

// Parse parses data as RTF. It returns a nil File only when data does
// not start an RTF document; otherwise err (wrapping obj.ErrMalformed)
// lists the anomalies of a File that is still useful.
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
		return nil, &obj.MalformedError{Format: format.RTF, Anomalies: f.Anomalies}
	}
	return f, f.Err()
}

type frame struct {
	dest  string // the group's first control word
	first bool   // no control word or text seen yet
	star  bool   // it opened {\*: the destination's word is still to come
	start int64
	text  []byte // captured text
	// an \objdata group
	hexAt     int64
	digits    int64
	hidden    map[string]bool
	lastDigit int64 // the offset after the last hex digit
}

type parser struct {
	f       *obj.File
	d       []byte
	size    int64
	vals    map[string]int
	perPath map[string]int
	capped  map[string]bool
	objects []obj.Part
	class   string // the last \objclass text
}

func parse(data []byte, stop func() bool) *obj.File {
	f := obj.NewFileStop(int64(len(data)), stop)
	if !format.RTFHeader(data) {
		f.Anomaly("no-header", 0, `does not start with {\rt`)
		return f
	}
	p := &parser{f: f, d: data, size: int64(len(data)), vals: map[string]int{}, perPath: map[string]int{}, capped: map[string]bool{}}
	f.Format, f.Title = format.RTF, "RTF"
	end := p.walk()
	hw := 2 // "{\\", then the word and its number
	for hw < len(data) && hw < 34 && isAlpha(data[hw]) {
		hw++
	}
	for hw < len(data) && hw < 44 && data[hw] >= '0' && data[hw] <= '9' {
		hw++
	}
	head := string(data[1:hw])
	p.add("sb.rtf.header", head, obj.L(0, int64(hw), "header"))
	if head != `\rtf1` {
		f.Anomaly("nonstandard-header", 0, "the document opens with %q, not {\\rtf1", "{"+head)
	}
	f.Parts = append(f.Parts, obj.Part{Label: "header", Detail: "{" + head, Range: obj.Range{Offset: 0, Length: int64(hw)},
		Path: "sb.rtf.header", Value: head, Anomaly: head != `\rtf1`})
	if len(p.objects) > 0 {
		p.add("sb.rtf.objects.count", strconv.Itoa(len(p.objects)))
		f.Parts = append(f.Parts, obj.Part{Label: fmt.Sprintf("embedded objects (%d)", len(p.objects)), Open: true, Children: p.objects})
	}
	if end >= 0 && end < p.size && len(bytes.TrimLeft(data[end:], " \t\r\n\x00")) > 0 {
		n := p.size - end
		f.AddRegion("overlay", "overlay", end, n)
		p.add("sb.rtf.overlay.offset", strconv.FormatInt(end, 10), obj.L(end, n, "overlay"))
		p.add("sb.rtf.overlay.size", strconv.FormatInt(n, 10), obj.L(end, n, "overlay"))
		f.Parts = append(f.Parts, obj.Part{Label: "overlay", Detail: size(n) + " after the document's last brace", Range: obj.Range{Offset: end, Length: n}})
	}
	for path := range p.capped {
		f.Capped = append(f.Capped, path)
	}
	f.AddAnomalyFeatures("sb.rtf.anomaly", 0, p.size)
	return f
}

func (p *parser) add(path, value string, spans ...obj.Loc) {
	if value == "" {
		return
	}
	k := path + "\x00" + value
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
	p.f.Add(path, value, "", spans...)
}

// walk tokenizes the document. It returns the offset after the brace
// that closes the first group, or -1 when it is never closed.
func (p *parser) walk() int64 {
	d := p.d
	var stack []frame
	depth, end := 0, int64(-1)
	// cap is the innermost frame that captures text, od the innermost
	// \objdata frame; -1 for none.
	capIdx, od := -1, -1
	retarget := func() {
		capIdx, od = -1, -1
		for k := len(stack) - 1; k >= 0 && (capIdx < 0 || od < 0); k-- {
			if capIdx < 0 && captured[stack[k].dest] != "" {
				capIdx = k
			}
			if od < 0 && stack[k].dest == "objdata" {
				od = k
			}
		}
	}
	text := func(c byte) {
		if capIdx >= 0 && len(stack[capIdx].text) < maxText {
			stack[capIdx].text = append(stack[capIdx].text, c)
		}
	}
	deepest := false
	for i := int64(0); i < p.size; {
		c := d[i]
		switch c {
		case '{':
			depth++
			if len(stack) < maxDepth {
				stack = append(stack, frame{first: true, start: i})
			} else if !deepest {
				deepest = true
				p.f.Anomaly("groups-too-deep", i, "groups nested deeper than %d", maxDepth)
			}
			if od >= 0 {
				p.hide(&stack[od], "nested-groups")
			}
			i++
		case '}':
			if depth == 0 {
				p.f.Anomaly("unbalanced-groups", i, "a closing brace with no group open")
				i++
				continue
			}
			if depth <= len(stack) {
				fr := &stack[len(stack)-1]
				p.close(fr, i)
				stack = stack[:len(stack)-1]
				retarget()
			}
			depth--
			i++
			if depth == 0 && end < 0 {
				end = i
			}
		case '\\':
			i = p.control(i, &stack, depth, func() { retarget() }, text, od)
		default:
			// A reader ignores CR and LF, and after {\* it looks for the
			// destination's word past anything else: an exploit puts
			// whitespace and stray letters between {\* and \objdata.
			if depth == len(stack) && depth > 0 && c != '\r' && c != '\n' && !stack[depth-1].star {
				stack[depth-1].first = false
			}
			if od >= 0 {
				// Hex data: step through it without the switch.
				fr := &stack[od]
				j := i
				for ; j < p.size; j++ {
					c := d[j]
					if c == '{' || c == '}' || c == '\\' {
						break
					}
					_, ok := unhex(c)
					switch {
					case ok:
						fr.digits++
						fr.lastDigit = j + 1
					case c != ' ' && c != '\r' && c != '\n' && c != '\t':
						p.hide(fr, "other-bytes")
					}
				}
				i = j
				continue
			}
			if c != '\r' && c != '\n' {
				text(c)
			}
			i++
		}
	}
	if depth != 0 {
		p.f.Anomaly("unbalanced-groups", -1, "%d groups are never closed", depth)
		for k := len(stack) - 1; k >= 0; k-- { // an object cut off by the end of the file is still an object
			p.close(&stack[k], p.size)
		}
	}
	return end
}

func (p *parser) hide(fr *frame, how string) {
	if fr.hidden == nil {
		fr.hidden = map[string]bool{}
	}
	fr.hidden[how] = true
}

// control reads the control word or symbol at d[i] and returns the
// offset after it (and after the raw bytes of a \bin).
func (p *parser) control(i int64, stack *[]frame, depth int, retarget func(), text func(byte), od int) int64 {
	d := p.d
	if i+1 >= p.size {
		return i + 1
	}
	c := d[i+1]
	top := func() *frame {
		if depth > 0 && depth == len(*stack) {
			return &(*stack)[depth-1]
		}
		return nil
	}
	if !isAlpha(c) { // a control symbol
		if od >= 0 { // in hex data, any one stops a plain hex decoder
			p.hide(&(*stack)[od], "control-words")
		}
		switch c {
		case '\'':
			if i+3 < p.size {
				h, ok1 := unhex(d[i+2])
				l, ok2 := unhex(d[i+3])
				if ok1 && ok2 {
					text(h<<4 | l)
				}
				return i + 4
			}
		case '*':
			if fr := top(); fr != nil && fr.first {
				fr.star = true
			}
			return i + 2 // the destination's own word follows
		case '{', '}', '\\':
			text(c)
		}
		if fr := top(); fr != nil {
			fr.first = false
		}
		return i + 2
	}
	j := i + 1
	for j < p.size && isAlpha(d[j]) && j-i <= 32 {
		j++
	}
	word := string(d[i+1 : j])
	k := j
	if k < p.size && d[k] == '-' {
		k++
	}
	for k < p.size && d[k] >= '0' && d[k] <= '9' && k-j <= 10 {
		k++
	}
	param := string(d[j:k])
	if k < p.size && d[k] == ' ' {
		k++
	}
	if watched[word] {
		p.add("sb.rtf.control_words", word, obj.L(i, j-i, `\`+word))
	}
	if fr := top(); fr != nil && fr.first {
		fr.first, fr.dest = false, word
		if word == "objdata" {
			fr.hexAt = k
		}
		retarget()
	} else if od >= 0 && word != "bin" {
		p.hide(&(*stack)[od], "control-words")
	}
	if word == "bin" {
		n, _ := strconv.ParseInt(param, 10, 64)
		if n < 0 {
			n = 0
		}
		if n > p.size-k {
			p.f.Anomaly("bin-past-eof", i, `\bin%d runs past the end of the file`, n)
			n = p.size - k
		}
		if od >= 0 {
			p.hide(&(*stack)[od], "bin")
		}
		return k + n
	}
	return k
}

// close ends a group at offset at: its captured text or its object.
func (p *parser) close(fr *frame, at int64) {
	if path := captured[fr.dest]; path != "" {
		if v := clean(fr.text); v != "" {
			p.add(path, v, obj.L(fr.start, at-fr.start, fr.dest))
			if fr.dest == "objclass" {
				p.class = v
			}
		}
	}
	if fr.dest != "objdata" || len(p.objects) >= obj.MaxParts-8 {
		return
	}
	n := max(fr.lastDigit, fr.hexAt) - fr.hexAt
	if fr.digits == 0 {
		n = 0
	}
	pt := obj.Part{Label: fmt.Sprintf("object %d", len(p.objects)+1), Range: obj.Range{Offset: fr.hexAt, Length: n}}
	loc := obj.L(fr.hexAt, n, "objdata")
	var detail []string
	// The data is decoded past what hides it, by the decoder the rtf_hex
	// step runs: what the row says is in the object is what X opens.
	data := p.d[fr.hexAt:max(at, fr.hexAt)]
	head, total := transform.RTFHex(data, maxHead)
	h, ok := header(head)
	class := p.class
	if ok {
		if h.class != "" {
			class = h.class
			p.add("sb.rtf.objects.class", h.class, loc)
		}
		kind := "embedded"
		if h.linked {
			kind = "linked"
			p.add("sb.rtf.objects.link_target", h.topic, loc)
		}
		detail = append(detail, "OLE1 "+kind)
	} else if fr.digits > 0 {
		detail = append(detail, "no OLE1 header")
	}
	if class != "" {
		pt.Label += ": " + class
	}
	detail = append(detail, size(total)+" decoded")
	tail := ""
	if ok && !h.linked && h.native < int64(len(head)) {
		native := head[h.native:]
		what := ""
		switch fi := format.Sniff(native); {
		case fi.Format != format.Unknown:
			what = fi.Format
		case len(native) >= 8 && string(native[:8]) == "\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1":
			what = format.OLE
		}
		if strings.EqualFold(class, "Package") && h.native >= 4 {
			if n, ok := ole.Native(head[h.native-4:]); ok {
				what = "package"
				p.add("sb.rtf.objects.package.label", n.Label, loc)
				p.add("sb.rtf.objects.package.source_path", n.Path, loc)
				detail = append(detail, "package "+n.Label)
			}
		}
		if what != "" {
			p.add("sb.rtf.objects.native", what, loc)
			if what != "package" {
				detail = append(detail, "holds "+what)
			}
		}
		tail = fmt.Sprintf("skip(%d)", h.native)
		if h.size > 0 && h.size <= total-h.native {
			tail += fmt.Sprintf(" | take(%d)", h.size)
		}
	}
	if len(fr.hidden) > 0 {
		var how []string
		for _, k := range []string{"nested-groups", "control-words", "bin", "other-bytes"} {
			if fr.hidden[k] {
				how = append(how, k)
				p.add("sb.rtf.objdata.obfuscation", k, loc)
			}
		}
		detail = append(detail, "obfuscated: "+strings.Join(how, ", "))
	}
	switch {
	case len(fr.hidden) == 0 && n > 0 && fr.digits%2 == 0:
		// Plain hex: the hex step reads it as it is.
		pt.Recipe = obj.Recipe(fr.hexAt, n, join("hex", tail))
		detail = append(detail, "X decodes it")
	case total > 0:
		// Hidden from a plain hex decoder (these are the exploit
		// objects): rtf_hex reads the whole group as Word does.
		pt.Recipe = obj.Recipe(fr.hexAt, int64(len(data)), join("rtf_hex", tail))
		detail = append(detail, "X decodes it")
	}
	pt.Detail = strings.Join(detail, " · ")
	p.objects = append(p.objects, pt)
}

// ole1 is an OLE 1.0 object header ([MS-OLEDS] 2.2.4, 2.2.5).
type ole1 struct {
	class, topic string
	linked       bool
	native, size int64 // where the native data starts in the decoded bytes, and its length
}

func header(b []byte) (ole1, bool) {
	le := binary.LittleEndian
	var h ole1
	if len(b) < 12 {
		return h, false
	}
	id := le.Uint32(b[4:])
	if id != 1 && id != 2 {
		return h, false
	}
	h.linked = id == 1
	i := int64(8)
	str := func() (string, bool) {
		if i+4 > int64(len(b)) {
			return "", false
		}
		n := int64(le.Uint32(b[i:]))
		i += 4
		if n > maxText || i+n > int64(len(b)) {
			return "", false
		}
		s := clean(bytes.TrimRight(b[i:i+n], "\x00"))
		i += n
		return s, true
	}
	var ok bool
	if h.class, ok = str(); !ok {
		return h, false
	}
	if h.topic, ok = str(); !ok {
		return h, true
	}
	if _, ok = str(); !ok || h.linked {
		return h, true
	}
	if i+4 > int64(len(b)) {
		h.native = int64(len(b))
		return h, true
	}
	h.size = int64(le.Uint32(b[i:]))
	h.native = i + 4
	return h, true
}

func clean(b []byte) string {
	s := string(b)
	if !utf8.Valid(b) {
		r := make([]rune, len(b))
		for i, c := range b {
			r[i] = rune(c)
		}
		s = string(r)
	}
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, s)
	return strings.TrimRight(strings.TrimSpace(s), ";")
}

func join(step, tail string) string {
	if tail == "" {
		return step
	}
	return step + " | " + tail
}

func isAlpha(c byte) bool { return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' }

func unhex(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	}
	return 0, false
}

func size(n int64) string {
	switch {
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MB", float64(n)/(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%d KB", n>>10)
	}
	return fmt.Sprintf("%d B", n)
}
