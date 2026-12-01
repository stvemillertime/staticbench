// Package pdf parses PDF documents into the document model of
// internal/parsers/obj: every indirect object and stream located in the
// file, and the sb.pdf.* features.
//
// It does not trust the cross-reference table: objects are found by
// scanning for "N G obj", which is what holds up on the files triage
// sees (broken tables, several revisions, a header behind junk). Object
// streams are decoded, capped, and each object in one gets a row of its
// own. A reference to a script, an action or an embedded file is
// followed to the object it names (by number, among the objects found),
// and that object's row says what it is. Nothing is executed or
// rendered, and nothing is written.
package pdf

import (
	"bytes"
	"compress/zlib"
	"context"
	"encoding/hex"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"staticbench/internal/buffer"
	"staticbench/internal/derive/transform"
	"staticbench/internal/format"
	"staticbench/internal/parsers/obj"
)

const (
	// maxObjects caps the objects scanned; obj.MaxParts of them are rows.
	maxObjects = 1 << 17
	// maxDict bounds how much of one object is read as its dictionary.
	maxDict = 256 << 10
	// maxValues caps the distinct values of one feature path.
	maxValues = 1024
	// maxSpans caps the places recorded for one value.
	maxSpans = 16
	// maxText bounds a string value; a longer one is cut and marked
	// (obj.Clip).
	maxText = 512
	// Object streams and scripts: each decodes to at most maxInflate, all
	// of them to at most maxInflateAll.
	maxInflate    = 8 << 20
	maxInflateAll = 64 << 20
	// maxInner caps the objects of object streams that get rows.
	maxInner = 2048
	// maxRefs caps the objects recorded as pointing at one object.
	maxRefs = 4
)

// keywords are the names worth a feature wherever they appear: what
// makes a PDF act, embed or hide.
var keywords = map[string]bool{
	"JavaScript": true, "JS": true, "OpenAction": true, "AA": true, "Launch": true, "EmbeddedFile": true,
	"EmbeddedFiles": true, "RichMedia": true, "XFA": true, "AcroForm": true, "URI": true, "SubmitForm": true,
	"GoToR": true, "GoToE": true, "ImportData": true, "ObjStm": true, "Encrypt": true, "JBIG2Decode": true,
	"Filespec": true, "Flash": true, "Sound": true, "Movie": true, "Rendition": true,
}

var infoKeys = map[string]string{"Producer": "producer", "Creator": "creator", "Author": "author", "Title": "title"}

// Parse parses data as a PDF. It returns a nil File only when there is
// no header in the first 1024 bytes; otherwise err (wrapping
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
		return nil, &obj.MalformedError{Format: format.PDF, Anomalies: f.Anomalies}
	}
	return f, f.Err()
}

type parser struct {
	f        *obj.File
	d        []byte
	size     int64
	vals     map[string]int // path+"\x00"+value -> feature index
	perPath  map[string]int
	capped   map[string]bool
	inflated int64
	// encrypted: a trailer or a cross-reference stream names /Encrypt,
	// so every other stream's bytes are ciphertext.
	encrypted bool
	// notZlib counts the FlateDecode streams that do not start with a
	// zlib header; the first few are anomalies.
	notZlib int
	endObj  seeker
	endStr  seeker
	// refs: for an object number, what points at it ("JavaScript of
	// obj 4"), and from which revision.
	refs map[string][]pref
	// segs: for an object number, the revisions that define one, in
	// file order. A revision is the bytes up to a %%EOF; eofs are where
	// those are.
	segs map[string][]int
	eofs []int64
	// inner counts the objects of object streams kept for rows.
	inner int
}

// seeker finds the next occurrence of a keyword at or after a position,
// remembering the last answer: a file with a hundred thousand objects
// and one endobj (or none) is searched once, not once per object.
type seeker struct {
	kw       []byte
	from, at int64 // the keyword's first occurrence at or after from is at (-1: none)
	valid    bool
}

func (s *seeker) next(d []byte, pos int64) int64 {
	if s.valid && pos >= s.from && (s.at < 0 || pos <= s.at) {
		return s.at
	}
	s.from, s.valid, s.at = pos, true, -1
	if i := bytes.Index(d[pos:], s.kw); i >= 0 {
		s.at = pos + int64(i)
	}
	return s.at
}

func parse(data []byte, stop func() bool) *obj.File {
	f := obj.NewFileStop(int64(len(data)), stop)
	start := format.PDFStart(data)
	if start < 0 {
		f.Anomaly("no-header", 0, "no %%PDF- header in the first 1024 bytes")
		return f
	}
	p := &parser{f: f, d: data, size: int64(len(data)), vals: map[string]int{}, perPath: map[string]int{}, capped: map[string]bool{},
		endObj: seeker{kw: kwEndObj}, endStr: seeker{kw: kwEndStream}, refs: map[string][]pref{}, segs: map[string][]int{}}
	for at := start; len(p.eofs) < 4096; {
		if p.f.Tick() { // the interrupt
			break
		}
		i := bytes.Index(data[at:], []byte("%%EOF"))
		if i < 0 {
			break
		}
		p.eofs = append(p.eofs, at+int64(i))
		at += int64(i) + 5
	}
	f.Format = format.PDF
	ver := string(data[start+5 : start+8])
	f.Title = "PDF " + ver
	p.add("sb.pdf.version", ver, obj.L(start, 8, "header"))
	f.Parts = append(f.Parts, obj.Part{Label: "header", Detail: "%PDF-" + ver, Range: obj.Range{Offset: start, Length: 8},
		Path: "sb.pdf.version", Value: ver})
	if start > 0 {
		p.add("sb.pdf.header_offset", strconv.FormatInt(start, 10), obj.L(0, start, "bytes before the header"))
	}

	objs := obj.Part{Label: "objects", Open: true}
	nobj, nstream := 0, 0
	var shown []object
	for at := start; nobj < maxObjects; {
		if p.f.Tick() { // the interrupt
			break
		}
		o, ok := p.nextObject(at)
		if !ok {
			break
		}
		nobj++
		if o.stream.Length > 0 || o.hasStream {
			nstream++
		}
		if o.info.typ == "XRef" && contains(o.info.keys, "Encrypt") {
			p.encrypted = true
		}
		if len(shown) < obj.MaxParts-64 {
			shown = append(shown, o)
		}
		at = o.resume
	}
	if nobj >= maxObjects {
		f.Capped = append(f.Capped, "sb.pdf.objects")
	}
	objs.Label = fmt.Sprintf("objects (%d)", nobj)
	if nobj > len(shown) {
		objs.Detail = fmt.Sprintf("the first %d shown", len(shown))
	}
	at := len(f.Parts)
	f.Parts = append(f.Parts, objs)
	p.add("sb.pdf.objects", strconv.Itoa(nobj))
	p.add("sb.pdf.streams", strconv.Itoa(nstream))
	p.trailers(start)
	// The rows are made once the trailers have said whether the file is
	// encrypted: that decides what a stream row can offer.
	for i := range shown {
		objs.Children = append(objs.Children, p.part(&shown[i]))
	}
	f.Parts[at] = objs

	body := data[start:]
	if n := bytes.Count(body, []byte("%%EOF")); n == 0 {
		f.Anomaly("no-eof", -1, "no %%%%EOF marker")
	} else {
		p.add("sb.pdf.revisions", strconv.Itoa(n))
	}
	if !bytes.Contains(body, []byte("startxref")) {
		f.Anomaly("no-startxref", -1, "no startxref")
	}
	if end, ok := format.PDFLen(body); ok && start+end < p.size {
		if rest := data[start+end:]; len(bytes.TrimLeft(rest, " \t\r\n\x00")) > 0 {
			off, n := start+end, p.size-start-end
			f.AddRegion("overlay", "overlay", off, n)
			p.add("sb.pdf.overlay.offset", strconv.FormatInt(off, 10), obj.L(off, n, "overlay"))
			p.add("sb.pdf.overlay.size", strconv.FormatInt(n, 10), obj.L(off, n, "overlay"))
			f.Parts = append(f.Parts, obj.Part{Label: "overlay", Detail: size(n), Range: obj.Range{Offset: off, Length: n}})
		}
	}
	for path := range p.capped {
		f.Capped = append(f.Capped, path)
	}
	f.AddAnomalyFeatures("sb.pdf.anomaly", 0, p.size)
	return f
}

// add records path=value once, with up to maxSpans places. A value over
// maxText characters is cut, marked, and its length kept.
func (p *parser) add(path, value string, spans ...obj.Loc) {
	if value == "" {
		return
	}
	value, full := obj.Clip(value, maxText)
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
	p.f.Features[len(p.f.Features)-1].Len = full
}

// object is one indirect object.
type object struct {
	num, gen  string
	whole     obj.Range // "N G obj" to the end of "endobj"
	stream    obj.Range // the stream's data
	hasStream bool
	resume    int64 // where the scan for the next object goes on
	info      dictInfo
	broken    bool
	inside    int     // objects in an object stream, as its /N says
	inner     []inner // the ones read from it
}

// inner is one object inside an object stream: its number, what it
// says, and where it is in the decoded stream.
type inner struct {
	num    string
	info   dictInfo
	off, n int
}

// refRole is what a reference under key (in a dictionary that is the
// value of under) makes of the object it names; "" when nothing worth
// a label.
func refRole(key, under string) string {
	switch {
	case key == "JS":
		return "JavaScript"
	case key == "OpenAction":
		return "open action"
	case key == "A":
		return "action"
	case under == "AA":
		return "additional action /" + key
	case under == "EF":
		return "embedded file"
	case key == "JavaScript" && under == "Names":
		return "JavaScript name tree"
	case key == "EmbeddedFiles":
		return "embedded files name tree"
	}
	return ""
}

// pref is one reference to an object: what it makes of it ("JavaScript
// of obj 4") and the revision it is in.
type pref struct {
	label string
	seg   int
}

// seg is the revision off is in: the %%EOF markers before it.
func (p *parser) seg(off int64) int {
	return sort.Search(len(p.eofs), func(i int) bool { return p.eofs[i] >= off })
}

// defined records that revision seg defines an object numbered num.
func (p *parser) defined(num string, seg int) {
	if ss := p.segs[num]; len(ss) == 0 || ss[len(ss)-1] < seg {
		p.segs[num] = append(ss, seg)
	}
}

// ref records that from, in revision seg, points at object num as role.
func (p *parser) ref(num, role, from string, seg int) {
	if role == "" || from == "" {
		return
	}
	r := pref{role + " of " + from, seg}
	rs := p.refs[num]
	for _, x := range rs {
		if x == r {
			return
		}
	}
	if len(rs) < 4*maxRefs {
		p.refs[num] = append(rs, r)
	}
}

// resolve is the revision whose object num a reference from revision
// seg names, as there is no cross-reference table to say: its own when
// it defines one (an incremental update's reference to the object it
// rewrites, or a document's to its own when two are joined), else the
// latest one before it, else the first after it.
func (p *parser) resolve(num string, seg int) int {
	ss := p.segs[num]
	k := sort.SearchInts(ss, seg)
	switch {
	case k < len(ss) && ss[k] == seg:
		return seg
	case k > 0:
		return ss[k-1]
	case len(ss) > 0:
		return ss[0]
	}
	return -1
}

// pointedAt is what points at the object num of revision seg.
func (p *parser) pointedAt(num string, seg int) []string {
	var out []string
	for _, r := range p.refs[num] {
		if len(out) < maxRefs && p.resolve(num, r.seg) == seg && !contains(out, r.label) {
			out = append(out, r.label)
		}
	}
	return out
}

func (p *parser) is(num string, seg int, role string) bool {
	for _, l := range p.pointedAt(num, seg) {
		if strings.HasPrefix(l, role+" of ") {
			return true
		}
	}
	return false
}

func (p *parser) part(o *object) obj.Part {
	pt := obj.Part{Label: "obj " + o.num + " " + o.gen, Range: o.whole, Anomaly: o.broken}
	seg := p.seg(o.whole.Offset)
	d := p.describe(o.num, seg, &o.info)
	if o.inside > 0 {
		d = append(d, fmt.Sprintf("holds %d objects", o.inside))
	}
	if o.hasStream {
		st := obj.Part{Label: "stream", Detail: size(o.stream.Length), Range: o.stream}
		if len(o.info.filters) > 0 {
			st.Detail += " " + strings.Join(o.info.filters, " ")
		}
		if tail := filterRecipe(&o.info); tail != "" && o.stream.Length > 0 {
			if why, anomaly := p.undecodable(o); why != "" {
				st.Detail += " (" + why + ")"
				st.Anomaly = anomaly
			} else {
				st.Recipe = obj.Recipe(o.stream.Offset, o.stream.Length, tail)
				st.Detail += " (X decodes it)"
			}
		}
		if p.is(o.num, seg, "JavaScript") {
			p.script(o, &st)
		}
		pt.Children = append(pt.Children, st)
		pt.Open = true // the stream row is what opens
		d = append(d, "stream "+size(o.stream.Length))
		for _, in := range o.inner {
			row := obj.Part{Label: "obj " + in.num + " 0", Range: o.stream}
			row.Detail = strings.Join(append([]string{"inside ObjStm " + o.num}, p.describe(in.num, seg, &in.info)...), " · ")
			if st.Recipe != "" {
				row.Recipe = st.Recipe + fmt.Sprintf(" | slice(%#x,%#x)", in.off, in.n)
			}
			pt.Children = append(pt.Children, row)
		}
	}
	pt.Detail = strings.Join(d, " · ")
	return pt
}

// describe is an object's detail: what points at it, its type and its
// keywords.
func (p *parser) describe(num string, seg int, in *dictInfo) []string {
	d := p.pointedAt(num, seg)
	if in.typ != "" {
		d = append(d, in.typ)
	}
	for _, k := range in.keys {
		if k != in.typ {
			d = append(d, "/"+k)
		}
	}
	if in.file != "" {
		d = append(d, in.file)
	}
	return d
}

// script reads the stream a /JS names: its text is a sb.pdf.js value
// located at the stream, and the stream row states it.
func (p *parser) script(o *object, st *obj.Part) {
	if p.encrypted {
		return
	}
	b, ok := p.decode(o)
	if !ok || len(b) == 0 {
		return
	}
	text := pdfText(b)
	p.add("sb.pdf.js", text, obj.L(o.stream.Offset, o.stream.Length, "JavaScript of obj "+o.num))
	st.Path, st.Value = "sb.pdf.js", clip(text)
	st.Detail += " · JavaScript"
}

// maxNotZlib is how many streams that claim FlateDecode and are not zlib
// data become anomalies; a sprayed exploit document has hundreds.
const maxNotZlib = 8

// undecodable says why a stream whose filters the transform table covers
// is offered no recipe ("" when it is), and whether that is an anomaly.
// On the real corpus these were
// the recipes that could only fail: streams of an encrypted file, which
// are ciphertext until the file's key is applied (not built); streams
// that say FlateDecode and hold something else (shellcode behind a
// filter name, in the exploit documents); and streams of one byte or of
// no content.
func (p *parser) undecodable(o *object) (why string, anomaly bool) {
	if p.encrypted && o.info.typ != "XRef" {
		return "encrypted: /Encrypt, not decoded", false
	}
	if canon(o.info.filters[0]) != "FlateDecode" {
		return "", false
	}
	s := p.d[o.stream.Offset:o.stream.End()]
	switch {
	case len(s) < 2:
		return "too short to be zlib data", false
	case s[0]&0x0f != 8 || (uint16(s[0])<<8|uint16(s[1]))%31 != 0:
		if p.notZlib++; p.notZlib <= maxNotZlib {
			p.f.Anomaly("filter-mismatch", o.stream.Offset, "obj %s %s: the stream says FlateDecode and does not start with a zlib header", o.num, o.gen)
		}
		return "not zlib data", true
	case len(s) <= 16 && len(o.info.filters) == 1:
		// A writer's empty content stream: eight or ten bytes that
		// inflate to nothing.
		if r, err := zlib.NewReader(bytes.NewReader(s)); err == nil {
			if b, _ := io.ReadAll(io.LimitReader(r, 64)); len(b) == 0 {
				return "empty", false
			}
		}
	}
	return "", false
}

// canon is a filter's full name for its abbreviation (an inline
// image's, which some writers use for streams too).
func canon(f string) string {
	switch f {
	case "Fl":
		return "FlateDecode"
	case "AHx":
		return "ASCIIHexDecode"
	case "A85":
		return "ASCII85Decode"
	case "LZW":
		return "LZWDecode"
	case "RL":
		return "RunLengthDecode"
	}
	return f
}

// filterRecipe is the recipe tail that undoes a filter chain, in order,
// for the chains the transform table covers, with the predictor a
// /DecodeParms names after a FlateDecode or LZWDecode. FlateDecode is
// the tolerant zlib_lax: a stream whose end was found by its
// "endstream" keyword can be a byte short of its checksum.
func filterRecipe(in *dictInfo) string {
	var steps []string
	for i, f := range in.filters {
		pr := in.parm(i)
		switch canon(f) {
		case "FlateDecode":
			steps = append(steps, "zlib_lax")
		case "LZWDecode":
			if pr.early == 0 {
				steps = append(steps, "lzw(0)")
			} else {
				steps = append(steps, "lzw")
			}
		case "ASCIIHexDecode":
			steps = append(steps, "hex")
		case "ASCII85Decode":
			steps = append(steps, "base85")
		case "RunLengthDecode":
			steps = append(steps, "runlength")
		default:
			return ""
		}
		if t := pr.recipe(canon(f)); t != "" {
			steps = append(steps, t)
		}
	}
	return strings.Join(steps, " | ")
}

// parms is one filter's /DecodeParms: the predictor's and LZW's.
type parms struct {
	predictor, columns, colors, bits, early int64
}

func newParms() parms { return parms{predictor: 1, columns: 1, colors: 1, bits: 8, early: 1} }

// parm is filter i's parameters, the defaults when it has none.
func (in *dictInfo) parm(i int) parms {
	if i < len(in.parms) {
		return in.parms[i]
	}
	return newParms()
}

// predicts says whether the predictor applies after filter f.
func (pr parms) predicts(f string) bool {
	return pr.predictor > 1 && (f == "FlateDecode" || f == "LZWDecode")
}

// recipe is the predictor step after filter f, "" when there is none.
func (pr parms) recipe(f string) string {
	if !pr.predicts(f) {
		return ""
	}
	s := "predictor(" + strconv.FormatInt(pr.predictor, 10)
	for _, kv := range []struct {
		name   string
		v, def int64
	}{{"columns", pr.columns, 1}, {"colors", pr.colors, 1}, {"bits", pr.bits, 8}} {
		if kv.v != kv.def {
			s += "," + kv.name + "=" + strconv.FormatInt(kv.v, 10)
		}
	}
	return s + ")"
}

// decode undoes o's filters, in order, inside the decode budget: what
// the stream row's recipe gives. ok is false when a filter is not one
// this does or the data does not decode.
func (p *parser) decode(o *object) ([]byte, bool) {
	b := p.d[o.stream.Offset:o.stream.End()]
	for i, f := range o.info.filters {
		if p.inflated >= maxInflateAll {
			return nil, false
		}
		lim := int(min(maxInflate, maxInflateAll-p.inflated))
		var err error
		f = canon(f)
		switch f {
		case "FlateDecode":
			b, err = inflate(b, lim)
		case "LZWDecode":
			b, err = transform.LZW(b, o.info.parm(i).early != 0, lim)
		case "RunLengthDecode":
			b, err = transform.RunLength(b, lim)
		case "ASCIIHexDecode", "ASCII85Decode":
			name := map[string]string{"ASCIIHexDecode": "hex", "ASCII85Decode": "base85"}[f]
			if s, ok := transform.Lookup(name); ok {
				b, err = s.Fn(b, nil)
			}
		default:
			return nil, false
		}
		if pr := o.info.parm(i); err == nil && pr.predicts(f) {
			b, err = transform.Unpredict(b, pr.predictor, pr.columns, pr.colors, pr.bits)
		}
		if err != nil || len(b) > lim {
			return nil, false
		}
		p.inflated += int64(len(b))
	}
	return b, true
}

// inflate is zlib_lax with a cap: an error after some output ends it.
func inflate(b []byte, lim int) ([]byte, error) {
	r, err := zlib.NewReader(bytes.NewReader(b))
	if err != nil {
		return nil, err
	}
	out, err := io.ReadAll(io.LimitReader(r, int64(lim)+1))
	if len(out) > lim {
		return nil, transform.ErrTooLarge
	}
	if err != nil && len(out) == 0 {
		return nil, err
	}
	return out, nil
}

var (
	kwObj       = []byte("obj")
	kwEndObj    = []byte("endobj")
	kwStream    = []byte("stream")
	kwEndStream = []byte("endstream")
)

// nextObject finds the next "N G obj" at or after at and reads it.
func (p *parser) nextObject(at int64) (object, bool) {
	d := p.d
	for at < p.size {
		i := bytes.Index(d[at:], kwObj)
		if i < 0 {
			return object{}, false
		}
		k := at + int64(i)
		at = k + 3
		if k >= 3 && d[k-1] == 'd' && d[k-2] == 'n' && d[k-3] == 'e' {
			continue
		}
		if at < p.size && !isSpace(d[at]) && !isDelim(d[at]) {
			continue
		}
		// Back over "N G " before the keyword.
		j := k
		g1 := back(d, &j, isSpace)
		gen := back(d, &j, isDigit)
		g2 := back(d, &j, isSpace)
		num := back(d, &j, isDigit)
		if g1 == "" || gen == "" || g2 == "" || num == "" || len(num) > 10 || len(gen) > 5 || j > 0 && isRegular(d[j-1]) {
			continue
		}
		o := object{num: num, gen: gen}
		p.readObject(&o, j, at)
		return o, true
	}
	return object{}, false
}

// back steps *j back over the bytes that satisfy is and returns them
// (for isSpace, a string of that length).
func back(d []byte, j *int64, is func(byte) bool) string {
	e := *j
	for *j > 0 && is(d[*j-1]) && e-*j < 32 {
		*j--
	}
	return string(d[*j:e])
}

func (p *parser) readObject(o *object, start, body int64) {
	d := p.d
	lim := min(p.size, body+maxDict)
	p.defined(o.num, p.seg(start))
	sc := scanner{p: p, b: d[body:lim], base: body, obj: "obj " + o.num, seg: p.seg(start)}
	o.info = sc.dict()
	pos := body + int64(sc.end)
	for pos < p.size && isSpace(d[pos]) {
		pos++
	}
	if o.info.isDict && bytes.HasPrefix(d[pos:], kwStream) {
		o.hasStream = true
		s := pos + 6
		if s < p.size && d[s] == '\r' {
			s++
		}
		if s < p.size && d[s] == '\n' {
			s++
		}
		e := int64(-1)
		if n := o.info.length; n >= 0 && n <= p.size-s {
			t := s + n
			for t < p.size && (d[t] == '\r' || d[t] == '\n') {
				t++
			}
			if bytes.HasPrefix(d[t:], kwEndStream) {
				e = s + n
				pos = t + 9
			}
		}
		if e < 0 {
			if o.info.length >= 0 {
				o.broken = true
				p.f.Anomaly("stream-length-mismatch", s, "obj %s %s: /Length %d does not end at endstream", o.num, o.gen, o.info.length)
			}
			if at := p.endStr.next(d, s); at >= 0 {
				e = at
				pos = e + 9
				if e > s && d[e-1] == '\n' {
					e--
				}
				if e > s && d[e-1] == '\r' {
					e--
				}
			} else {
				o.broken = true
				p.f.Anomaly("unterminated-stream", s, "obj %s %s: no endstream", o.num, o.gen)
				e, pos = p.size, p.size
				if n := o.info.length; n >= 0 && n <= p.size-s {
					e, pos = s+n, s+n // its /Length is all there is to go by
				}
			}
		}
		o.stream = obj.Range{Offset: s, Length: e - s}
		if o.info.typ == "ObjStm" {
			o.inside = p.objectStream(o)
		}
	}
	o.resume = pos
	if at := p.endObj.next(d, pos); at >= 0 {
		o.whole = obj.Range{Offset: start, Length: at + 6 - start}
	} else {
		o.broken = true
		p.f.Anomaly("unterminated-object", start, "obj %s %s: no endobj", o.num, o.gen)
		o.whole = obj.Range{Offset: start, Length: max(pos, body) - start}
	}
}

// objectStream decodes an object stream and reads the objects in it,
// each from where the stream's header (N pairs of an object number and
// an offset from /First) says it starts. They have no bytes of their
// own in the file, so the values found there are located at the stream
// ("inside ObjStm 9"). A stream whose header cannot be read is read as
// one run of objects, for its values only. It returns how many objects
// the stream says it holds.
func (p *parser) objectStream(o *object) int {
	if o.stream.Length == 0 {
		return o.info.n
	}
	b, ok := p.decode(o)
	if !ok {
		return o.info.n
	}
	where := "inside ObjStm " + o.num
	at := obj.L(o.stream.Offset, o.stream.Length, where)
	type entry struct {
		num string
		off int
	}
	var hdr []entry
	if first := o.info.first; first > 0 && first <= len(b) {
		f := bytes.Fields(b[:first])
		for k := 0; k+1 < len(f) && len(hdr) < o.info.n && len(hdr) < obj.MaxParts; k += 2 {
			num, off := string(f[k]), string(f[k+1])
			v, err := strconv.Atoi(off)
			if !isNumber(num) || len(num) > 10 || err != nil || v < 0 || v > len(b)-first {
				break
			}
			hdr = append(hdr, entry{num, first + v})
		}
	}
	if len(hdr) == 0 {
		sc := scanner{p: p, b: b, base: -1, at: at, obj: "obj " + o.num, seg: p.seg(o.stream.Offset)}
		for sc.end < len(b) {
			if p.f.Tick() { // the interrupt
				break
			}
			before := sc.end
			sc.dict()
			if sc.end <= before {
				sc.end = before + 1
			}
		}
		return o.info.n
	}
	for k, e := range hdr {
		end := len(b)
		if k+1 < len(hdr) && hdr[k+1].off >= e.off {
			end = hdr[k+1].off
		}
		at.Label = where + " (obj " + e.num + ")"
		p.defined(e.num, p.seg(o.stream.Offset))
		sc := scanner{p: p, b: b[e.off:end], base: -1, at: at, obj: "obj " + e.num, seg: p.seg(o.stream.Offset)}
		in := sc.dict()
		if p.inner < maxInner {
			p.inner++
			o.inner = append(o.inner, inner{num: e.num, info: in, off: e.off, n: end - e.off})
		}
	}
	return o.info.n
}

func isNumber(s string) bool {
	for i := 0; i < len(s); i++ {
		if !isDigit(s[i]) {
			return false
		}
	}
	return s != ""
}

func contains(s []string, v string) bool {
	for _, x := range s {
		if x == v {
			return true
		}
	}
	return false
}

// trailers reads each "trailer" dictionary (a file ID, /Encrypt).
func (p *parser) trailers(start int64) {
	kw := []byte("trailer")
	for at, n := start, 0; at < p.size && n < 64; n++ {
		if p.f.Tick() { // the interrupt
			break
		}
		i := bytes.Index(p.d[at:], kw)
		if i < 0 {
			return
		}
		k := at + int64(i)
		at = k + 7
		if k > 0 && isRegular(p.d[k-1]) {
			continue
		}
		sc := scanner{p: p, b: p.d[at:min(p.size, at+maxDict)], base: at, obj: "trailer", seg: p.seg(at)}
		in := sc.dict()
		if !in.isDict {
			continue
		}
		pt := obj.Part{Label: "trailer", Range: obj.Range{Offset: k, Length: at + int64(sc.end) - k}}
		for _, key := range in.keys {
			pt.Detail += "/" + key + " "
			if key == "Encrypt" {
				p.encrypted = true
			}
		}
		pt.Detail = strings.TrimSpace(pt.Detail)
		if len(p.f.Parts) < obj.MaxParts {
			p.f.Parts = append(p.f.Parts, pt)
		}
	}
}

// dictInfo is what one dictionary (and everything nested in it) says.
type dictInfo struct {
	isDict  bool
	typ     string
	filters []string
	keys    []string // the keywords seen, in order
	length  int64    // a direct /Length, or -1
	n       int      // /N
	first   int      // /First
	parms   []parms  // /DecodeParms, one for each filter
	file    string   // the first /F or /UF string: a file specification's name
}

// scanner tokenizes PDF syntax in b. base is b's file offset, or -1
// when b was decoded (then every span is at). obj names the object it
// reads ("obj 4"), for the references it finds.
type scanner struct {
	p      *parser
	b      []byte
	base   int64
	at     obj.Loc
	end    int
	obj    string
	seg    int // the revision b is in
	frames []frame
	info   *dictInfo
}

// frame is one open dictionary: the key it is the value of, its /S (an
// action's type), and the file names under it that its type gives a
// meaning to.
type frame struct {
	under string
	s     string
	files []obj.Loc // Label holds the name
	parms int       // the /DecodeParms entry it fills, or -1
}

// actionFiles are the action types whose /F is worth a feature of its
// own: the program a Launch runs, the address a form is sent to, the
// document a GoToR opens, the data an ImportData reads.
var actionFiles = map[string]string{
	"Launch": "sb.pdf.launch.file", "SubmitForm": "sb.pdf.submit_form.url", "GoToR": "sb.pdf.goto_remote.file",
	"GoToE": "sb.pdf.goto_embedded.file", "ImportData": "sb.pdf.import_data.file",
}

// close ends the innermost dictionary: an action's file names become
// its type's feature; a dictionary that is not an action (a Launch's
// /Win, a file specification) hands them to the one around it.
func (s *scanner) close() {
	n := len(s.frames)
	if n == 0 {
		return
	}
	fr := s.frames[n-1]
	s.frames = s.frames[:n-1]
	if path, ok := actionFiles[fr.s]; ok {
		for _, l := range fr.files {
			name := l.Label
			l.Label = fr.s + " /F"
			s.p.add(path, name, l)
		}
		return
	}
	if fr.s == "" && n > 1 && len(s.frames[n-2].files) < maxSpans {
		s.frames[n-2].files = append(s.frames[n-2].files, fr.files...)
	}
}

func (s *scanner) loc(i, n int, label string) obj.Loc {
	if s.base < 0 {
		l := s.at
		l.Label = label + " " + s.at.Label // "URI inside ObjStm 9 (obj 20)"
		return l
	}
	return obj.L(s.base+int64(i), int64(n), label)
}

// dict reads one object from s.end on: a dictionary or an array to the
// bracket that closes it, anything else one token. It records the
// features its names and strings state, however deep they are nested.
func (s *scanner) dict() dictInfo {
	in := dictInfo{length: -1}
	s.info, s.frames = &in, s.frames[:0]
	b, i := s.b, s.end
	depth := 0     // open "<<" and "["
	var key string // the name before the current value
	numKey := ""   // the key whose number was just read ("/Length 12 0 R")
	filter := 0    // 1: after /Filter; 2: inside its array
	parmsAt := 0   // the depth of a /DecodeParms array's dictionaries, or 0
	// rk, rn, rc: a reference being read, "/JS 5 0 R": its key, the
	// dictionary it is in, its object number, and the numbers read.
	var rk, ru, rn string
	rc := 0
	under := func() string {
		if n := len(s.frames); n > 0 {
			return s.frames[n-1].under
		}
		return ""
	}
	defer func() { s.end, s.info = i, nil }()
	for i < len(b) {
		c := b[i]
		top := in.isDict && depth == 1
		switch {
		case isSpace(c):
			i++
			continue
		case c == '%':
			for i < len(b) && b[i] != '\n' && b[i] != '\r' {
				i++
			}
			continue
		}
		if c == '/' || c == '(' || c == '<' || c == '>' || c == '[' || c == ']' {
			rc = 0 // only numbers and keywords go on a reference
		}
		switch {
		case c == '<' && i+1 < len(b) && b[i+1] == '<':
			if depth == 0 {
				in.isDict = true
			}
			fr := frame{under: key, parms: -1}
			if top && (key == "DecodeParms" || key == "DP") || parmsAt > 0 && depth == parmsAt {
				if len(in.parms) < 16 {
					fr.parms = len(in.parms)
					in.parms = append(in.parms, newParms())
				}
			}
			if len(s.frames) < 64 {
				s.frames = append(s.frames, fr)
			}
			depth++
			i += 2
			key, filter = "", 0
		case c == '>' && i+1 < len(b) && b[i+1] == '>':
			s.close()
			depth--
			i += 2
			key, filter = "", 0
		case c == '[':
			if filter == 1 {
				filter = 2
			} else {
				filter = 0
			}
			if top && (key == "DecodeParms" || key == "DP") {
				parmsAt = depth + 1
			}
			if key != "ID" {
				key = ""
			}
			depth++
			i++
		case c == ']':
			if depth == parmsAt {
				parmsAt = 0
			}
			depth--
			filter = 0
			i++
		case c == '/':
			j := i + 1
			for j < len(b) && isRegular(b[j]) {
				j++
			}
			name, hidden := decodeName(b[i+1 : j])
			if hidden {
				s.p.add("sb.pdf.obfuscated_names", name, s.loc(i, j-i, "name"))
			}
			if keywords[name] {
				s.p.add("sb.pdf.keywords", name, s.loc(i, j-i, "/"+name))
				if !contains(in.keys, name) {
					in.keys = append(in.keys, name)
				}
			}
			switch {
			case filter > 0:
				if len(in.filters) < 16 {
					in.filters = append(in.filters, name)
				}
				s.p.add("sb.pdf.filters", name, s.loc(i, j-i, "filter"))
				if filter == 1 {
					filter = 0
				}
			case key == "Type" && in.typ == "" && top:
				in.typ = clip(name)
			case key == "S" && len(s.frames) > 0:
				s.frames[len(s.frames)-1].s = name
			case name == "Filter" && top:
				filter = 1
			}
			key, numKey = name, ""
			i = j
		case c == '(':
			v, j := literal(b, i)
			s.value(key, v, i, j-i)
			i, key, filter = j, "", 0
		case c == '<':
			j := i + 1
			for j < len(b) && b[j] != '>' {
				j++
			}
			raw, _ := hex.DecodeString(evenHex(b[i+1 : j]))
			j = min(j+1, len(b))
			if key == "ID" { // an array of two; the first names the file
				if len(raw) > 0 && len(raw) <= 64 {
					s.p.add("sb.pdf.id", hex.EncodeToString(raw), s.loc(i, j-i, "file ID"))
				}
				key = "ID+"
			} else {
				s.value(key, raw, i, j-i)
				key = ""
			}
			i, filter = j, 0
		default: // a number, a keyword, or a stray delimiter
			j := i
			for j < len(b) && isRegular(b[j]) {
				j++
			}
			if j == i {
				j++
			}
			tok := string(b[i:j])
			switch {
			case tok == "R" && rc == 2:
				s.p.ref(rn, refRole(rk, ru), s.obj, s.seg)
				rc = 0
			case isNumber(tok) && key != "":
				rk, ru, rn, rc = key, under(), tok, 1
			case isNumber(tok) && rc == 1:
				rc = 2
			default:
				rc = 0
			}
			switch {
			case tok == "R" && numKey == "Length":
				in.length = -1 // "/Length 12 0 R": the number was a reference
			case top && (key == "Length" || key == "N" || key == "First"):
				if v, err := strconv.ParseInt(tok, 10, 64); err == nil && v >= 0 {
					switch key {
					case "Length":
						in.length = v
					case "N":
						in.n = int(min(v, 1<<30))
					default:
						in.first = int(min(v, 1<<30))
					}
				}
				numKey = key
			case tok == "null" && parmsAt > 0 && depth == parmsAt && len(in.parms) < 16:
				in.parms = append(in.parms, newParms())
			case len(s.frames) > 0 && s.frames[len(s.frames)-1].parms >= 0:
				if v, err := strconv.ParseInt(tok, 10, 64); err == nil {
					pr := &in.parms[s.frames[len(s.frames)-1].parms]
					switch key {
					case "Predictor":
						pr.predictor = v
					case "Columns":
						pr.columns = v
					case "Colors":
						pr.colors = v
					case "BitsPerComponent":
						pr.bits = v
					case "EarlyChange":
						pr.early = v
					}
				}
			}
			if key != "ID" {
				key = ""
			}
			filter = 0
			i = j
		}
		if depth <= 0 {
			return in
		}
	}
	return in
}

// value records a string for the keys whose strings are worth a feature.
func (s *scanner) value(key string, raw []byte, i, n int) {
	if len(raw) == 0 {
		return
	}
	switch key {
	case "URI":
		s.p.add("sb.pdf.uris", pdfText(raw), s.loc(i, n, "URI"))
	case "JS", "JavaScript":
		s.p.add("sb.pdf.js", pdfText(raw), s.loc(i, n, "JavaScript"))
	case "F", "UF":
		t := pdfText(raw)
		l := s.loc(i, n, "file name")
		s.p.add("sb.pdf.file_names", t, l)
		if s.info != nil && s.info.file == "" {
			s.info.file = clip(t)
		}
		if k := len(s.frames); k > 0 && len(s.frames[k-1].files) < maxSpans {
			l.Label = t
			s.frames[k-1].files = append(s.frames[k-1].files, l)
		}
	case "P":
		s.p.add("sb.pdf.launch_parameters", pdfText(raw), s.loc(i, n, "parameters"))
	default:
		if name, ok := infoKeys[key]; ok {
			s.p.add("sb.pdf.info."+name, pdfText(raw), s.loc(i, n, key))
		}
	}
}

// literal reads a "(…)" string at b[i]: nested parentheses, backslash
// escapes and octal codes. It returns the decoded bytes, all of them
// (b is at most a dictionary's window), and the index after the closing
// parenthesis.
func literal(b []byte, i int) ([]byte, int) {
	var out []byte
	depth := 0
	keep := func(c byte) { out = append(out, c) }
	for ; i < len(b); i++ {
		switch c := b[i]; c {
		case '(':
			if depth++; depth > 1 {
				keep(c)
			}
		case ')':
			if depth--; depth == 0 {
				return out, i + 1
			}
			keep(c)
		case '\\':
			if i++; i >= len(b) {
				return out, i
			}
			switch e := b[i]; {
			case e == 'n':
				keep('\n')
			case e == 'r':
				keep('\r')
			case e == 't':
				keep('\t')
			case e == 'b':
				keep('\b')
			case e == 'f':
				keep('\f')
			case e >= '0' && e <= '7':
				v := 0
				for k := 0; k < 3 && i < len(b) && b[i] >= '0' && b[i] <= '7'; k++ {
					v = v*8 + int(b[i]-'0')
					i++
				}
				i--
				keep(byte(v)) //nolint:gosec // an octal code wraps, as readers do
			case e == '\r' || e == '\n': // a line continuation
				if e == '\r' && i+1 < len(b) && b[i+1] == '\n' {
					i++
				}
			default:
				keep(e)
			}
		default:
			keep(c)
		}
	}
	return out, i
}

// decodeName undoes #XX escapes. hidden: an escape spelled a letter or a
// digit, which nothing needs to escape.
func decodeName(b []byte) (string, bool) {
	if bytes.IndexByte(b, '#') < 0 {
		return string(b), false
	}
	out := make([]byte, 0, len(b))
	hidden := false
	for i := 0; i < len(b); i++ {
		if b[i] == '#' && i+3 <= len(b) {
			if v, err := strconv.ParseUint(string(b[i+1:i+3]), 16, 8); err == nil {
				c := byte(v)
				hidden = hidden || c >= '0' && c <= '9' || c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z'
				out = append(out, c)
				i += 2
				continue
			}
		}
		out = append(out, b[i])
	}
	return string(out), hidden
}

// evenHex keeps the hex digits of a "<…>" string, padded to whole bytes.
func evenHex(b []byte) string {
	out := make([]byte, 0, len(b)+1)
	for _, c := range b {
		if c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F' {
			out = append(out, c)
		}
	}
	if len(out)%2 == 1 {
		out = append(out, '0')
	}
	return string(out)
}

// pdfText is a PDF text string as a value: UTF-16BE behind its mark,
// else bytes read as Latin-1 when they are not UTF-8. Its control and
// hidden characters are kept (the views draw them as escapes).
func pdfText(b []byte) string {
	var s string
	switch {
	case len(b) >= 2 && b[0] == 0xfe && b[1] == 0xff:
		le := make([]byte, 0, len(b))
		for i := 2; i+1 < len(b); i += 2 {
			le = append(le, b[i+1], b[i])
		}
		s = obj.UTF16(le)
	case utf8.Valid(b):
		s = string(b)
	default:
		r := make([]rune, len(b))
		for i, c := range b {
			r[i] = rune(c)
		}
		s = string(r)
	}
	return s
}

// clip is s cut to maxText characters, the cut marked (obj.Clip).
func clip(s string) string {
	v, _ := obj.Clip(s, maxText)
	return v
}

func isSpace(c byte) bool {
	return c == ' ' || c == '\n' || c == '\r' || c == '\t' || c == '\f' || c == 0
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

func isDelim(c byte) bool {
	switch c {
	case '(', ')', '<', '>', '[', ']', '{', '}', '/', '%':
		return true
	}
	return false
}

func isRegular(c byte) bool { return !isSpace(c) && !isDelim(c) }

func size(n int64) string {
	switch {
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MB", float64(n)/(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%d KB", n>>10)
	}
	return fmt.Sprintf("%d B", n)
}
