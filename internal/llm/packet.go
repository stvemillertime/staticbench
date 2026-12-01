package llm

import (
	"fmt"
	"math"
	"slices"
	"strings"

	"staticbench/internal/derive"
	"staticbench/internal/disasm"
	"staticbench/internal/evidence"
	"staticbench/internal/format"
	"staticbench/internal/session"
)

// The packet is what is sent up front about a subject:
// host text saying what the subject is, and the sample's
// own content in fenced blocks. It is built from the store internal/triage
// fills and the code model, so `staticbench llm ask` sends what the TUI
// sends.

const (
	maxPacketEvidence = 40
	maxListingLines   = 400
	maxBlobHead       = 256
	entropyWindows    = 32
)

// Packet is a subject's first user turn.
type Packet struct {
	Subject Subject
	Text    string
	// Bytes is how many sample bytes the packet carries (shown before a
	// send).
	Bytes int
}

type packetWriter struct {
	b      strings.Builder
	f      *Fence
	in     *injections
	nbytes int
}

func (w *packetWriter) line(format string, args ...any) {
	fmt.Fprintf(&w.b, format, args...)
	w.b.WriteByte('\n')
}

func (w *packetWriter) block(label, content string) {
	w.b.WriteString(w.f.Block(label, content))
	w.b.WriteByte('\n')
}

// text is a sample-made name or value (a function label, an import, a
// note) as data: Go-quoted, and raised as llm-injection-text when it
// reads as one (RV: a symbol "x\nHost: …" must not read as host text).
func (w *packetWriter) text(s string) string {
	if w.in != nil {
		w.in.add(textEnc(s), s, evidence.Span{})
	}
	return Quote(s)
}

// keyText is a subject key as the packet gives it. Every key is the
// host's (a kind and a hash), and the answer names it back, so a plain one
// is bare; one with anything else in it is quoted.
func keyText(k string) string {
	for i := range len(k) {
		c := k[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte(":_./-+@", c) >= 0) {
			return Quote(k)
		}
	}
	return k
}

// textEnc is the evidence encoding of a name: ASCII unless it is not.
func textEnc(s string) string {
	for i := range len(s) {
		if s[i] >= 0x80 {
			return evidence.EncUTF8
		}
	}
	return evidence.EncASCII
}

// buildPacket writes sub's packet.
func buildPacket(smp *Sample, sub Subject, f *Fence, in *injections) (*Packet, error) {
	w := &packetWriter{f: f, in: in}
	w.line("%s", announce(f))
	w.line("")
	buf := smp.Buf
	if sub.Kind != SubjectRule {
		w.line("Sample: sha256 %s, %d bytes, format %s%s.", buf.ID, buf.Size, cmpOr(buf.Format.Format, "unknown"), archText(buf.Format))
	}
	w.line("Subject: %s (%s).", keyText(sub.Key), sub.Kind)
	switch sub.Kind {
	case SubjectBytes:
		w.bytes(smp, sub)
	case SubjectBlob:
		w.blob(smp, sub)
	case SubjectString:
		w.str(smp, sub)
	case SubjectFunction:
		w.function(sub)
	case SubjectRule:
		w.rule(sub)
	default:
		return nil, fmt.Errorf("llm: unknown subject kind %q", sub.Kind)
	}
	return &Packet{Subject: sub, Text: w.b.String(), Bytes: w.nbytes}, nil
}

func archText(fi evidence.FormatInfo) string {
	if fi.Arch == "" {
		return ""
	}
	return fmt.Sprintf(" (%s, %d-bit)", fi.Arch, fi.Bits)
}

func cmpOr(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

func (w *packetWriter) where(smp *Sample, sp evidence.Span) string {
	s := fmt.Sprintf("offset %#x (%d), length %d", sp.Offset, sp.Offset, sp.Length)
	if sec := smp.Section(sp.Offset); sec != "" {
		s += ", in section " + w.text(sec)
	}
	if c := smp.Code(); c.File != nil {
		if va, ok := c.File.Space().OffsetToVA(sp.Offset); ok {
			s += fmt.Sprintf(", VA %#x", va)
		}
	}
	return s
}

func (w *packetWriter) bytes(smp *Sample, sub Subject) {
	sp := sub.Span
	data := smp.Buf.Data[sp.Offset:sp.End()]
	ent, pr := derive.Score(data)
	w.line("Range: %s; entropy %.2f bits/byte, %.0f%% printable.", w.where(smp, sp), ent, pr*100)
	shown := data[:min(len(data), MaxSubjectBytes)]
	if len(shown) < len(data) {
		w.line("The first %d bytes follow; read the rest with get_bytes.", len(shown))
	}
	w.nbytes += len(shown)
	w.block(fmt.Sprintf("bytes: sample @%#x+%d, hex and ASCII", sp.Offset, len(shown)), HexDump(shown, sp.Offset))
	w.in.scanBytes(smp.Buf.ID, shown, sp.Offset)
	w.evidence(smp, sp.Offset, sp.End())
}

func (w *packetWriter) blob(smp *Sample, sub Subject) {
	sp := sub.Span
	data := smp.Buf.Data[sp.Offset:sp.End()]
	fi := format.Sniff(data)
	ent, pr := derive.Score(data)
	w.line("Blob: %s; format by its magic: %s%s; entropy %.2f bits/byte, %.0f%% printable.", w.where(smp, sp), cmpOr(fi.Format, "unknown"), archText(fi), ent, pr*100)
	if smp.Buf.Lineage != nil && smp.Buf.Parent != nil {
		w.line("The sample is a derived buffer of %s… @%#x+%d, made by the recipe:", smp.Buf.Parent.BufferID.String()[:12], smp.Buf.Parent.Offset, smp.Buf.Parent.Length)
		w.block("recipe", smp.Buf.Lineage.Recipe)
	}
	w.line("Entropy profile (bits/byte over %d windows): %s", entropyWindows, entropyProfile(data))
	head := data[:min(len(data), maxBlobHead)]
	w.nbytes += len(head)
	w.block(fmt.Sprintf("blob head: sample @%#x+%d, hex and ASCII", sp.Offset, len(head)), HexDump(head, sp.Offset))
	w.in.scanBytes(smp.Buf.ID, data[:min(len(data), MaxSubjectBytes)], sp.Offset)
	w.evidence(smp, sp.Offset, sp.End())
}

// entropyProfile is the entropy of n equal windows.
func entropyProfile(b []byte) string {
	if len(b) == 0 {
		return "(empty)"
	}
	n := min(entropyWindows, len(b))
	parts := make([]string, 0, n)
	for i := range n {
		lo, hi := i*len(b)/n, (i+1)*len(b)/n
		e, _ := derive.Score(b[lo:hi])
		parts = append(parts, fmt.Sprintf("%.1f", math.Round(e*10)/10))
	}
	return strings.Join(parts, " ")
}

func (w *packetWriter) str(smp *Sample, sub Subject) {
	e := sub.String
	enc := cmpOr(e.Meta["encoding"], evidence.EncASCII)
	w.line("String: encoding %s, type %s, %d characters, found by %s.", enc, e.StringType(), len([]rune(e.Value)), strings.Join(e.Slots, ", "))
	var at []string
	for _, s := range e.Spans {
		if len(at) == 8 {
			at = append(at, "…")
			break
		}
		at = append(at, fmt.Sprintf("%#x", s.Offset))
	}
	if len(at) > 0 {
		w.line("At offsets: %s.", strings.Join(at, ", "))
	}
	w.line("Prevalence: %s.", prevalenceText(e))
	w.block("string value, Go-quoted", Quote(e.Value))
	w.nbytes += len(e.Value)
	var sp evidence.Span
	if len(e.Spans) > 0 {
		sp = e.Spans[0]
	}
	w.in.add(enc, e.Value, sp)
	if users := smp.stringUsers(e.Key); len(users) > 0 {
		w.line("Functions that reference it: see the block.")
		lines := make([]string, len(users))
		for i, u := range users {
			lines[i] = fmt.Sprintf("%#x  %s", u.va, w.text(u.label))
		}
		w.block("functions that reference it: VA, label Go-quoted", strings.Join(lines, "\n"))
	} else {
		w.line("No function is known to reference it.")
	}
}

type funcName struct {
	va    uint64
	label string
}

// stringUsers are the functions whose neighborhood holds the string key.
func (smp *Sample) stringUsers(key string) []funcName {
	c := smp.Code()
	if c.Hoods == nil {
		return nil
	}
	objs := c.Hoods.ByKey(key)
	if len(objs) == 0 {
		return nil
	}
	var out []funcName
	for i := range c.Hoods.Hoods {
		h := &c.Hoods.Hoods[i]
		for _, u := range h.Members {
			if slices.Contains(objs, int(u.Obj)) {
				out = append(out, funcName{h.Func.Start, h.Label()})
				break
			}
		}
		if len(out) == maxRefs {
			break
		}
	}
	return out
}

func prevalenceText(e *session.Entry) string {
	switch {
	case e.Prevalence != nil:
		p := e.Prevalence
		t := fmt.Sprintf("in %d of %d malware files, %d of %d goodware files", p.MalFiles, p.MalTotal, p.GoodFiles, p.GoodTotal)
		if p.Common {
			t += " (at least: on more than 10,000 files, its counts stopped there)"
		}
		return t
	case e.Chaff != nil:
		return "goodware chaff verdict " + e.Chaff.String()
	case e.Kind == evidence.KindString:
		return "not scored (strings are not indexed; no chaff verdict)"
	}
	return "not looked up"
}

func (w *packetWriter) function(sub Subject) {
	fi := sub.Func
	w.line("Function %s: %#x-%#x (file offset %#x), boundary from %s, %d blocks, %d instructions.", w.text(fi.Label), fi.Start, fi.End, fi.Offset, fi.Boundary, fi.Blocks, fi.Insts)
	if fi.Note != "" {
		w.line("Note: %s.", w.text(fi.Note))
	}
	w.refs("Callers", "callers: VA, label Go-quoted, call site", fi.Callers, true)
	w.refs("Callees", "callees: VA, label Go-quoted", fi.Callees, false)
	if len(fi.Imports) > 0 {
		w.block("imports it uses, Go-quoted", w.texts(fi.Imports))
	}
	if len(fi.Tables) > 0 {
		w.block("data tables it uses, Go-quoted", w.texts(fi.Tables))
	}
	if len(fi.Strings) > 0 {
		qs := make([]string, len(fi.Strings))
		for i, s := range fi.Strings {
			qs[i] = Quote(s.Text)
			if s.Wide {
				qs[i] = "u" + qs[i]
			}
			w.in.add(s.Enc(), s.Text, evidence.Span{})
		}
		w.block("strings it references, Go-quoted (u: UTF-16LE)", strings.Join(qs, "\n"))
	}
	w.line("Masked code pattern (the function's key hashes it): see the block.")
	w.block("masked pattern, hex with ?? wildcards", fi.Pattern)
	w.block(fmt.Sprintf("listing of the function at %#x, file offset / VA / bytes / instruction", fi.Start), listingText(&fi.Listing, maxListingLines))
	w.nbytes += int(min(fi.End-fi.Start, 1<<20)) //nolint:gosec // bounded
}

// texts is one quoted name a line.
func (w *packetWriter) texts(names []string) string {
	qs := make([]string, len(names))
	for i, n := range names {
		qs[i] = w.text(n)
	}
	return strings.Join(qs, "\n")
}

// refs writes a function's callers or callees: their labels are the
// sample's (symbols), so they are quoted and fenced.
func (w *packetWriter) refs(what, label string, rs []FuncRef, sites bool) {
	if len(rs) == 0 {
		w.line("%s: none known.", what)
		return
	}
	w.line("%s: %d, see the block.", what, len(rs))
	lines := make([]string, len(rs))
	for i, r := range rs {
		lines[i] = fmt.Sprintf("%#x  %s", r.VA, w.text(r.Label))
		if sites {
			lines[i] += fmt.Sprintf("  at %#x", r.Site)
		}
	}
	w.block(label, strings.Join(lines, "\n"))
}

func (w *packetWriter) rule(sub Subject) {
	w.block("rule text", sub.Rule)
	if sub.Lint != "" {
		w.block("lint", sub.Lint)
	}
	if sub.LastTest != "" {
		w.block("last test result", sub.LastTest)
	}
}

// evidence lists the store's evidence overlapping [lo, hi).
func (w *packetWriter) evidence(smp *Sample, lo, hi int64) {
	if smp.Store == nil {
		return
	}
	hits := smp.Store.Overlapping(lo, hi)
	if len(hits) == 0 {
		w.line("No evidence overlaps it.")
		return
	}
	var b strings.Builder
	seen := map[string]bool{}
	n := 0
	for _, h := range hits {
		if seen[h.Entry.Key] {
			continue
		}
		seen[h.Entry.Key] = true
		if n++; n > maxPacketEvidence {
			fmt.Fprintf(&b, "… more (list_evidence)\n")
			break
		}
		fmt.Fprintf(&b, "%s  %s  @%#x+%d  %s  [%s]\n", h.Entry.Kind, h.Entry.Key, h.Span.Offset, h.Span.Length, Quote(clip(h.Entry.Value, 200)), prevalenceText(h.Entry))
		if h.Entry.Kind == evidence.KindString {
			w.in.add(cmpOr(h.Entry.Meta["encoding"], evidence.EncASCII), h.Entry.Value, h.Span)
		}
	}
	w.line("Evidence overlapping it:")
	w.block("evidence: kind, key, span, value, prevalence", b.String())
}

func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

// listingText is a listing's lines, at most max.
func listingText(l *disasm.Listing, max int) string {
	var b strings.Builder
	for i, ln := range l.Lines {
		if i == max {
			fmt.Fprintf(&b, "… %d more lines (disasm)\n", len(l.Lines)-max)
			break
		}
		raw := l.LineBytes(i)
		if len(raw) > 12 {
			raw = raw[:12]
		}
		text := ln.Text()
		if ln.Err != nil {
			text = "(bad: " + ln.Err.Error() + ")"
		}
		fmt.Fprintf(&b, "%08x  %#x  %-24x  %s\n", ln.Off, ln.Addr, raw, text)
	}
	if len(l.Lines) == 0 {
		b.WriteString("(no instructions)\n")
	}
	return b.String()
}
