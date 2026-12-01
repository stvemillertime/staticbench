// Package zip parses ZIP archives into the document model of
// internal/parsers/obj: every entry located in the file, and the
// sb.zip.* features, plus sb.jar.* for a Java archive and sb.apk.* for
// an Android package.
//
// The directory is read by internal/derive/archive, the reader the
// carver and the unzip transform use. A few small members are extracted
// to be read: a JAR's manifest, an APK's binary manifest, the signing
// blocks' certificates, an OOXML document's relationship parts. Every
// extraction is capped; nothing is executed and nothing is written.
package zip

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"path"
	"strconv"
	"strings"
	"unicode/utf8"

	"staticbench/internal/buffer"
	"staticbench/internal/derive/archive"
	"staticbench/internal/format"
	"staticbench/internal/parsers/obj"
)

const (
	// maxMember bounds one member extracted for reading, maxExtract all
	// of them, maxMembers how many.
	maxMember  = 4 << 20
	maxExtract = 32 << 20
	maxMembers = 96
	maxText    = 512
	maxValues  = 4096
	maxCerts   = 8
)

// Parse parses data as a ZIP archive. It returns a nil File only when no
// archive can be read; otherwise err (wrapping obj.ErrMalformed) lists
// the anomalies of a File that is still useful.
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
		return nil, &obj.MalformedError{Format: format.Zip, Anomalies: f.Anomalies}
	}
	return f, f.Err()
}

type parser struct {
	f         *obj.File
	d         []byte
	size      int64
	z         *archive.Zip
	byName    map[string]int
	extracted int64
	members   int
	vals      map[string]bool
	perPath   map[string]int
}

func parse(data []byte, stop func() bool) *obj.File {
	f := obj.NewFileStop(int64(len(data)), stop)
	z, err := archive.Open(data)
	if err != nil || z == nil {
		f.Anomaly("no-archive", 0, "no ZIP directory or local header can be read")
		return f
	}
	p := &parser{f: f, d: data, size: int64(len(data)), z: z, byName: map[string]int{}, vals: map[string]bool{}, perPath: map[string]int{}}
	f.Format, f.Endian, f.Title = format.Zip, "le", "ZIP archive"
	if z.NoEnd {
		f.Anomaly("no-central-directory", -1, "the entries come from the local headers")
	}
	if z.CRStripped {
		// One archive in nine of the gate's corpus.
		f.Anomaly("cr-stripped", -1, "no CR LF pair in the file and the directory is %d bytes before where its end record says: a text-mode transfer removed the CRs, and a member whose data held one cannot be extracted", z.Drift)
	}
	if z.Capped {
		f.Capped = append(f.Capped, "sb.zip.entries.name")
	}
	list := obj.Part{Label: fmt.Sprintf("entries (%d)", len(z.Entries)), Open: true, Right: []bool{true, false, true}}
	if z.CRStripped {
		list.Detail = fmt.Sprintf("damaged by a text-mode transfer (%d CR bytes lost): members that held a CR LF fail their checksum", z.Drift)
	}
	whole := obj.Recipe(0, p.size, "")
	for i := range z.Entries {
		e := &z.Entries[i]
		text := e.Text()
		name := clip(text)
		if _, dup := p.byName[e.Name]; !dup {
			p.byName[e.Name] = i
		}
		pt := obj.Part{Label: name, Path: "sb.zip.entries.name", Value: name}
		var spans []obj.Loc
		off, n, berr := z.Body(data, i)
		switch {
		case berr != nil:
			pt.Anomaly = true
			f.Anomaly("entry-past-eof", min(max(e.Header, -1), p.size-1), "entry %d (%s) has no local header or runs past the end", i, name)
		default:
			pt.Range = obj.Range{Offset: e.Header, Length: off + n - e.Header}
			spans = append(spans, obj.L(e.Header, off-e.Header, "local header"), obj.L(off, n, "data"))
		}
		p.add("sb.zip.entries.name", text, spans...)
		if e.Dir {
			pt.Detail = "directory"
		} else {
			pt.Cells, pt.Detail = []string{size(e.Packed), "→", size(e.Size)}, e.Scheme()
			p.add("sb.zip.methods", archive.MethodName(e.Method), spans...)
			if e.Size > 0 {
				p.add("sb.zip.entries.crc32", fmt.Sprintf("%08x", e.CRC), spans...)
			}
			switch {
			case e.Encrypted: // opened from the carved row, which has the password
				p.add("sb.zip.encryption", strings.TrimPrefix(e.Scheme(), archive.MethodName(e.Method)+" · "), spans...)
			case berr == nil && e.Size == 0:
				pt.Detail += " · empty" // nothing to open: a recipe would give no bytes
			case berr == nil:
				pt.Recipe = whole + fmt.Sprintf(" | unzip(entry=%d)", i)
			}
		}
		list.Children = append(list.Children, pt)
	}
	f.Parts = append(f.Parts, list)
	p.add("sb.zip.number_of_entries", strconv.Itoa(len(z.Entries)))
	if z.Start > 0 && z.Start <= p.size {
		p.add("sb.zip.prefix_size", strconv.FormatInt(z.Start, 10), obj.L(0, z.Start, "bytes before the archive"))
		f.Parts = append(f.Parts, obj.Part{Label: "prefix", Detail: size(z.Start) + " before the first local header", Range: obj.Range{Offset: 0, Length: z.Start}})
	}
	if z.End > 0 && z.End < p.size {
		n := p.size - z.End
		f.AddRegion("overlay", "overlay", z.End, n)
		p.add("sb.zip.overlay.offset", strconv.FormatInt(z.End, 10), obj.L(z.End, n, "overlay"))
		p.add("sb.zip.overlay.size", strconv.FormatInt(n, 10), obj.L(z.End, n, "overlay"))
		f.Parts = append(f.Parts, obj.Part{Label: "overlay", Detail: size(n), Range: obj.Range{Offset: z.End, Length: n}})
	}

	kind, by := p.kind()
	if kind != "" {
		var spans []obj.Loc // the member that makes it one
		if off, n, err := z.Body(data, p.byName[by]); err == nil {
			h := z.Entries[p.byName[by]].Header
			spans = append(spans, obj.L(h, off+n-h, by))
		}
		p.add("sb.zip.kind", kind, spans...)
		f.Title += " · " + kind
	}
	switch kind {
	case "apk":
		p.apk()
	case "jar":
		p.jar()
	case "docx", "xlsx", "pptx", "ooxml":
		p.ooxml()
	}
	f.AddAnomalyFeatures("sb.zip.anomaly", 0, p.size)
	return f
}

// add records path=value once. A value over maxText characters is cut,
// marked, and its length kept (obj.Clip).
func (p *parser) add(path, value string, spans ...obj.Loc) {
	if value == "" {
		return
	}
	value, full := obj.Clip(value, maxText)
	k := path + "\x00" + value
	if p.vals[k] {
		return
	}
	if p.perPath[path] >= maxValues {
		if p.perPath[path] == maxValues {
			p.perPath[path]++
			p.f.Capped = append(p.f.Capped, path)
		}
		return
	}
	p.perPath[path]++
	p.vals[k] = true
	p.f.Add(path, value, "", spans...)
	p.f.Features[len(p.f.Features)-1].Len = full
}

func (p *parser) has(name string) bool { _, ok := p.byName[name]; return ok }

// kind says what the archive is, and the member that defines it.
func (p *parser) kind() (kind, by string) {
	switch {
	case p.has("AndroidManifest.xml"):
		return "apk", "AndroidManifest.xml"
	case p.has("[Content_Types].xml") && p.has("word/document.xml"):
		return "docx", "word/document.xml"
	case p.has("[Content_Types].xml") && p.has("xl/workbook.xml"):
		return "xlsx", "xl/workbook.xml"
	case p.has("[Content_Types].xml") && p.has("ppt/presentation.xml"):
		return "pptx", "ppt/presentation.xml"
	case p.has("[Content_Types].xml"):
		return "ooxml", "[Content_Types].xml"
	case p.has("META-INF/MANIFEST.MF"):
		return "jar", "META-INF/MANIFEST.MF"
	case p.has("mimetype") && p.has("content.xml"):
		return "odf", "mimetype"
	}
	return "", ""
}

// member extracts entry i to be read, inside the budgets; nil when it is
// encrypted, too large or unreadable. loc is where its bytes are.
func (p *parser) member(i int) (b []byte, loc obj.Loc) {
	e := &p.z.Entries[i]
	if e.Encrypted || e.Dir || e.Size > maxMember || p.members >= maxMembers || p.extracted >= maxExtract {
		return nil, loc
	}
	off, n, err := p.z.Body(p.d, i)
	if err != nil {
		return nil, loc
	}
	p.members++
	b, err = p.z.Extract(p.d, i, nil, maxMember)
	if err != nil && !errors.Is(err, archive.ErrChecksum) {
		return nil, loc
	}
	p.extracted += int64(len(b))
	return b, obj.L(off, n, clip(e.Text()))
}

// --- JAR ---

var manifestKeys = map[string]string{
	"main-class": "main_class", "created-by": "created_by", "premain-class": "premain_class", "agent-class": "agent_class",
	"launcher-agent-class": "launcher_agent_class", "implementation-title": "implementation_title",
	"implementation-vendor": "implementation_vendor", "build-jdk": "build_jdk", "class-path": "class_path",
}

func (p *parser) jar() {
	if b, loc := p.member(p.byName["META-INF/MANIFEST.MF"]); b != nil {
		// The main section: "Name: value" lines up to the first blank
		// one; a line that starts with a space continues the last.
		main, _, _ := bytes.Cut(bytes.ReplaceAll(b, []byte("\r\n"), []byte("\n")), []byte("\n\n"))
		main = bytes.ReplaceAll(main, []byte("\n "), nil)
		for _, line := range bytes.Split(main, []byte("\n")) {
			k, v, ok := bytes.Cut(line, []byte(":"))
			if name := manifestKeys[strings.ToLower(string(bytes.TrimSpace(k)))]; ok && name != "" {
				p.add("sb.jar.manifest."+name, text(bytes.TrimSpace(v)), loc)
			}
		}
	}
	classes := 0
	for i := range p.z.Entries {
		if strings.HasSuffix(p.z.Entries[i].Name, ".class") {
			classes++
		}
	}
	p.add("sb.jar.classes", strconv.Itoa(classes))
	p.signers("sb.jar.signer.")
}

// signers reads the certificates in META-INF's signature blocks.
func (p *parser) signers(prefix string) {
	for i := range p.z.Entries {
		name := p.z.Entries[i].Name
		ext := strings.ToUpper(path.Ext(name))
		if !strings.HasPrefix(name, "META-INF/") || ext != ".RSA" && ext != ".DSA" && ext != ".EC" {
			continue
		}
		if b, loc := p.member(i); b != nil {
			p.certs(prefix, b, func(int64, int64) obj.Loc { return loc })
		}
	}
}

// certs finds the DER X.509 certificates in b and records each one's
// subject and SHA-256.
func (p *parser) certs(prefix string, b []byte, loc func(off, n int64) obj.Loc) {
	found := 0
	for i := 0; i+128 < len(b) && found < maxCerts; i++ {
		if b[i] != 0x30 || b[i+1] != 0x82 || b[i+4] != 0x30 {
			continue
		}
		n := 4 + int(binary.BigEndian.Uint16(b[i+2:]))
		if n < 128 || n > len(b)-i {
			continue
		}
		c, err := x509.ParseCertificate(b[i : i+n])
		if err != nil {
			continue
		}
		found++
		l := loc(int64(i), int64(n))
		subj := c.Subject.CommonName
		if subj == "" {
			subj = c.Subject.String()
		}
		sum := sha256.Sum256(b[i : i+n])
		p.add(prefix+"subject", subj, l)
		p.add(prefix+"sha256", hex.EncodeToString(sum[:]), l)
		i += n - 1
	}
}

// --- OOXML ---

// ooxml reads the relationship parts for targets outside the package (a
// remote template, a linked object) and notes a VBA project.
func (p *parser) ooxml() {
	for i := range p.z.Entries {
		name := p.z.Entries[i].Name
		switch {
		case strings.HasSuffix(name, "vbaProject.bin"):
			off, n, err := p.z.Body(p.d, i)
			if err == nil {
				p.add("sb.zip.ooxml.has_macros", "true", obj.L(off, n, clip(p.z.Entries[i].Text())))
			}
		case strings.HasSuffix(name, ".rels"):
			b, loc := p.member(i)
			for len(b) > 0 {
				k := bytes.Index(b, []byte("<Relationship "))
				if k < 0 {
					break
				}
				b = b[k+14:]
				e := bytes.IndexByte(b, '>')
				if e < 0 {
					break
				}
				el := b[:e]
				b = b[e:]
				if !bytes.Contains(el, []byte(`TargetMode="External"`)) {
					continue
				}
				if t := attr(el, "Target"); t != "" {
					p.add("sb.zip.ooxml.external_targets", t, loc)
				}
			}
		}
	}
}

func attr(el []byte, name string) string {
	k := bytes.Index(el, []byte(name+`="`))
	if k < 0 || k > 0 && el[k-1] != ' ' {
		return ""
	}
	v := el[k+len(name)+2:]
	e := bytes.IndexByte(v, '"')
	if e < 0 {
		return ""
	}
	return strings.NewReplacer("&amp;", "&", "&lt;", "<", "&gt;", ">", "&quot;", `"`, "&apos;", "'").Replace(string(v[:e]))
}

// --- text ---

// clip is a row's or a span's text cut to maxText characters, the cut
// marked. Control and hidden characters are kept: the views draw them
// as escapes.
func clip(s string) string {
	v, _ := obj.Clip(s, maxText)
	return v
}

// text is a member's bytes as text: UTF-8, or Latin-1 when they are not.
func text(b []byte) string {
	if utf8.Valid(b) {
		return string(b)
	}
	r := make([]rune, len(b))
	for i, c := range b {
		r[i] = rune(c)
	}
	return string(r)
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
