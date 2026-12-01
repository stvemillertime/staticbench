// Package carve finds the files embedded in a buffer:
// PE, ELF and Mach-O images, ZIP, 7z, CAB and RAR archives, PDF and OLE
// documents, X.509 certificates, and the overlay and resources the
// native parse located. Each object is a span of the buffer, so it opens
// as a derived buffer with the recipe "slice(off,len)"; a ZIP archive
// also lists its members, each of which opens with "slice(off,len) |
// unzip(entry=N)".
//
// The carver runs when a sample opens and on every derived buffer. It
// reads headers only: nothing is decoded, decompressed or run, and
// nothing is written. Every length it reports is inside the buffer.
package carve

import (
	"bytes"
	"cmp"
	"context"
	"crypto/x509"
	"encoding/binary"
	"encoding/pem"
	"fmt"
	"hash/crc32"
	"math"
	"slices"
	"staticbench/internal/deadline"
	"strings"

	"staticbench/internal/derive"
	"staticbench/internal/derive/archive"
	"staticbench/internal/evidence"
	"staticbench/internal/format"
	"staticbench/internal/parsers/obj"
)

// Object kinds.
const (
	PE       = "pe"
	ELF      = "elf"
	MachO    = "macho"
	ZIP      = "zip"
	SevenZip = "7z"
	CAB      = "cab"
	RAR      = "rar"
	PDF      = "pdf"
	OLE      = "ole"
	X509     = "x509"
	Overlay  = "overlay"
	Resource = "resource"
)

const (
	// MaxObjects caps what Scan returns.
	MaxObjects = 256
	// maxCerts caps the certificates among them: a signed file's table
	// holds a few, and a certificate store is not what triage is after.
	maxCerts = 32
	// maxCert bounds one DER certificate.
	maxCert = 16 << 10
	// resourceMin and resourceEntropy pick the resources worth a row when
	// no file header starts them: a data resource this large and this
	// dense is where a packed payload sits.
	resourceMin     = 1024
	resourceEntropy = 7.2
)

// DefaultPasswords are tried on a password-protected archive when
// config.toml names none: what malware-sharing archives use.
var DefaultPasswords = []string{"infected", "malware", "virus", "password"}

// Object is one carved object: [Offset, Offset+Length) of the buffer.
type Object struct {
	Offset, Length int64
	Kind           string
	// Format is what the object's first bytes sniff as; Unknown for a
	// certificate, a 7z, CAB or RAR archive, or an overlay or resource
	// that is data.
	Format evidence.FormatInfo
	// Detail says what the headers gave: a certificate's subject, a
	// resource's type and name, an archive's member count.
	Detail string
	// Region names the parse region this object is ("overlay",
	// "resource RCDATA/101/1033"); "" for one found by its own header.
	Region string
	// Self: the object is the whole buffer (an archive opened as a file),
	// listed for its members.
	Self bool
	// Cut: the headers name bytes past the end of the buffer.
	Cut bool
	// Zip is the archive's directory, for a ZIP that could be read.
	Zip *archive.Zip
}

// End is Offset+Length.
func (o *Object) End() int64 { return o.Offset + o.Length }

// File reports whether the object is a whole file of a known kind: one
// worth hashing and looking up in the corpus.
func (o *Object) File() bool {
	switch o.Kind {
	case X509:
		return false
	case Overlay, Resource:
		return derive.Complete(o.Format)
	}
	return true
}

// Archive reports whether the object is an archive.
func (o *Object) Archive() bool {
	switch o.Kind {
	case ZIP, SevenZip, CAB, RAR:
		return true
	}
	return false
}

// Name is the object's type as a row shows it: "PE32+ x86_64", "ZIP
// archive", "X.509 certificate", "overlay: PE32 x86", "resource
// RCDATA/101/1033: data".
func (o *Object) Name() string {
	var name string
	switch o.Kind {
	case ZIP:
		name = "ZIP archive"
	case SevenZip:
		name = "7z archive"
	case CAB:
		name = "CAB archive"
	case RAR:
		name = "RAR archive"
	case PDF:
		name = "PDF document"
	case OLE:
		name = "OLE document"
	case X509:
		name = "X.509 certificate"
	default:
		name = imageName(o.Format)
	}
	if o.Region == "" {
		return name
	}
	return o.Region + ": " + cmp.Or(name, "data")
}

func imageName(f evidence.FormatInfo) string {
	var s string
	switch f.Format {
	case format.PE:
		s = "PE32"
		if f.Bits == 64 {
			s = "PE32+"
		}
	case format.ELF:
		s = fmt.Sprintf("ELF%d", f.Bits)
	case format.MachO:
		s = fmt.Sprintf("Mach-O %d", f.Bits)
	case format.MachOFat:
		return "Mach-O universal"
	case format.Zip:
		return "ZIP archive"
	case format.DEX:
		return "DEX"
	case format.LNK:
		return "LNK"
	case format.OLE:
		return "OLE document"
	case format.PDF:
		return "PDF document"
	case format.RTF:
		return "RTF document"
	default:
		return ""
	}
	if f.Arch != "" {
		s += " " + f.Arch
	}
	return s
}

// Recipe is the recipe that opens the object as a derived buffer.
func (o *Object) Recipe() string { return derive.SliceRecipe(o.Offset, o.Length) }

// MemberRecipe is the recipe that opens member i of the object's ZIP
// archive: "slice(off,len) | unzip(entry=i,password="…")". password is
// nil for a member that is not encrypted.
func (o *Object) MemberRecipe(i int, password []byte) string {
	step := fmt.Sprintf("unzip(entry=%d", i)
	if password != nil {
		step += ",password=" + derive.Quote(password)
	}
	return derive.Join(o.Offset, o.Length, step+")")
}

// Result is one scan.
type Result struct {
	Objects []Object // by offset; an object that holds another comes first
	// Capped: there were more than MaxObjects (or maxCerts certificates).
	Capped bool
	// Stopped: Scan's ctx ended before the walk reached the end.
	Stopped bool
}

// At is the smallest object that holds off, and its index.
func (r *Result) At(off int64) (*Object, int) {
	best := -1
	if r == nil {
		return nil, -1
	}
	for i := range r.Objects {
		o := &r.Objects[i]
		if off >= o.Offset && off < o.End() && (best < 0 || o.Length <= r.Objects[best].Length) {
			best = i
		}
	}
	if best < 0 {
		return nil, -1
	}
	return &r.Objects[best], best
}

// Scan carves data. f is its native parse (nil when there is none): the
// overlay and the resources come from it, and its own structure (a fat
// Mach-O's slices) is not reported as embedded. It reads all of data
// once, so it runs in a job, under buffer.Guard. When ctx ends first the
// walk stops there: the Result holds what was found, marked Stopped, and
// the caller sees ctx's error.
func Scan(ctx context.Context, data []byte, f *obj.File) *Result {
	s := scanner{data: data, size: int64(len(data)), res: &Result{}, own: map[int64]bool{}, tk: deadline.New(ctx)}
	if f != nil {
		for _, sl := range f.Slices {
			s.own[sl.SliceRange.Offset] = true
		}
	}
	s.self()
	s.walk()
	s.regions(f)
	slices.SortStableFunc(s.res.Objects, func(a, b Object) int {
		return cmp.Or(cmp.Compare(a.Offset, b.Offset), cmp.Compare(b.Length, a.Length))
	})
	return s.res
}

type scanner struct {
	data  []byte
	size  int64
	res   *Result
	own   map[int64]bool
	certs int
	skip  int64 // objects before this offset are inside the last file found
	tk    *deadline.Ticker
}

func (s *scanner) full() bool {
	if len(s.res.Objects) >= MaxObjects {
		s.res.Capped = true
		return true
	}
	return false
}

func (s *scanner) add(o Object) {
	if s.full() || o.Length <= 0 || s.own[o.Offset] && !o.Self {
		return
	}
	if o.End() > s.size {
		o.Length, o.Cut = s.size-o.Offset, true
	}
	if o.Format.Format == "" {
		o.Format = format.Sniff(s.data[o.Offset:o.End()])
		switch o.Kind {
		case X509, SevenZip, CAB, RAR:
			o.Format = evidence.FormatInfo{Format: format.Unknown}
		}
	}
	s.res.Objects = append(s.res.Objects, o)
	if o.File() {
		s.skip = max(s.skip, o.End())
	}
}

// self lists an archive that is the buffer itself, for its members.
func (s *scanner) self() {
	if o, ok := s.archiveAt(0); ok {
		o.Self = true
		s.add(o)
		s.skip = 0 // what is stored in it is still found by the walk…
		if o.Kind == ZIP {
			s.skip = o.End() // …except in a ZIP, whose members are listed
		}
	}
}

// walk finds the headers. An object inside a file already found is left
// to that file's own carve, which runs when it is opened.
func (s *scanner) walk() {
	d := s.data
	for i := int64(1); i+8 <= s.size; i++ {
		if i&0xffff == 0 && s.tk.Now() { // the deadline, every 64 KiB: a counter per byte cost a third of the walk
			s.res.Stopped = true
			return
		}
		if i < s.skip {
			i = s.skip - 1
			continue
		}
		switch d[i] {
		case 'M':
			switch d[i+1] {
			case 'Z':
				if n, ok := peLen(d[i:]); ok {
					s.add(Object{Offset: i, Length: n, Kind: PE})
				}
			case 'S':
				if o, ok := s.archiveAt(i); ok {
					s.add(o)
				}
			}
		case 0x7f:
			if d[i+1] == 'E' && d[i+2] == 'L' && d[i+3] == 'F' {
				if n, ok := elfLen(d[i:]); ok {
					s.add(Object{Offset: i, Length: n, Kind: ELF})
				}
			}
		case 0xcf, 0xce:
			if d[i+1] == 0xfa && d[i+2] == 0xed && d[i+3] == 0xfe {
				if n, ok := machoLen(d[i:]); ok {
					s.add(Object{Offset: i, Length: n, Kind: MachO})
				}
			}
		case 0xca:
			if d[i+1] == 0xfe && d[i+2] == 0xba && d[i+3] == 0xbe {
				if n, ok := fatLen(d[i:]); ok {
					s.add(Object{Offset: i, Length: n, Kind: MachO})
				}
			}
		case 'P', '7', 'R':
			if o, ok := s.archiveAt(i); ok {
				s.add(o)
			}
		case '%':
			if d[i+1] == 'P' && d[i+2] == 'D' && d[i+3] == 'F' && d[i+4] == '-' {
				if n, ok := format.PDFLen(d[i:]); ok {
					s.add(Object{Offset: i, Length: n, Kind: PDF})
				}
			}
		case 0xd0:
			if d[i+1] == 0xcf && d[i+2] == 0x11 && d[i+3] == 0xe0 {
				if n, ok := format.OLELen(d[i:]); ok {
					s.add(Object{Offset: i, Length: n, Kind: OLE})
				}
			}
		case 0x30:
			if d[i+1] == 0x82 && d[i+4] == 0x30 && (d[i+5] == 0x82 || d[i+5] == 0x81) {
				s.cert(i)
			}
		case '-':
			if d[i+1] == '-' && bytes.HasPrefix(d[i:], pemBegin) {
				s.pem(i)
			}
		}
		if len(s.res.Objects) >= MaxObjects {
			s.res.Capped = true
			return
		}
	}
}

// archiveAt reads an archive header at off.
func (s *scanner) archiveAt(off int64) (Object, bool) {
	d := s.data[off:]
	if len(d) < 12 {
		return Object{}, false
	}
	switch {
	case d[0] == 'P' && d[1] == 'K' && d[2] == 3 && d[3] == 4:
		z, err := archive.At(d)
		if err != nil {
			return Object{}, false
		}
		return Object{Offset: off, Length: z.End, Kind: ZIP, Zip: z, Detail: zipDetail(z)}, true
	case d[0] == 'M' && d[1] == 'S' && d[2] == 'C' && d[3] == 'F':
		if n, ok := cabLen(d); ok {
			return Object{Offset: off, Length: n, Kind: CAB}, true
		}
	case d[0] == '7' && d[1] == 'z' && d[2] == 0xbc && d[3] == 0xaf && d[4] == 0x27 && d[5] == 0x1c:
		if n, ok := sevenZipLen(d); ok {
			return Object{Offset: off, Length: n, Kind: SevenZip}, true
		}
	case d[0] == 'R' && d[1] == 'a' && d[2] == 'r' && d[3] == '!' && d[4] == 0x1a && d[5] == 7:
		if n, v, ok := rarLen(d); ok {
			return Object{Offset: off, Length: n, Kind: RAR, Detail: "RAR" + v}, true
		}
	}
	return Object{}, false
}

func zipDetail(z *archive.Zip) string {
	s := plural(z.Files(), "member")
	if z.Capped {
		s = fmt.Sprintf("over %d members", archive.MaxEntries)
	}
	if z.Encrypted() {
		s += ", encrypted"
	}
	if z.NoEnd {
		s += ", no central directory"
	}
	return s
}

func plural(n int, word string) string {
	if n == 1 {
		return "1 " + word
	}
	return fmt.Sprintf("%d %ss", n, word)
}

// regions adds the overlay and the resources the parse located. One
// that a carved object starts is merged with it; a resource with no
// header of its own is listed when it is large, dense data.
func (s *scanner) regions(f *obj.File) {
	if f == nil {
		return
	}
	for _, r := range f.Regions {
		if r.Kind != Overlay && r.Kind != Resource {
			continue
		}
		if r.Offset < 0 || r.Length <= 0 || r.End() > s.size {
			continue
		}
		name := r.Kind
		if r.Kind == Resource {
			name += " " + r.Name
		}
		// A carved object that fills the region is the region.
		if i := slices.IndexFunc(s.res.Objects, func(o Object) bool {
			return o.Offset == r.Offset && o.Length == r.Length && o.Region == ""
		}); i >= 0 {
			s.res.Objects[i].Region = name
			continue
		}
		starts := slices.ContainsFunc(s.res.Objects, func(o Object) bool { return o.Offset == r.Offset })
		if r.Kind == Resource && !starts && !denseResource(r, s.data) {
			continue
		}
		if s.full() {
			return
		}
		s.res.Objects = append(s.res.Objects, Object{Offset: r.Offset, Length: r.Length, Kind: r.Kind, Region: name,
			Format: format.Sniff(s.data[r.Offset:r.End()])})
	}
}

// denseResource: a data resource (RCDATA or a type the author named)
// that is large and high in entropy.
func denseResource(r obj.Region, data []byte) bool {
	if r.Length < resourceMin {
		return false
	}
	typ, _, _ := strings.Cut(r.Name, "/")
	switch typ {
	case "CURSOR", "BITMAP", "ICON", "MENU", "DIALOG", "STRING", "FONTDIR", "FONT", "ACCELERATOR", "MESSAGETABLE",
		"GROUP_CURSOR", "GROUP_ICON", "VERSION", "DLGINCLUDE", "PLUGPLAY", "VXD", "ANICURSOR", "ANIICON", "HTML", "MANIFEST":
		return false
	}
	return entropy(data[r.Offset:r.End()]) >= resourceEntropy
}

func entropy(b []byte) float64 {
	if len(b) > 1<<20 {
		b = b[:1<<20]
	}
	var hist [256]int
	for _, c := range b {
		hist[c]++
	}
	h, total := 0.0, float64(len(b))
	for _, k := range hist {
		if k > 0 {
			p := float64(k) / total
			h -= p * math.Log2(p)
		}
	}
	return h
}

// --- images ---

var le = binary.LittleEndian

// peLen checks a DOS and PE header at d[0] and returns the image's
// length in the file: the end of the last section's raw data, or of the
// certificate table when that lies behind it.
func peLen(d []byte) (int64, bool) {
	size := int64(len(d))
	if size < 0x40 {
		return 0, false
	}
	lfa := int64(le.Uint32(d[0x3c:]))
	if lfa < 0x40 || lfa > 0x1000 || lfa+24 > size {
		return 0, false
	}
	if d[lfa] != 'P' || d[lfa+1] != 'E' || d[lfa+2] != 0 || d[lfa+3] != 0 {
		return 0, false
	}
	nsec := int64(le.Uint16(d[lfa+6:]))
	optSize := int64(le.Uint16(d[lfa+20:]))
	table := lfa + 24 + optSize
	end := table + nsec*40
	if nsec == 0 || nsec > 96 || end > size {
		return 0, false
	}
	for k := range nsec {
		s := table + k*40
		raw, ptr := int64(le.Uint32(d[s+16:])), int64(le.Uint32(d[s+20:]))
		if ptr > 0 && raw > 0 && ptr+raw <= size {
			end = max(end, ptr+raw)
		}
	}
	// The security directory (index 4) holds a file offset, not an RVA.
	if opt := lfa + 24; optSize >= 2 {
		dirs := int64(0)
		switch le.Uint16(d[opt:]) {
		case 0x10b:
			dirs = opt + 96
		case 0x20b:
			dirs = opt + 112
		}
		if sec := dirs + 4*8; dirs > 0 && sec+8 <= opt+optSize && sec+8 <= size {
			off, n := int64(le.Uint32(d[sec:])), int64(le.Uint32(d[sec+4:]))
			if off >= end && n > 0 && off+n <= size && off-end <= 0x1000 {
				end = off + n
			}
		}
	}
	return end, true
}

// elfLen checks an ELF header and returns the end of the furthest thing
// its program and section header tables name.
func elfLen(d []byte) (int64, bool) {
	size := int64(len(d))
	if size < 52 || d[4] != 1 && d[4] != 2 || d[5] != 1 && d[5] != 2 || d[6] != 1 {
		return 0, false
	}
	var bo binary.ByteOrder = binary.LittleEndian
	if d[5] == 2 {
		bo = binary.BigEndian
	}
	if t := bo.Uint16(d[16:]); t == 0 || t > 4 { // ET_REL … ET_CORE
		return 0, false
	}
	is64 := d[4] == 2
	var phoff, shoff, phentsize, phnum, shentsize, shnum int64
	if is64 {
		if size < 64 {
			return 0, false
		}
		phoff, shoff = clampU64(bo.Uint64(d[32:])), clampU64(bo.Uint64(d[40:]))
		phentsize, phnum = int64(bo.Uint16(d[54:])), int64(bo.Uint16(d[56:]))
		shentsize, shnum = int64(bo.Uint16(d[58:])), int64(bo.Uint16(d[60:]))
	} else {
		phoff, shoff = int64(bo.Uint32(d[28:])), int64(bo.Uint32(d[32:]))
		phentsize, phnum = int64(bo.Uint16(d[42:])), int64(bo.Uint16(d[44:]))
		shentsize, shnum = int64(bo.Uint16(d[46:])), int64(bo.Uint16(d[48:]))
	}
	if phoff > size { // a table that is not in the buffer names nothing
		phnum = 0
	}
	if shoff > size {
		shnum = 0
	}
	wantPh, wantSh := int64(32), int64(40)
	if is64 {
		wantPh, wantSh = 56, 64
	}
	if phnum > 0 && phentsize != wantPh || shnum > 0 && shentsize != wantSh || phnum == 0 && shnum == 0 {
		return 0, false
	}
	end := int64(52)
	if is64 {
		end = 64
	}
	grow := func(off, n int64) {
		if off >= 0 && n >= 0 && off <= size && n <= size-off {
			end = max(end, off+n)
		}
	}
	grow(phoff, phnum*phentsize)
	grow(shoff, shnum*shentsize)
	for k := range min(phnum, 256) {
		p := phoff + k*phentsize
		if p < 0 || p+phentsize > size {
			break
		}
		if is64 {
			grow(clampU64(bo.Uint64(d[p+8:])), clampU64(bo.Uint64(d[p+32:])))
		} else {
			grow(int64(bo.Uint32(d[p+4:])), int64(bo.Uint32(d[p+16:])))
		}
	}
	for k := range min(shnum, 4096) {
		p := shoff + k*shentsize
		if p < 0 || p+shentsize > size {
			break
		}
		if is64 {
			if bo.Uint32(d[p+4:]) != 8 { // SHT_NOBITS has no file bytes
				grow(clampU64(bo.Uint64(d[p+24:])), clampU64(bo.Uint64(d[p+32:])))
			}
		} else if bo.Uint32(d[p+4:]) != 8 {
			grow(int64(bo.Uint32(d[p+16:])), int64(bo.Uint32(d[p+20:])))
		}
	}
	return end, true
}

func clampU64(v uint64) int64 {
	if v > math.MaxInt64 {
		return math.MaxInt64
	}
	return int64(v)
}

// machoLen checks a little-endian Mach-O header and returns the end of
// its furthest segment.
func machoLen(d []byte) (int64, bool) {
	size := int64(len(d))
	hdr := int64(28)
	is64 := d[0] == 0xcf
	if is64 {
		hdr = 32
	}
	if size < hdr {
		return 0, false
	}
	ncmds, sizecmds := int64(le.Uint32(d[16:])), int64(le.Uint32(d[20:]))
	if ft := le.Uint32(d[12:]); ft == 0 || ft > 12 || ncmds == 0 || ncmds > 4096 || sizecmds < 8 || hdr+sizecmds > size {
		return 0, false
	}
	end := hdr + sizecmds
	for p, k := hdr, int64(0); k < ncmds && p+8 <= hdr+sizecmds; k++ {
		cmd, n := le.Uint32(d[p:]), int64(le.Uint32(d[p+4:]))
		if n < 8 || p+n > hdr+sizecmds {
			return 0, false
		}
		var off, fsz int64
		switch {
		case cmd == 0x19 && n >= 72: // LC_SEGMENT_64
			off, fsz = clampU64(le.Uint64(d[p+40:])), clampU64(le.Uint64(d[p+48:]))
		case cmd == 0x1 && n >= 56: // LC_SEGMENT
			off, fsz = int64(le.Uint32(d[p+32:])), int64(le.Uint32(d[p+36:]))
		}
		if fsz > 0 && off <= size && fsz <= size-off {
			end = max(end, off+fsz)
		}
		p += n
	}
	return end, true
}

// fatLen checks a universal (fat) Mach-O header. A Java class file has
// the same magic; its version field reads as far more slices than a
// universal binary has.
func fatLen(d []byte) (int64, bool) {
	be := binary.BigEndian
	size := int64(len(d))
	n := int64(be.Uint32(d[4:]))
	if n == 0 || n > 8 || 8+n*20 > size {
		return 0, false
	}
	end := 8 + n*20
	for k := range n {
		a := 8 + k*20
		off, sz, align := int64(be.Uint32(d[a+8:])), int64(be.Uint32(d[a+12:])), be.Uint32(d[a+16:])
		if off < 8+n*20 || sz < 28 || align > 16 || off > size || sz > size-off {
			return 0, false
		}
		if m := le.Uint32(d[off:]); m != 0xfeedface && m != 0xfeedfacf {
			return 0, false
		}
		end = max(end, off+sz)
	}
	return end, true
}

// --- archives ---

// cabLen checks a cabinet header (CFHEADER) and returns cbCabinet.
func cabLen(d []byte) (int64, bool) {
	if len(d) < 36 || le.Uint32(d[4:]) != 0 || le.Uint32(d[12:]) != 0 || le.Uint32(d[20:]) != 0 || d[24] != 3 || d[25] != 1 {
		return 0, false
	}
	n, files := int64(le.Uint32(d[8:])), int64(le.Uint32(d[16:]))
	if n < 36 || files < 36 || files > n {
		return 0, false
	}
	return n, true
}

// sevenZipLen checks a 7z signature header (its CRC covers the next
// header's offset, size and CRC) and returns where the next header ends.
func sevenZipLen(d []byte) (int64, bool) {
	if len(d) < 32 || d[6] != 0 || crc32.ChecksumIEEE(d[12:32]) != le.Uint32(d[8:]) {
		return 0, false
	}
	off, n := le.Uint64(d[12:]), le.Uint64(d[20:])
	if off > 1<<60 || n > 1<<60 {
		return 0, false
	}
	return 32 + int64(off) + int64(n), true //nolint:gosec // bounded above
}

// rarLen checks a RAR signature. A RAR 4 archive is followed block by
// block to its end; a RAR 5 archive runs to the end of the buffer.
func rarLen(d []byte) (int64, string, bool) {
	size := int64(len(d))
	if size >= 8 && d[6] == 1 && d[7] == 0 {
		return size, "5", true
	}
	if d[6] != 0 || size < 7+7 {
		return 0, "", false
	}
	p := int64(7)
	if d[p+2] != 0x73 { // the main archive header comes first
		return 0, "", false
	}
	for blocks := 0; p+7 <= size && blocks < 1<<16; blocks++ {
		typ, flags, n := d[p+2], le.Uint16(d[p+3:]), int64(le.Uint16(d[p+5:]))
		if typ < 0x72 || typ > 0x7b || n < 7 {
			break
		}
		if flags&0x8000 != 0 || typ == 0x74 || typ == 0x7a { // a block with data after its header
			if p+11 > size {
				break
			}
			n += int64(le.Uint32(d[p+7:]))
		}
		if n > size-p {
			return size, "4", true // cut short
		}
		p += n
		if typ == 0x7b {
			break
		}
	}
	return p, "4", true
}

// --- certificates ---

var (
	pemBegin = []byte("-----BEGIN CERTIFICATE-----")
	pemEnd   = []byte("-----END CERTIFICATE-----")
)

// cert reports a DER X.509 certificate at off: a SEQUENCE holding a
// SEQUENCE that crypto/x509 parses.
func (s *scanner) cert(off int64) {
	d := s.data[off:]
	if len(d) < 128 {
		return
	}
	n := 4 + int64(binary.BigEndian.Uint16(d[2:]))
	if n < 128 || n > maxCert || n > int64(len(d)) {
		return
	}
	c, err := x509.ParseCertificate(d[:n])
	if err != nil {
		return
	}
	s.addCert(Object{Offset: off, Length: n, Kind: X509, Detail: certDetail(c)})
}

// pem reports a PEM certificate block at off.
func (s *scanner) pem(off int64) {
	d := s.data[off:]
	if len(d) > 2*maxCert {
		d = d[:2*maxCert]
	}
	e := bytes.Index(d, pemEnd)
	if e < 0 {
		return
	}
	n := int64(e + len(pemEnd))
	blk, _ := pem.Decode(d[:n])
	if blk == nil {
		return
	}
	detail := "PEM"
	if c, err := x509.ParseCertificate(blk.Bytes); err == nil {
		detail = "PEM, " + certDetail(c)
	}
	s.addCert(Object{Offset: off, Length: n, Kind: X509, Detail: detail})
}

func (s *scanner) addCert(o Object) {
	if s.certs >= maxCerts {
		s.res.Capped = true
		return
	}
	s.certs++
	s.add(o)
}

// certDetail is a certificate's subject, issuer and expiry on one line.
func certDetail(c *x509.Certificate) string {
	name := func(cn string, org []string, full string) string {
		switch {
		case cn != "":
			return cn
		case len(org) > 0:
			return org[0]
		}
		return full
	}
	subj := name(c.Subject.CommonName, c.Subject.Organization, c.Subject.String())
	iss := name(c.Issuer.CommonName, c.Issuer.Organization, c.Issuer.String())
	out := oneLine(subj)
	if bytes.Equal(c.RawSubject, c.RawIssuer) {
		out += " (self-signed)"
	} else {
		out += " ← " + oneLine(iss)
	}
	return out + ", to " + evidence.StampTime(c.NotAfter)
}

func oneLine(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return '·'
		}
		return r
	}, s)
	if r := []rune(s); len(r) > 64 {
		s = string(r[:64]) + "…"
	}
	return s
}
