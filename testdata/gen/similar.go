package gen

import (
	"bytes"
	"encoding/binary"
	"image"
	"image/color"
	"image/png"
	"math/rand/v2"
	"unicode/utf16"
)

// Fixtures for the similarity hashes: icons, a
// certificate table, .NET metadata, Go build IDs and sets of related
// files. Like everything here they are inert bytes for the parsers.

// IconImage is a deterministic size x size picture for an icon: six
// blocks and discs of seeded place, size and colour on a seeded
// background, opaque inside a rounded outline and transparent outside
// it. The shapes are placed in units of the picture, so two sizes of one
// seed are two renderings of one picture.
func IconImage(size int, seed uint64) *image.NRGBA {
	r := rand.New(rand.NewPCG(seed, seed+7))
	type shape struct {
		x, y, w, h float64
		disc       bool
		c          color.NRGBA
	}
	col := func() color.NRGBA {
		v := uint8(r.IntN(256))
		return color.NRGBA{R: v, G: uint8((int(v) + r.IntN(80)) % 256), B: uint8(r.IntN(256)), A: 255}
	}
	bg := col()
	shapes := make([]shape, 6)
	for i := range shapes {
		shapes[i] = shape{x: r.Float64(), y: r.Float64(), w: 0.15 + 0.35*r.Float64(), h: 0.15 + 0.35*r.Float64(), disc: r.IntN(2) == 0, c: col()}
	}
	// Each pixel is the mean of ss x ss samples, as an icon drawn large
	// and scaled down is: the small sizes are the big one, smoothed.
	ss := max(256/size, 1)
	gx, gy := r.Float64()-0.5, r.Float64()-0.5 // a slope across the background
	at := func(fx, fy float64) (c color.NRGBA) {
		// Outside the rounded outline: transparent.
		if ex, ey := 2*fx-1, 2*fy-1; ex*ex*ex*ex+ey*ey*ey*ey > 0.92 {
			return color.NRGBA{}
		}
		c = bg
		k := 1 + 0.5*(gx*(fx-0.5)+gy*(fy-0.5))
		c.R, c.G, c.B = uint8(min(float64(c.R)*k, 255)), uint8(min(float64(c.G)*k, 255)), uint8(min(float64(c.B)*k, 255))
		for _, s := range shapes {
			dx, dy := (fx-s.x)/s.w, (fy-s.y)/s.h
			if s.disc && dx*dx+dy*dy < 1 || !s.disc && dx > -1 && dx < 1 && dy > -1 && dy < 1 {
				c = s.c
			}
		}
		return c
	}
	img := image.NewNRGBA(image.Rect(0, 0, size, size))
	n := float64(size * ss)
	for y := range size {
		for x := range size {
			var sr, sg, sb, sa int
			for j := range ss {
				for i := range ss {
					c := at((float64(x*ss+i)+0.5)/n, (float64(y*ss+j)+0.5)/n)
					sr, sg, sb, sa = sr+int(c.R)*int(c.A), sg+int(c.G)*int(c.A), sb+int(c.B)*int(c.A), sa+int(c.A)
				}
			}
			if sa == 0 {
				continue
			}
			img.SetNRGBA(x, y, color.NRGBA{R: uint8(sr / sa), G: uint8(sg / sa), B: uint8(sb / sa), A: uint8(sa / (ss * ss))})
		}
	}
	return img
}

// IconPNG is img as an RT_ICON resource holding a PNG (how 256-pixel
// icons are stored).
func IconPNG(img *image.NRGBA) []byte {
	var b bytes.Buffer
	if err := png.Encode(&b, img); err != nil {
		panic(err)
	}
	return b.Bytes()
}

// IconDIB is img as an RT_ICON resource holding a DIB: a
// BITMAPINFOHEADER of twice the height, the pixels bottom-up and the AND
// mask. bpp is 32 (alpha in the pixels), 24 (transparency in the mask)
// or 8 (a 6x6x6 colour cube palette, transparency in the mask).
func IconDIB(img *image.NRGBA, bpp int) []byte {
	w, h := img.Bounds().Dx(), img.Bounds().Dy()
	le := binary.LittleEndian
	hdr := make([]byte, 40)
	le.PutUint32(hdr, 40)
	le.PutUint32(hdr[4:], uint32(w))
	le.PutUint32(hdr[8:], uint32(2*h))
	le.PutUint16(hdr[12:], 1)
	le.PutUint16(hdr[14:], uint16(bpp))
	out := hdr
	if bpp == 8 {
		pal := make([]byte, 4*256)
		for i := range 216 {
			pal[4*i], pal[4*i+1], pal[4*i+2] = byte(i%6*51), byte(i/6%6*51), byte(i/36*51) // B, G, R
		}
		out = append(out, pal...)
	}
	stride := (w*bpp + 31) / 32 * 4
	xor := make([]byte, stride*h)
	mstride := (w + 31) / 32 * 4
	mask := make([]byte, mstride*h)
	for y := range h {
		row := xor[(h-1-y)*stride:]
		for x := range w {
			c := img.NRGBAAt(x, y)
			switch bpp {
			case 32:
				row[4*x], row[4*x+1], row[4*x+2], row[4*x+3] = c.B, c.G, c.R, c.A
			case 24:
				row[3*x], row[3*x+1], row[3*x+2] = c.B, c.G, c.R
			default:
				q := func(v uint8) int { return (int(v) + 25) / 51 }
				row[x] = byte(q(c.B) + 6*q(c.G) + 36*q(c.R))
			}
			if c.A < 128 {
				mask[(h-1-y)*mstride+x/8] |= 0x80 >> (x % 8)
			}
		}
	}
	return append(append(out, xor...), mask...)
}

// IconImageSpec is one image of an icon group.
type IconImageSpec struct {
	Size int // pixels a side (256 is written as 0 in the directory)
	BPP  int
	Data []byte // the RT_ICON resource
}

// Icons adds an icon group to a PE: an RT_GROUP_ICON resource with ID
// group and one RT_ICON resource for each image, with IDs from firstID.
func Icons(group, firstID uint16, images ...IconImageSpec) Option {
	le := binary.LittleEndian
	dir := make([]byte, 6, 6+14*len(images))
	le.PutUint16(dir[2:], 1)
	le.PutUint16(dir[4:], uint16(len(images)))
	opts := make([]Option, 0, len(images)+1)
	for i, im := range images {
		e := make([]byte, 14)
		e[0], e[1] = byte(im.Size), byte(im.Size) // 256 wraps to 0, as the format has it
		le.PutUint16(e[4:], 1)
		le.PutUint16(e[6:], uint16(im.BPP))
		le.PutUint32(e[8:], uint32(len(im.Data)))
		le.PutUint16(e[12:], firstID+uint16(i))
		dir = append(dir, e...)
		opts = append(opts, Resource(3, firstID+uint16(i), 1033, im.Data))
	}
	opts = append(opts, Resource(14, group, 1033, dir))
	return optFunc(func(s *spec) {
		for _, o := range opts {
			o.apply(s)
		}
	})
}

// IconPE is a PE whose icon is IconImage(_, seed): a 32-pixel 32-bit DIB
// and a 256-pixel PNG, as a linker lays out an .ico.
func IconPE(seed uint64, opts ...Option) []byte {
	small, big := IconImage(32, seed), IconImage(256, seed)
	return PE(append([]Option{PE64, Icons(1, 1,
		IconImageSpec{Size: 32, BPP: 32, Data: IconDIB(small, 32)},
		IconImageSpec{Size: 256, BPP: 32, Data: IconPNG(big)})}, opts...)...)
}

// peDirAt is the file offset of data directory i in a PE() image.
func peDirAt(pe []byte, i int) int {
	lfanew := int(binary.LittleEndian.Uint32(pe[0x3c:]))
	opt := lfanew + 24
	fixed := 96
	if binary.LittleEndian.Uint16(pe[opt:]) == 0x20b {
		fixed = 112
	}
	return opt + fixed + 8*i
}

// Sign appends a certificate table to a PE() image and points the
// security directory at it, as signing does: the file is padded to eight
// bytes, then a WIN_CERTIFICATE header (revision 2.0, PKCS#7) and cert
// follow. cert is not a signature, only bytes where one would be, and
// the CheckSum field is set from seed: both are things signing changes
// and the authentihash leaves out.
func Sign(pe []byte, cert []byte, seed uint32) []byte {
	out := bytes.Clone(pe)
	for len(out)%8 != 0 {
		out = append(out, 0)
	}
	le := binary.LittleEndian
	n := 8 + len(cert)
	tab := make([]byte, (n+7)&^7)
	le.PutUint32(tab, uint32(n))
	le.PutUint16(tab[4:], 0x0200)
	le.PutUint16(tab[6:], 2)
	copy(tab[8:], cert)
	at := peDirAt(out, 4)
	le.PutUint32(out[at:], uint32(len(out)))
	le.PutUint32(out[at+4:], uint32(len(tab)))
	le.PutUint32(out[int(le.Uint32(out[0x3c:]))+24+64:], seed) // CheckSum
	return append(out, tab...)
}

// Unsign removes what Sign added except the padding, as a tool that
// strips a signature does: the table is cut off and the directory entry
// and the checksum are zeroed.
func Unsign(pe []byte) []byte {
	le := binary.LittleEndian
	at := peDirAt(pe, 4)
	off := int(le.Uint32(pe[at:]))
	if off == 0 || off > len(pe) {
		return bytes.Clone(pe)
	}
	out := bytes.Clone(pe[:off])
	le.PutUint32(out[at:], 0)
	le.PutUint32(out[at+4:], 0)
	le.PutUint32(out[int(le.Uint32(out[0x3c:]))+24+64:], 0)
	return out
}

// DotNetSpec describes a generated .NET module.
type DotNetSpec struct {
	Name    string
	MVID    [16]byte
	Typelib string // the assembly's GuidAttribute value; "" for none
	// WideHeaps writes four-byte heap indexes (HeapSizes 7), as a large
	// assembly has.
	WideHeaps bool
	// Padding adds this many unrelated TypeRef rows before the
	// GuidAttribute one, so its row is not the first.
	Padding int
	// UserStrings are written to a #US heap (UTF-16LE, each with its
	// length and flag byte), as ldstr literals are; none: no #US stream.
	UserStrings []string
	// PublicKeyToken is the mscorlib AssemblyRef's PublicKeyOrToken blob;
	// nil: none.
	PublicKeyToken []byte
}

// DotNetInfo says where DotNet put things.
type DotNetInfo struct {
	MVIDOffset    int64 // the sixteen bytes in the #GUID heap
	TypelibOffset int64 // the GUID's text in the #Blob heap; 0 without one
}

// DotNet builds a PE with a CLI header and metadata in a .cormeta
// section: the Module, TypeRef, MemberRef, CustomAttribute and Assembly
// tables and the #Strings, #GUID and #Blob heaps. The assembly carries
// [assembly: Guid("…")] when spec.Typelib is set, as a C# project's
// AssemblyInfo does. There is no IL and no entry point into it.
func DotNet(spec DotNetSpec, opts ...Option) ([]byte, DotNetInfo) {
	le := binary.LittleEndian
	wide := spec.WideHeaps
	iw := 2
	if wide {
		iw = 4
	}
	put := func(b *bytes.Buffer, v uint32, w int) {
		if w == 2 {
			_ = binary.Write(b, le, uint16(v))
		} else {
			_ = binary.Write(b, le, v)
		}
	}
	// #Strings.
	strs := []byte{0}
	str := func(s string) uint32 {
		at := uint32(len(strs))
		strs = append(append(strs, s...), 0)
		return at
	}
	name := spec.Name
	if name == "" {
		name = "sbgen.dll"
	}
	sName := str(name)
	sAsm := str("sbgen")
	sGuidAttr := str("GuidAttribute")
	sInterop := str("System.Runtime.InteropServices")
	sCtor := str(".ctor")
	sPad, sPadNS := str("SbPadding"), str("Sb.Gen")
	sMscorlib := str("mscorlib")
	for len(strs)%4 != 0 {
		strs = append(strs, 0)
	}
	// #Blob: the constructor's signature and the attribute's value.
	blob := []byte{0}
	sig := uint32(len(blob))
	blob = append(blob, 4, 0x20, 1, 0x01, 0x0e) // HASTHIS, one parameter, void, string
	val := uint32(len(blob))
	typelibAt := 0
	if spec.Typelib != "" {
		blob = append(blob, byte(2+1+len(spec.Typelib)+2), 1, 0, byte(len(spec.Typelib)))
		typelibAt = len(blob)
		blob = append(append(blob, spec.Typelib...), 0, 0)
	}
	var token uint32
	if len(spec.PublicKeyToken) > 0 {
		token = uint32(len(blob))
		blob = append(append(blob, byte(len(spec.PublicKeyToken))), spec.PublicKeyToken...)
	}
	for len(blob)%4 != 0 {
		blob = append(blob, 0)
	}
	guid := spec.MVID[:]

	// Tables. With these row counts every simple and coded index is two
	// bytes; only the heap indexes follow WideHeaps.
	nTypeRef, nMemberRef, nAttr := 1+spec.Padding, 1, 0
	if spec.Typelib != "" {
		nAttr = 1
	}
	var t bytes.Buffer
	heaps := byte(0)
	if wide {
		heaps = 7
	}
	t.Write([]byte{0, 0, 0, 0, 2, 0, heaps, 1})
	valid := uint64(1)<<0 | 1<<1 | 1<<10 | 1<<0x20 | 1<<0x23
	if nAttr > 0 {
		valid |= 1 << 12
	}
	_ = binary.Write(&t, le, valid)
	_ = binary.Write(&t, le, uint64(0))
	for _, n := range []int{1, nTypeRef, nMemberRef} {
		_ = binary.Write(&t, le, uint32(n))
	}
	if nAttr > 0 {
		_ = binary.Write(&t, le, uint32(nAttr))
	}
	_ = binary.Write(&t, le, uint32(1)) // Assembly
	_ = binary.Write(&t, le, uint32(1)) // AssemblyRef
	// Module: Generation, Name, Mvid, EncId, EncBaseId.
	_ = binary.Write(&t, le, uint16(0))
	put(&t, sName, iw)
	put(&t, 1, iw)
	put(&t, 0, iw)
	put(&t, 0, iw)
	// TypeRef: ResolutionScope (AssemblyRef 1: tag 2), Name, Namespace.
	for range spec.Padding {
		_ = binary.Write(&t, le, uint16(1<<2|2))
		put(&t, sPad, iw)
		put(&t, sPadNS, iw)
	}
	_ = binary.Write(&t, le, uint16(1<<2|2))
	put(&t, sGuidAttr, iw)
	put(&t, sInterop, iw)
	// MemberRef: Class (TypeRef: tag 1), Name, Signature.
	_ = binary.Write(&t, le, uint16(nTypeRef<<3|1))
	put(&t, sCtor, iw)
	put(&t, sig, iw)
	// CustomAttribute: Parent (Assembly 1: tag 14), Type (MemberRef 1:
	// tag 3), Value.
	if nAttr > 0 {
		_ = binary.Write(&t, le, uint16(1<<5|14))
		_ = binary.Write(&t, le, uint16(1<<3|3))
		put(&t, val, iw)
	}
	// Assembly: HashAlgId, four version words, Flags, PublicKey, Name,
	// Culture.
	_ = binary.Write(&t, le, uint32(0x8004))
	_ = binary.Write(&t, le, [4]uint16{1, 0, 0, 0})
	_ = binary.Write(&t, le, uint32(0))
	put(&t, 0, iw)
	put(&t, sAsm, iw)
	put(&t, 0, iw)
	// AssemblyRef: four version words, Flags, PublicKeyOrToken, Name,
	// Culture, HashValue.
	_ = binary.Write(&t, le, [4]uint16{4, 0, 0, 0})
	_ = binary.Write(&t, le, uint32(0))
	put(&t, token, iw)
	put(&t, sMscorlib, iw)
	put(&t, 0, iw)
	put(&t, 0, iw)
	for t.Len()%4 != 0 {
		t.WriteByte(0)
	}

	// The metadata root and its stream headers.
	version := "v4.0.30319\x00\x00"
	type stream struct {
		name string
		data []byte
	}
	streams := []stream{{"#~", t.Bytes()}, {"#Strings", strs}, {"#GUID", guid}, {"#Blob", blob}}
	if len(spec.UserStrings) > 0 {
		us := []byte{0}
		for _, s := range spec.UserStrings {
			var w []byte
			for _, u := range utf16.Encode([]rune(s)) {
				w = append(w, byte(u), byte(u>>8))
			}
			n := len(w) + 1 // the flag byte
			if n < 0x80 {
				us = append(us, byte(n))
			} else {
				us = append(us, byte(0x80|n>>8), byte(n))
			}
			us = append(append(us, w...), 0)
		}
		for len(us)%4 != 0 {
			us = append(us, 0)
		}
		streams = append(streams, stream{"#US", us})
	}
	hdrLen := 16 + len(version) + 4
	for _, s := range streams {
		hdrLen += 8 + (len(s.name)+4)&^3
	}
	var md bytes.Buffer
	_ = binary.Write(&md, le, uint32(0x424a5342))
	_ = binary.Write(&md, le, [2]uint16{1, 1})
	_ = binary.Write(&md, le, uint32(0))
	_ = binary.Write(&md, le, uint32(len(version)))
	md.WriteString(version)
	_ = binary.Write(&md, le, [2]uint16{0, uint16(len(streams))})
	off := hdrLen
	offs := map[string]int{}
	for _, s := range streams {
		_ = binary.Write(&md, le, [2]uint32{uint32(off), uint32(len(s.data))})
		md.WriteString(s.name)
		md.Write(make([]byte, (len(s.name)+4)&^3-len(s.name)))
		offs[s.name] = off
		off += len(s.data)
	}
	for _, s := range streams {
		md.Write(s.data)
	}

	// The CLI header (72 bytes), then the metadata; the section's RVA is
	// found by building once.
	const cliSize = 72
	body := func(rva uint32) []byte {
		cli := make([]byte, cliSize)
		le.PutUint32(cli, cliSize)
		le.PutUint16(cli[4:], 2)
		le.PutUint16(cli[6:], 5)
		le.PutUint32(cli[8:], rva+cliSize)
		le.PutUint32(cli[12:], uint32(md.Len()))
		le.PutUint32(cli[16:], 1) // ILONLY
		return append(cli, md.Bytes()...)
	}
	var lay Layout
	build := func(rva uint32) []byte {
		return PE(append([]Option{PE32, DLL, Section(".cormeta", body(rva)), Record(&lay)}, opts...)...)
	}
	build(0)
	sec, _ := lay.Section(".cormeta")
	out := build(uint32(sec.Addr))
	sec, _ = lay.Section(".cormeta")
	at := peDirAt(out, 14)
	le.PutUint32(out[at:], uint32(sec.Addr))
	le.PutUint32(out[at+4:], cliSize)
	info := DotNetInfo{MVIDOffset: sec.Offset + cliSize + int64(offs["#GUID"])}
	if typelibAt > 0 {
		info.TypelibOffset = sec.Offset + cliSize + int64(offs["#Blob"]) + int64(typelibAt)
	}
	return out, info
}

// GoBuildIDText is the build ID as the Go linker writes it at the start
// of a PE's or a Mach-O's code.
func GoBuildIDText(id string) []byte {
	return []byte("\xff Go build ID: \"" + id + "\"\n \xff")
}

// GoBuildIDNote is the build ID as an ELF note: name "Go", type 4.
func GoBuildIDNote(id string, order binary.ByteOrder) []byte {
	b := make([]byte, 12, 16+len(id)+4)
	order.PutUint32(b, 4)
	order.PutUint32(b[4:], uint32(len(id)))
	order.PutUint32(b[8:], 4)
	b = append(append(b, "Go\x00\x00"...), id...)
	for len(b)%4 != 0 {
		b = append(b, 0)
	}
	return b
}

// Variants is a set of n related buffers of about size bytes: one
// seeded text-like base (a skewed alphabet, as code and strings have)
// and copies with runs of it rewritten, more in each later copy. Their
// TLSH digests are close to the base's and drift away from it, and a
// different seed gives a set that is far from this one.
func Variants(size, n int, seed uint64) [][]byte {
	r := rand.New(rand.NewPCG(seed, seed^0xa5a5))
	fill := func(b []byte) {
		for i := range b {
			b[i] = byte(min(r.IntN(200), r.IntN(200)) + 20)
		}
	}
	base := make([]byte, size)
	fill(base)
	out := [][]byte{base}
	for i := 1; i < n; i++ {
		v := bytes.Clone(base)
		for range i * max(size/2048, 1) {
			at := r.IntN(len(v) - 16)
			fill(v[at : at+16])
		}
		out = append(out, v)
	}
	return out
}

// Mutate is a copy of base with runs 16-byte runs rewritten in the same
// text-like alphabet Variants uses, at places chosen by seed: one more
// build of the same program, further from it the more runs there are.
func Mutate(base []byte, runs int, seed uint64) []byte {
	r := rand.New(rand.NewPCG(seed, seed^0x5a5a))
	v := bytes.Clone(base)
	for range runs {
		at := r.IntN(len(v) - 16)
		for i := at; i < at+16; i++ {
			v[i] = byte(min(r.IntN(200), r.IntN(200)) + 20)
		}
	}
	return v
}
