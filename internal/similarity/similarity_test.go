package similarity_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"math/bits"
	"strings"
	"testing"

	"staticbench/internal/buffer"
	"staticbench/internal/parsers"
	"staticbench/internal/parsers/obj"
	"staticbench/internal/similarity"
	"staticbench/testdata/gen"
)

// feats runs Features over data as the adapter does.
func feats(t testing.TB, data []byte, o similarity.Options) map[string][]obj.Feature {
	t.Helper()
	f, _ := parsers.Parse(data)
	res, err := similarity.Features(context.Background(), data, f, o)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string][]obj.Feature{}
	for _, ft := range res.Features {
		for _, s := range ft.Spans {
			if s.Offset < 0 || s.Length <= 0 || s.End() > int64(len(data)) {
				t.Errorf("%s: span %+v outside the %d-byte buffer", ft.Path, s, len(data))
			}
		}
		out[ft.Path] = append(out[ft.Path], ft)
	}
	return out
}

func one(t testing.TB, m map[string][]obj.Feature, path string) obj.Feature {
	t.Helper()
	if len(m[path]) != 1 {
		t.Fatalf("%s: %d values, want 1 (have %v)", path, len(m[path]), keys(m))
	}
	return m[path][0]
}

func keys(m map[string][]obj.Feature) []string {
	var ks []string
	for k := range m {
		ks = append(ks, k)
	}
	return ks
}

// Each section gets the sha256 of its bytes in the file and their TLSH,
// located at those bytes, on all three object formats and on each slice
// of a fat binary.
func TestSectionHashes(t *testing.T) {
	blob := gen.Variants(4096, 1, 3)[0]
	for _, c := range []struct {
		name, mod, sec string
		data           []byte
	}{
		{"pe", "sb.pe", ".sbdata", gen.PE(gen.PE64, gen.Section(".sbdata", blob))},
		{"elf", "sb.elf", ".sbdata", gen.ELF(gen.ELF64, gen.Section(".sbdata", blob))},
		{"macho", "sb.macho", "__sbdata", gen.MachO(gen.X86_64, gen.Section(".sbdata", blob))},
		{"fat", "sb.macho", "__sbdata", gen.Fat(gen.MachO(gen.X86_64, gen.Section(".sbdata", blob)), gen.MachO(gen.ARM64, gen.Section(".sbdata", blob)))},
	} {
		t.Run(c.name, func(t *testing.T) {
			m := feats(t, c.data, similarity.Options{})
			at := bytes.Index(c.data, blob)
			var sha, tl *obj.Feature
			for i, ft := range m[c.mod+".sections.sha256"] {
				if len(ft.Spans) == 1 && ft.Spans[0].Offset == int64(at) {
					sha = &m[c.mod+".sections.sha256"][i]
				}
			}
			for i, ft := range m[c.mod+".sections.tlsh"] {
				if len(ft.Spans) == 1 && ft.Spans[0].Offset == int64(at) {
					tl = &m[c.mod+".sections.tlsh"][i]
				}
			}
			if sha == nil || tl == nil {
				t.Fatalf("no section hash at %#x: %v", at, m)
			}
			n := sha.Spans[0].Length
			want := sha256.Sum256(c.data[at : int64(at)+n])
			if sha.Value != hex.EncodeToString(want[:]) {
				t.Errorf("sha256 %s, want %x", sha.Value, want)
			}
			if !strings.Contains(sha.Spans[0].Label, c.sec) {
				t.Errorf("label %q does not name %s", sha.Spans[0].Label, c.sec)
			}
			d, err := buffer.ComputeDigests(context.Background(), c.data[at:int64(at)+n], false)
			if err != nil || d.TLSH == "" || tl.Value != d.TLSH {
				t.Errorf("tlsh %s, the digests job says %s (%v)", tl.Value, d.TLSH, err)
			}
			if _, ok := buffer.ParseTLSH(tl.Value); !ok {
				t.Errorf("section TLSH %q is not a digest the index reads", tl.Value)
			}
		})
	}
	// The same section in two builds is one value; a zero-filled one has
	// a sha256 and no TLSH.
	a := feats(t, gen.PE(gen.PE64, gen.Section(".sbdata", blob), gen.Section(".other", gen.Random(900, 1))), similarity.Options{})
	b := feats(t, gen.PE(gen.PE32, gen.Section(".pad", make([]byte, 512)), gen.Section(".sbdata", blob)), similarity.Options{})
	shared := 0
	for _, x := range a["sb.pe.sections.tlsh"] {
		for _, y := range b["sb.pe.sections.tlsh"] {
			if x.Value == y.Value {
				shared++
			}
		}
	}
	if shared != 1 {
		t.Errorf("two builds with one section in common share %d section TLSH values", shared)
	}
	// .text here is 256 bytes of filler and .pad is zeros: neither has
	// enough variety for a TLSH, and both have a sha256.
	if len(b["sb.pe.sections.sha256"]) != 3 || len(b["sb.pe.sections.tlsh"]) != 1 {
		t.Errorf("uniform sections: %d sha256, %d tlsh; want 3 and 1", len(b["sb.pe.sections.sha256"]), len(b["sb.pe.sections.tlsh"]))
	}
}

func TestSectionCap(t *testing.T) {
	var opts []gen.Option
	for i := range similarity.MaxSections + 5 {
		opts = append(opts, gen.Section(fmt.Sprintf(".s%d", i), gen.Random(64, uint64(i))))
	}
	data := gen.ELF(append([]gen.Option{gen.ELF64}, opts...)...)
	f, _ := parsers.Parse(data)
	res, err := similarity.Features(context.Background(), data, f, similarity.Options{})
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, ft := range res.Features {
		if ft.Path == "sb.elf.sections.sha256" {
			n++
		}
	}
	if n != similarity.MaxSections || len(res.Capped) != 1 || res.Capped[0] != "sb.elf.sections" {
		t.Errorf("%d section hashes, capped %v", n, res.Capped)
	}
}

// The authentihash of a signed file, of the same file signed by someone
// else and of a copy with its signature stripped are one value; a
// changed byte of the image is another. Checked out of the repository
// against the digest inside six real Authenticode signatures;
// here against a straight reading of the definition.
func TestAuthentihash(t *testing.T) {
	plain := gen.PE(gen.PE64, gen.Section(".rdata", gen.Random(1000, 4)), gen.Imports("kernel32.dll", "Sleep"))
	signed := gen.Sign(plain, gen.Random(700, 1), 0x1234)
	resigned := gen.Sign(plain, gen.Random(1900, 2), 0x9999)
	stripped := gen.Unsign(signed)
	ah := func(b []byte) obj.Feature { return one(t, feats(t, b, similarity.Options{}), "sb.pe.authentihash") }
	want := ah(signed)
	// By the definition: everything but the checksum, the security
	// directory entry and the certificate table.
	le := binary.LittleEndian
	opt := int(le.Uint32(signed[0x3c:])) + 24
	dir := opt + 112 + 8*4
	certAt := int(le.Uint32(signed[dir:]))
	h := sha256.New()
	h.Write(signed[:opt+64])
	h.Write(signed[opt+68 : dir])
	h.Write(signed[dir+8 : certAt])
	if got := hex.EncodeToString(h.Sum(nil)); want.Value != got {
		t.Errorf("authentihash %s, the definition gives %s", want.Value, got)
	}
	if len(want.Spans) != 1 || want.Spans[0].Offset != int64(certAt) || want.Spans[0].End() != int64(len(signed)) {
		t.Errorf("span %+v, want the certificate table at %#x", want.Spans, certAt)
	}
	for name, b := range map[string][]byte{"re-signed": resigned, "stripped": stripped, "never signed": plain} {
		if got := ah(b); got.Value != want.Value {
			t.Errorf("%s: %s, the signed file has %s", name, got.Value, want.Value)
		}
	}
	if len(ah(plain).Spans) != 0 {
		t.Error("an unsigned file's authentihash has a span")
	}
	changed := bytes.Clone(signed)
	changed[len(plain)-600] ^= 1
	if ah(changed).Value == want.Value {
		t.Error("a changed image byte kept the authentihash")
	}
	sum := sha256.Sum256(signed)
	if want.Value == hex.EncodeToString(sum[:]) {
		t.Error("the authentihash is the file's sha256")
	}
	// A security directory that points outside the file is ignored.
	bad := bytes.Clone(signed)
	le.PutUint32(bad[dir:], uint32(len(bad)+8))
	ah(bad)
	if m := feats(t, gen.ELF(gen.ELF64), similarity.Options{}); len(m["sb.pe.authentihash"]) != 0 {
		t.Error("an ELF has an authentihash")
	}
}

// One picture stored as a 32-bit DIB, a 24-bit DIB with a mask and a
// PNG, at 32, 48 and 256 pixels, hashes to nearly one value; another
// picture is far from it. (An 8-bit palette version of a picture is not
// promised to be near: 216 colours change which neighbour is brighter.)
func TestIconDHash(t *testing.T) {
	hash := func(raw []byte) uint64 {
		t.Helper()
		g, err := similarity.DecodeIcon(raw)
		if err != nil {
			t.Fatal(err)
		}
		return similarity.DHash(g)
	}
	ref := hash(gen.IconPNG(gen.IconImage(256, 7)))
	for name, raw := range map[string][]byte{
		"dib32/32":  gen.IconDIB(gen.IconImage(32, 7), 32),
		"dib32/48":  gen.IconDIB(gen.IconImage(48, 7), 32),
		"dib24/48":  gen.IconDIB(gen.IconImage(48, 7), 24),
		"dib32/256": gen.IconDIB(gen.IconImage(256, 7), 32),
		"png/48":    gen.IconPNG(gen.IconImage(48, 7)),
	} {
		if d := bits.OnesCount64(hash(raw) ^ ref); d > 8 {
			t.Errorf("%s: %d bits from the 256-pixel PNG of the same picture", name, d)
		}
	}
	// Each DIB depth decodes to the pixels it stores: a picture of
	// palette colours with no partial alpha is the same grey image as a
	// 32-bit DIB, a 24-bit DIB, an 8-bit DIB and a PNG.
	img := gen.IconImage(48, 7)
	for i := 0; i < len(img.Pix); i += 4 {
		for c := range 3 {
			img.Pix[i+c] = uint8((int(img.Pix[i+c]) + 25) / 51 * 51)
		}
		if img.Pix[i+3] < 128 {
			img.Pix[i], img.Pix[i+1], img.Pix[i+2], img.Pix[i+3] = 0, 0, 0, 0
		} else {
			img.Pix[i+3] = 255
		}
	}
	want, _ := similarity.DecodeIcon(gen.IconPNG(img))
	for _, bpp := range []int{8, 24, 32} {
		got, err := similarity.DecodeIcon(gen.IconDIB(img, bpp))
		if err != nil || got.W != want.W || got.H != want.H || !bytes.Equal(got.Pix, want.Pix) {
			t.Errorf("the %d-bit DIB and the PNG of one image decode differently (%v)", bpp, err)
		}
	}
	for seed := uint64(8); seed < 14; seed++ {
		if d := bits.OnesCount64(hash(gen.IconPNG(gen.IconImage(256, seed))) ^ ref); d < 10 {
			t.Errorf("picture %d is %d bits from picture 7", seed, d)
		}
	}

	// In a PE: the largest image of the first group, located at it.
	data := gen.IconPE(7)
	ft := one(t, feats(t, data, similarity.Options{}), "sb.pe.icon.dhash")
	if ft.Value != fmt.Sprintf("%016x", ref) {
		t.Errorf("PE icon dhash %s, the 256-pixel image's is %016x", ft.Value, ref)
	}
	png256 := gen.IconPNG(gen.IconImage(256, 7))
	if at := bytes.Index(data, png256); len(ft.Spans) != 1 || ft.Spans[0].Offset != int64(at) || ft.Spans[0].Length != int64(len(png256)) {
		t.Errorf("span %+v, want the PNG at %#x", ft.Spans, at)
	}
	// The same icon on a different program is the same value.
	other := gen.IconPE(7, gen.Section(".rdata", gen.Random(3000, 9)), gen.Imports("user32.dll", "MessageBoxW"))
	if got := one(t, feats(t, other, similarity.Options{}), "sb.pe.icon.dhash"); got.Value != ft.Value {
		t.Errorf("same icon, other file: %s and %s", got.Value, ft.Value)
	}
	// A group whose best image is unreadable falls back to the next.
	small := gen.IconDIB(gen.IconImage(32, 7), 32)
	fb := gen.PE(gen.PE64, gen.Icons(1, 1, gen.IconImageSpec{Size: 32, BPP: 32, Data: small}, gen.IconImageSpec{Size: 256, BPP: 32, Data: []byte("not an image")}))
	if got := one(t, feats(t, fb, similarity.Options{}), "sb.pe.icon.dhash"); bits.OnesCount64(mustHex(t, got.Value)^ref) > 8 {
		t.Errorf("fallback icon dhash %s is far from %016x", got.Value, ref)
	}
	if m := feats(t, gen.PE(gen.PE64, gen.Resource(3, 1, 1033, small)), similarity.Options{}); len(m["sb.pe.icon.dhash"]) != 0 {
		t.Error("an icon image with no group has a dhash")
	}
}

func mustHex(t testing.TB, s string) uint64 {
	t.Helper()
	var v uint64
	if _, err := fmt.Sscanf(s, "%016x", &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func TestDecodeIconRefuses(t *testing.T) {
	huge := gen.IconDIB(gen.IconImage(16, 1), 32)
	binary.LittleEndian.PutUint32(huge[4:], 40000)
	for name, raw := range map[string][]byte{
		"empty":      nil,
		"short":      {40, 0, 0, 0},
		"huge":       huge,
		"truncated":  gen.IconDIB(gen.IconImage(32, 1), 32)[:200],
		"compressed": func() []byte { b := gen.IconDIB(gen.IconImage(16, 1), 8); b[16] = 1; return b }(),
		"bad png":    append([]byte("\x89PNG\r\n\x1a\n"), make([]byte, 40)...),
	} {
		if _, err := similarity.DecodeIcon(raw); err == nil {
			t.Errorf("%s: decoded", name)
		}
	}
}

// The telfhash values are telfhash 0.9.8's for these files (run on the
// generated fixtures; the same list of symbols gives the same hash on
// any class, byte order and machine).
func TestTelfhash(t *testing.T) {
	const want = "t13da0110200ba882c8efb002ca8280a8200038a2b8ac228000f00aa00a03b002008aabb"
	syms := gen.Symbols("connect", "socket", "send", "recv", "fork", "execve", "getpid", "kill", "sleep", "printf",
		"main", "_init", "strcpy", "memcpy", "open64", "Bind", "gethostbyname")
	for name, data := range map[string][]byte{
		"elf64":       gen.ELF(gen.ELF64, syms),
		"elf32":       gen.ELF(gen.ELF32, syms),
		"ppc64 (be)":  gen.ELF(gen.ELF64, gen.PPC64, syms),
		"other bytes": gen.ELF(gen.ELF64, syms, gen.Section(".rodata", gen.Random(500, 3)), gen.Overlay(64)),
	} {
		ft := one(t, feats(t, data, similarity.Options{}), "sb.elf.telfhash")
		if ft.Value != want {
			t.Errorf("%s: telfhash %s, want %s", name, ft.Value, want)
		}
		if len(ft.Spans) != 1 || ft.Spans[0].Label != ".symtab" {
			t.Errorf("%s: span %+v, want the symbol table", name, ft.Spans)
		}
	}
	// One more imported function moves the hash a little, not far.
	near := one(t, feats(t, gen.ELF(gen.ELF64, syms, gen.Symbols("waitpid")), similarity.Options{}), "sb.elf.telfhash")
	a, ok1 := buffer.ParseTLSH(strings.ToUpper(want))
	b, ok2 := buffer.ParseTLSH(strings.ToUpper(near.Value))
	if !ok1 || !ok2 {
		t.Fatalf("telfhash values do not parse as TLSH: %q %q", want, near.Value)
	}
	if d := a.Diff(b); d == 0 || d > 60 {
		t.Errorf("one more symbol: distance %d", d)
	}
	// Too few symbols to hash, and no symbol table at all.
	for name, data := range map[string][]byte{"few": gen.ELF(gen.ELF64, gen.Symbols("connect", "send")), "none": gen.ELF(gen.ELF64)} {
		if m := feats(t, data, similarity.Options{}); len(m["sb.elf.telfhash"]) != 0 {
			t.Errorf("%s: has a telfhash", name)
		}
	}
}

// The MVID and the typelib GUID, each located at its bytes. YARA-X's
// dotnet module reads the same two values from these fixtures
// (adapters.TestSimilarityFeatures checks the typelib through it).
func TestDotNet(t *testing.T) {
	mvid := [16]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}
	for _, spec := range []gen.DotNetSpec{
		{MVID: mvid, Typelib: "3F2504E0-4F89-11D3-9A0C-0305E82C3301"},
		{MVID: mvid, Typelib: "aabbccdd-4f89-11d3-9a0c-0305e82c3301", WideHeaps: true, Padding: 5},
		{MVID: mvid},
	} {
		data, info := gen.DotNet(spec)
		m := feats(t, data, similarity.Options{})
		mv := one(t, m, "sb.dotnet.mvid")
		if mv.Value != "04030201-0605-0807-090a-0b0c0d0e0f10" {
			t.Errorf("mvid %s", mv.Value)
		}
		if len(mv.Spans) != 1 || mv.Spans[0].Offset != info.MVIDOffset || mv.Spans[0].Length != 16 ||
			!bytes.Equal(data[info.MVIDOffset:info.MVIDOffset+16], mvid[:]) {
			t.Errorf("mvid span %+v, want 16 bytes at %#x", mv.Spans, info.MVIDOffset)
		}
		if spec.Typelib == "" {
			if len(m["sb.dotnet.typelib"]) != 0 {
				t.Error("typelib without a GuidAttribute")
			}
			continue
		}
		tl := one(t, m, "sb.dotnet.typelib")
		if tl.Value != spec.Typelib || tl.Mirror != "dotnet.typelib" {
			t.Errorf("typelib %q (mirror %q), want %q", tl.Value, tl.Mirror, spec.Typelib)
		}
		if len(tl.Spans) != 1 || tl.Spans[0].Offset != info.TypelibOffset ||
			string(data[tl.Spans[0].Offset:tl.Spans[0].End()]) != spec.Typelib {
			t.Errorf("typelib span %+v, want the text at %#x", tl.Spans, info.TypelibOffset)
		}
	}
	if m := feats(t, gen.PE(gen.PE32), similarity.Options{}); len(m["sb.dotnet.mvid"]) != 0 {
		t.Error("a native PE has an MVID")
	}
	// Metadata cut short or pointing past the file states nothing and
	// does not panic.
	data, info := gen.DotNet(gen.DotNetSpec{MVID: mvid, Typelib: "3F2504E0-4F89-11D3-9A0C-0305E82C3301"})
	for cut := info.MVIDOffset - 400; cut < int64(len(data)); cut += 7 {
		feats(t, data[:cut], similarity.Options{})
	}
}

// The build IDs are what `go tool buildid` prints for binaries the Go
// linker wrote (checked on five real ones); the
// fixtures carry the same two encodings.
func TestGoBuildID(t *testing.T) {
	const id = "1eEkeeWzpDIeKmqcZhjT/2IWvd-GzL6mr2PxxZe-8/evkcZjeByGoclymO_jDg/aYebXIln2VnvexD1_Wsn"
	text := append(gen.GoBuildIDText(id), gen.Code(256, 1)...)
	for name, data := range map[string][]byte{
		"pe":         gen.PE(gen.PE64, gen.Section(".text", text)),
		"macho":      gen.MachO(gen.ARM64, gen.Section(".text", text)),
		"elf note":   gen.ELF(gen.ELF64, gen.Section(".note.go.buildid", gen.GoBuildIDNote(id, binary.LittleEndian))),
		"elf be":     gen.ELF(gen.ELF64, gen.PPC64, gen.Section(".note.go.buildid", gen.GoBuildIDNote(id, binary.BigEndian))),
		"with icons": gen.IconPE(3, gen.Section(".text", text)),
	} {
		ft := one(t, feats(t, data, similarity.Options{}), "sb.go.build_id")
		if ft.Value != id {
			t.Errorf("%s: build ID %q", name, ft.Value)
		}
		if len(ft.Spans) != 1 || string(data[ft.Spans[0].Offset:ft.Spans[0].End()]) != id {
			t.Errorf("%s: span %+v is not the ID's text", name, ft.Spans)
		}
	}
	for name, data := range map[string][]byte{
		"none":         gen.PE(gen.PE64),
		"unterminated": gen.PE(gen.PE64, gen.Section(".text", append([]byte("\xff Go build ID: \"abc"), gen.Code(600, 1)...))),
		"empty":        gen.PE(gen.PE64, gen.Section(".text", gen.GoBuildIDText(""))),
		"binary":       gen.PE(gen.PE64, gen.Section(".text", gen.GoBuildIDText("ab\x01cd"))),
		"wrong note":   gen.ELF(gen.ELF64, gen.Section(".note", gen.GoBuildIDNote(id, binary.LittleEndian)[:12])),
	} {
		if m := feats(t, data, similarity.Options{}); len(m["sb.go.build_id"]) != 0 {
			t.Errorf("%s: build ID %q", name, m["sb.go.build_id"][0].Value)
		}
	}
	if _, _, ok := similarity.GoBuildID(nil); ok {
		t.Error("an empty buffer has a build ID")
	}
}

// The ssdeep values are ppdeep's (a Python implementation of the same
// algorithm) for these generated buffers, and matched it on seven real
// binaries of 56 KB to 21 MB. Against libfuzzy itself: to confirm at the
// gate.
func TestSSDeep(t *testing.T) {
	vs := gen.Variants(6000, 3, 5)
	for name, c := range map[string]struct {
		data []byte
		want string
	}{
		"empty":    {nil, "3::"},
		"tiny":     {[]byte("hello world"), "3:iKFSMPn:rJPn"},
		"variant0": {vs[0], "96:xXEO9WC+Irt3M8M2b9IgI1PKVdJV1pjuBE1qwQLSfv/vIZF879iY:ZEO5+Irt3M8TGVQJbpjD1q5Lkv/q87R"},
		"variant1": {vs[1], "96:xXEO9WC+Irt3M8M299IgI1PKVdJV1pjuBE1qwQLSfv/vIZF879iY:ZEO5+Irt3M8lGVQJbpjD1q5Lkv/a87R"},
		"variant2": {vs[2], "96:xXEO9WC+Irt3M8M2b9IgI1PKVz1dV1pjuBErqwQLSfv/vyvZF879iY:ZEO5+Irt3M8TGVO1dbpjDrq5Lkv/S87R"},
		"elf64": {gen.ELF(gen.ELF64, gen.Symbols("connect", "socket", "send", "recv", "fork", "execve", "getpid", "kill", "sleep", "printf",
			"main", "_init", "strcpy", "memcpy", "open64", "Bind", "gethostbyname")), "12:Bvw/2mxMZb+Nb4k8nHAr5KnoRR+IOQLchcGR:GaoqHk5uoRQ0ch"},
	} {
		if got := similarity.SSDeep(c.data); got != c.want {
			t.Errorf("%s: %s, want %s", name, got, c.want)
		}
	}
	// Off unless asked for, and a document gets it too.
	pe := gen.PE(gen.PE64)
	if m := feats(t, pe, similarity.Options{}); len(m["sb.file.ssdeep"]) != 0 {
		t.Error("ssdeep is on by default")
	}
	if ft := one(t, feats(t, pe, similarity.Options{SSDeep: true}), "sb.file.ssdeep"); ft.Value != similarity.SSDeep(pe) {
		t.Errorf("sb.file.ssdeep %s", ft.Value)
	}
	res, err := similarity.Features(context.Background(), gen.PDF(), nil, similarity.Options{SSDeep: true})
	if err != nil || len(res.Features) != 1 || res.Features[0].Path != "sb.file.ssdeep" {
		t.Errorf("a document: %v %v", res.Features, err)
	}
}

// The TLSH values are py-tlsh 4.5.0's for the same buffers.
func TestTLSHKnownAnswers(t *testing.T) {
	vs := gen.Variants(6000, 3, 5)
	for i, want := range []string{
		"T17DC18EE39D8C44AEC4472E07E3087463F46B9AF3404181CC658BCE0A2BAD0AAFD6B45C",
		"T179C17DE39D4C44AED00B2E47E3087463F4679AF3404181CC658BCA0A2BA90AAFD6F45C",
		"T18BC17DE39D4C84AED4472E07E3087427F46B9AF3405181CC648BDE1A2FA909AFE6B55C",
	} {
		if got := similarity.TLSH(vs[i]); got != want {
			t.Errorf("variant %d: %s, want %s", i, got, want)
		}
	}
	if similarity.TLSH(make([]byte, 4096)) != "" || similarity.TLSH([]byte("short")) != "" {
		t.Error("a digest for input TLSH cannot rank")
	}
}

func TestCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	data := gen.PE(gen.PE64)
	f, _ := parsers.Parse(data)
	if _, err := similarity.Features(ctx, data, f, similarity.Options{}); err == nil {
		t.Error("a cancelled context returned features")
	}
}
