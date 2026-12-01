package similarity_test

import (
	"bytes"
	"context"
	"testing"

	"staticbench/internal/parsers"
	"staticbench/internal/similarity"
	"staticbench/testdata/gen"
)

// FuzzFeatures: hostile bytes never panic, the input is not written to
// and every span is inside it.
func FuzzFeatures(f *testing.F) {
	for _, v := range gen.Wellformed() {
		f.Add(v.Data)
	}
	d, _ := gen.DotNet(gen.DotNetSpec{MVID: [16]byte{1}, Typelib: "3F2504E0-4F89-11D3-9A0C-0305E82C3301", Padding: 2})
	f.Add(d)
	f.Add(gen.IconPE(1))
	f.Add(gen.Sign(gen.PE(gen.PE32), gen.Random(64, 1), 7))
	f.Add(gen.ELF(gen.ELF64, gen.Symbols("connect", "socket", "send", "recv", "fork", "execve", "getpid", "kill", "sleep")))
	f.Add(gen.PE(gen.PE64, gen.Section(".text", gen.GoBuildIDText("a/b/c/d"))))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 1<<20 {
			return
		}
		orig := bytes.Clone(data)
		file, _ := parsers.Parse(data)
		res, err := similarity.Features(context.Background(), data, file, similarity.Options{SSDeep: true})
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(orig, data) {
			t.Fatal("input modified")
		}
		for _, ft := range res.Features {
			if ft.Value == "" {
				t.Fatalf("%s: empty value", ft.Path)
			}
			for _, s := range ft.Spans {
				if s.Offset < 0 || s.Length <= 0 || s.End() > int64(len(data)) {
					t.Fatalf("%s: span %+v outside %d bytes", ft.Path, s, len(data))
				}
			}
		}
	})
}

// FuzzDecodeIcon: the icon decoder alone, on raw resource bytes.
func FuzzDecodeIcon(f *testing.F) {
	img := gen.IconImage(16, 1)
	for _, bpp := range []int{8, 24, 32} {
		f.Add(gen.IconDIB(img, bpp))
	}
	f.Add(gen.IconPNG(img))
	f.Fuzz(func(t *testing.T, raw []byte) {
		g, err := similarity.DecodeIcon(raw)
		if err != nil {
			return
		}
		if g.W <= 0 || g.H <= 0 || len(g.Pix) != g.W*g.H {
			t.Fatalf("decoded %dx%d with %d pixels", g.W, g.H, len(g.Pix))
		}
		similarity.DHash(g)
	})
}
