package similarity

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"image"
	"image/png"
	"strconv"
	"strings"

	"staticbench/internal/parsers/obj"
)

// The icon dHash (sb.pe.icon.dhash): the icon Explorer shows for the
// file, reduced to 64 bits that survive resizing and recompression, so
// the same lure icon on two unrelated samples is one pivot.
//
// The icon is the largest image (then the deepest colour) of the first
// RT_GROUP_ICON resource. It is decoded (a PNG, or a DIB with its AND
// mask), laid over white, turned to grey, averaged down to 9 by 8 cells,
// and each of the 64 bits says whether a cell is brighter than the one
// to its right, row by row from the top left. The value is 16 hex
// digits. It is this package's own: tools that publish an "icon dhash"
// resample differently, so equal values there and here are not promised.

// iconMaxSide bounds a decoded icon; Windows icons stop at 256.
const iconMaxSide = 1024

var le = binary.LittleEndian

// icon adds sb.pe.icon.dhash, located at the image it was computed from.
func (b *builder) icon(f *obj.File) {
	var group obj.Region
	icons := map[uint16]obj.Region{} // by resource ID; the first language wins
	for _, r := range f.Regions {
		if r.Kind != "resource" {
			continue
		}
		switch typ, rest, _ := strings.Cut(r.Name, "/"); typ {
		case "GROUP_ICON":
			if group.Length == 0 {
				group = r
			}
		case "ICON":
			name, _, _ := strings.Cut(rest, "/")
			if id, err := strconv.ParseUint(name, 10, 16); err == nil {
				if _, dup := icons[uint16(id)]; !dup {
					icons[uint16(id)] = r
				}
			}
		}
	}
	dir, ok := obj.Bytes(b.data, obj.U64(group.Offset), obj.U64(group.Length))
	if group.Length < 6 || !ok || le.Uint16(dir[2:]) != 1 {
		return
	}
	// GRPICONDIRENTRY: width, height, colours, reserved, planes,
	// bit count, bytes, resource ID. Best first: area, then depth.
	type entry struct {
		area, bits int
		id         uint16
	}
	var es []entry
	for i := range min(int(le.Uint16(dir[4:])), 64) {
		e, ok := obj.Bytes(dir, obj.U64(int64(6+14*i)), 14)
		if !ok {
			break
		}
		w, h := int(e[0]), int(e[1])
		if w == 0 {
			w = 256
		}
		if h == 0 {
			h = 256
		}
		es = append(es, entry{w * h, int(le.Uint16(e[6:])), le.Uint16(e[12:])})
	}
	for len(es) > 0 {
		best := 0
		for i, e := range es {
			if e.area > es[best].area || e.area == es[best].area && e.bits > es[best].bits {
				best = i
			}
		}
		r, have := icons[es[best].id]
		es = append(es[:best], es[best+1:]...)
		if !have {
			continue
		}
		raw, ok := obj.Bytes(b.data, obj.U64(r.Offset), obj.U64(r.Length))
		if !ok {
			continue
		}
		if img, err := DecodeIcon(raw); err == nil {
			b.add("sb.pe.icon.dhash", fmt.Sprintf("%016x", DHash(img)), "", obj.L(r.Offset, r.Length, "icon "+r.Name))
			return
		}
	}
}

// Gray is a decoded icon: 8-bit luma over white, row by row from the top.
type Gray struct {
	W, H int
	Pix  []uint8
}

var pngMagic = []byte("\x89PNG\r\n\x1a\n")

// DecodeIcon decodes one RT_ICON image: a PNG, or a BITMAPINFOHEADER DIB
// of 1, 4, 8, 24 or 32 bits a pixel, uncompressed, with its AND mask.
// Images over 1024 pixels a side are refused before anything is
// allocated for them.
func DecodeIcon(raw []byte) (*Gray, error) {
	if bytes.HasPrefix(raw, pngMagic) {
		cfg, err := png.DecodeConfig(bytes.NewReader(raw))
		if err != nil {
			return nil, err
		}
		if cfg.Width <= 0 || cfg.Height <= 0 || cfg.Width > iconMaxSide || cfg.Height > iconMaxSide {
			return nil, fmt.Errorf("icon: png of %dx%d", cfg.Width, cfg.Height)
		}
		img, err := png.Decode(bytes.NewReader(raw))
		if err != nil {
			return nil, err
		}
		return grayOf(img), nil
	}
	return decodeDIB(raw)
}

// luma is a pixel over white: straight (not premultiplied) 8-bit
// channels and alpha.
func luma(r, g, b, a uint32) uint8 {
	y := (299*r + 587*g + 114*b + 500) / 1000
	return uint8((y*a + 255*(255-a) + 127) / 255) //nolint:gosec // at most 255
}

func grayOf(img image.Image) *Gray {
	bd := img.Bounds()
	g := &Gray{W: bd.Dx(), H: bd.Dy(), Pix: make([]uint8, bd.Dx()*bd.Dy())}
	for y := range g.H {
		for x := range g.W {
			r, gr, bl, a := img.At(bd.Min.X+x, bd.Min.Y+y).RGBA() // premultiplied, 16 bit
			if a == 0 {
				g.Pix[y*g.W+x] = 255
				continue
			}
			// Back to straight 8-bit channels.
			g.Pix[y*g.W+x] = luma(r*255/a, gr*255/a, bl*255/a, a>>8)
		}
	}
	return g
}

func decodeDIB(raw []byte) (*Gray, error) {
	if len(raw) < 40 || le.Uint32(raw) != 40 {
		return nil, fmt.Errorf("icon: not a BITMAPINFOHEADER")
	}
	w, h2 := int(int32(le.Uint32(raw[4:]))), int(int32(le.Uint32(raw[8:]))) //nolint:gosec // signed fields
	bpp, comp := int(le.Uint16(raw[14:])), le.Uint32(raw[16:])
	// The stated height covers the image and its mask.
	h := h2 / 2
	if w <= 0 || h <= 0 || w > iconMaxSide || h > iconMaxSide || h2%2 != 0 {
		return nil, fmt.Errorf("icon: dib of %dx%d", w, h2)
	}
	if comp != 0 {
		return nil, fmt.Errorf("icon: compressed dib (%d)", comp)
	}
	var pal []byte
	off := 40
	switch bpp {
	case 1, 4, 8:
		n := int(le.Uint32(raw[32:]))
		if n <= 0 || n > 1<<bpp {
			n = 1 << bpp
		}
		p, ok := obj.Bytes(raw, 40, obj.U64(int64(4*n)))
		if !ok {
			return nil, fmt.Errorf("icon: palette past the end")
		}
		pal, off = p, 40+4*n
	case 24, 32:
	default:
		return nil, fmt.Errorf("icon: %d bits a pixel", bpp)
	}
	stride := (w*bpp + 31) / 32 * 4
	xor, ok := obj.Bytes(raw, obj.U64(int64(off)), obj.U64(int64(stride*h)))
	if !ok {
		return nil, fmt.Errorf("icon: image past the end")
	}
	mstride := (w + 31) / 32 * 4
	// The mask is optional in practice: a 32-bit icon may stop after
	// its pixels.
	mask, _ := obj.Bytes(raw, obj.U64(int64(off+stride*h)), obj.U64(int64(mstride*h)))
	// A 32-bit image carries alpha only if some pixel has any.
	alpha := false
	if bpp == 32 {
		for i := 3; i < len(xor); i += 4 {
			if xor[i] != 0 {
				alpha = true
				break
			}
		}
	}
	g := &Gray{W: w, H: h, Pix: make([]uint8, w*h)}
	for y := range h {
		row := xor[(h-1-y)*stride:] // bottom-up
		for x := range w {
			var r, gr, bl, a uint32 = 0, 0, 0, 255
			switch bpp {
			case 32:
				bl, gr, r = uint32(row[4*x]), uint32(row[4*x+1]), uint32(row[4*x+2])
				if alpha {
					a = uint32(row[4*x+3])
				}
			case 24:
				bl, gr, r = uint32(row[3*x]), uint32(row[3*x+1]), uint32(row[3*x+2])
			default:
				var i int
				switch bpp {
				case 8:
					i = int(row[x])
				case 4:
					i = int(row[x/2]>>(4*(1-x%2))) & 15
				default:
					i = int(row[x/8]>>(7-x%8)) & 1
				}
				if 4*i+2 < len(pal) {
					bl, gr, r = uint32(pal[4*i]), uint32(pal[4*i+1]), uint32(pal[4*i+2])
				}
			}
			if !alpha && mask != nil && mask[(h-1-y)*mstride+x/8]>>(7-x%8)&1 == 1 {
				a = 0 // masked out: transparent
			}
			g.Pix[y*w+x] = luma(r, gr, bl, a)
		}
	}
	return g, nil
}

// DHash is the 64-bit difference hash of g: 9 by 8 cells, each the mean
// of the image under it (a pixel that straddles two cells counts in both
// by the share of it in each, so a 32-pixel and a 256-pixel rendering of
// one picture agree), and a bit for every cell brighter than its
// right-hand neighbour. Bit 63 is the top left pair.
func DHash(g *Gray) uint64 {
	const cw, ch = 9, 8
	// In units of 1/cw of a pixel across and 1/ch down, pixel x spans
	// [cw*x, cw*x+cw) and cell cx spans [W*cx, W*cx+W): whole numbers.
	var cells [ch][cw]uint64
	for cy := range ch {
		y0, y1 := g.H*cy, g.H*(cy+1)
		for cx := range cw {
			x0, x1 := g.W*cx, g.W*(cx+1)
			var sum uint64
			for y := y0 / ch; y*ch < y1; y++ {
				wy := min(y1, ch*y+ch) - max(y0, ch*y)
				for x := x0 / cw; x*cw < x1; x++ {
					wx := min(x1, cw*x+cw) - max(x0, cw*x)
					sum += uint64(wy*wx) * uint64(g.Pix[y*g.W+x]) //nolint:gosec // weights are positive
				}
			}
			cells[cy][cx] = sum // every cell has the same area, W*H units
		}
	}
	var h uint64
	for cy := range ch {
		for cx := range cw - 1 {
			h <<= 1
			if cells[cy][cx] > cells[cy][cx+1] {
				h |= 1
			}
		}
	}
	return h
}
