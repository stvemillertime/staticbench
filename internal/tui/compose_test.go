package tui

import (
	"fmt"
	"math/rand/v2"
	"strings"
	"testing"

	"charm.land/lipgloss/v2"
)

// lipglossFrame is the frame lipgloss's Compositor makes of ls: what the
// App drew before the composer.
func lipglossFrame(ls []*layer) string {
	var ll []*lipgloss.Layer
	for _, l := range ls {
		ll = append(ll, lipgloss.NewLayer(l.content).X(l.x).Y(l.y).Z(l.z).ID(l.id))
	}
	return lipgloss.NewCompositor(ll...).Render()
}

// randBlock is h lines of w cells: styled runs, wide runes, and now and
// then a style left open across a line's end.
func randBlock(r *rand.Rand, w, h int) string {
	sgr := []string{"\x1b[31m", "\x1b[1;44m", "\x1b[38;2;10;200;30m", "\x1b[7m", "\x1b[m"}
	var b strings.Builder
	for y := range h {
		if y > 0 {
			b.WriteByte('\n')
		}
		for x := 0; x < w; {
			switch k := r.IntN(10); {
			case k == 0:
				b.WriteString(sgr[r.IntN(len(sgr))])
			case k == 1 && x+2 <= w:
				b.WriteString("界")
				x += 2
			default:
				b.WriteByte(byte('a' + r.IntN(26)))
				x++
			}
		}
		if r.IntN(3) > 0 {
			b.WriteString("\x1b[m")
		}
	}
	return b.String()
}

// TestComposerMatchesLipgloss: frame after frame, with bars, tiled panels
// and overlays coming, going, moving and changing, the composer's frame
// is lipgloss's, and so is its hit test.
func TestComposerMatchesLipgloss(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	const W, H = 80, 24
	type over struct {
		id      string
		x, y, z int
		w, h    int
		content string
	}
	bars := map[int]string{0: randBlock(r, W, 1), H - 1: randBlock(r, W, 1)}
	panels := [3]string{randBlock(r, 30, H-2), randBlock(r, 30, H-2), randBlock(r, 20, H-2)}
	var overs []over
	var c composer
	for frame := range 2000 {
		switch k := r.IntN(12); {
		case k >= 10: // one line of a panel, the way a cursor moves
			i := r.IntN(3)
			ls := strings.Split(panels[i], "\n")
			ls[r.IntN(len(ls))] = randBlock(r, []int{30, 30, 20}[i], 1)
			panels[i] = strings.Join(ls, "\n")
		case k < 3:
			panels[r.IntN(3)] = randBlock(r, []int{30, 30, 20}[r.IntN(3)], H-2)
		case k < 4:
			bars[H-1] = randBlock(r, r.IntN(W)+1, 1)
		case k < 6 && len(overs) < 3:
			w, h := r.IntN(30)+1, r.IntN(10)+1
			overs = append(overs, over{id: fmt.Sprint("o", frame), x: r.IntN(W - w), y: r.IntN(H - h), z: []int{5, 10, 60}[r.IntN(3)], w: w, h: h, content: randBlock(r, w, h)})
		case k < 7 && len(overs) > 0:
			overs = overs[1:]
		case k < 8 && len(overs) > 0:
			o := &overs[r.IntN(len(overs))]
			o.x = r.IntN(W - o.w)
		case k < 9 && len(overs) > 0:
			o := &overs[r.IntN(len(overs))]
			o.content = randBlock(r, o.w, r.IntN(o.h)+1)
		}
		ls := []*layer{newLayer(bars[0]).X(0).Y(0)}
		x := 0
		for i, p := range panels {
			ls = append(ls, newLayer(p).X(x).Y(1).ID(fmt.Sprint("panel:", i)))
			x += lipgloss.Width(p)
		}
		ls = append(ls, newLayer(bars[H-1]).X(0).Y(H-1))
		for _, o := range overs {
			ls = append(ls, newLayer(o.content).X(o.x).Y(o.y).Z(o.z).ID(o.id))
		}
		want := lipglossFrame(ls)
		got := c.compose(ls, func(s string) string { return s }, nil)
		if got != want {
			gl, wl := strings.Split(got, "\n"), strings.Split(want, "\n")
			for y := range max(len(gl), len(wl)) {
				var g, w string
				if y < len(gl) {
					g = gl[y]
				}
				if y < len(wl) {
					w = wl[y]
				}
				if g != w {
					t.Fatalf("frame %d, row %d:\n got %q\nwant %q", frame, y, g, w)
				}
			}
			t.Fatalf("frame %d differs", frame)
		}
		var ll []*lipgloss.Layer
		for _, l := range ls {
			ll = append(ll, lipgloss.NewLayer(l.content).X(l.x).Y(l.y).Z(l.z).ID(l.id))
		}
		comp := lipgloss.NewCompositor(ll...)
		for range 20 {
			px, py := r.IntN(W), r.IntN(H)
			id, b, ok := c.hit(px, py)
			h := comp.Hit(px, py)
			if ok == h.Empty() || id != h.ID() || ok && b != h.Bounds() {
				t.Fatalf("frame %d: hit (%d,%d) = %q %v %v, want %q %v", frame, px, py, id, b, ok, h.ID(), h.Bounds())
			}
		}
	}
}

// TestComposerUnchangedFrame: a frame whose layers are what they were is
// the same string, and composing it allocates little.
func TestComposerUnchangedFrame(t *testing.T) {
	r := rand.New(rand.NewPCG(3, 4))
	a, b := randBlock(r, 100, 40), randBlock(r, 60, 40)
	ls := func() []*layer {
		return []*layer{newLayer(a).X(0).Y(0).ID("panel:a"), newLayer(b).X(100).Y(0).ID("panel:b")}
	}
	var c composer
	f0 := c.compose(ls(), func(s string) string { return s }, nil)
	allocs := testing.AllocsPerRun(50, func() {
		if f := c.compose(ls(), func(s string) string { return s }, nil); f != f0 {
			t.Fatal("an unchanged frame changed")
		}
	})
	if allocs > 10 {
		t.Errorf("an unchanged frame made %.0f allocations", allocs)
	}
}
