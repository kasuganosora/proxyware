package panel

import (
	"fmt"
	"testing"

	"proxyware/capture"

	"github.com/kasuganosora/ui/render"
)

// The reference frame's URL column is 232pt. Fitting all 13 columns into a
// narrow window used to squeeze that auto column to the library's 40pt floor
// (a bare "…") while the tail columns stayed on screen. Proxyman does the
// opposite: keep the URL readable and let the tail run off the right edge,
// clipped at the table bounds. These guards pin that contract across real
// window sizes and on a real Metal frame.

func TestProxymanListURLKeepsItsReferenceMinimumWidth(t *testing.T) {
	cols := listColumns()
	if cols[listURLColumn].MinWidth != listURLMinWidth {
		t.Fatalf("URL MinWidth = %.0f, want %.0f", cols[listURLColumn].MinWidth, listURLMinWidth)
	}
	for i, col := range cols {
		if i != listURLColumn && col.MinWidth != 0 {
			t.Errorf("column %d (%s) declares an unexpected MinWidth %.0f", i, col.Title, col.MinWidth)
		}
	}
	for _, size := range chromeSizes {
		w, h := size[0], size[1]
		t.Run(fmt.Sprintf("%dx%d", w, h), func(t *testing.T) {
			c, env, root := sizeAuditController(t, w, h)
			defer env.close()
			c.Layout(env.tree, root, float32(w), float32(h))
			b := c.table.Bounds()
			if got := listAutoWidth(c); got < listURLMinWidth {
				t.Errorf("URL column shrank to %.0f, want >= %.0f", got, listURLMinWidth)
			}
			content := c.table.ContentWidth()
			if content < b.Width-0.5 {
				t.Errorf("content width %.0f < viewport %.0f: the URL column is being squeezed", content, b.Width)
			}
			tail := listColumnRight(c, len(listColumnSpecs)-1)
			if tail < b.X+b.Width {
				t.Errorf("tail column ends at %.0f inside the %.0f viewport", tail, b.X+b.Width)
			}
			// The leading columns must keep their reference widths: an
			// overflow may clip the tail, never rescale the measured model.
			if x := listColumnX(c, 0); x != b.X+listGutterW {
				t.Errorf("first column starts at %.0f, want %.0f", x, b.X+listGutterW)
			}
			if got := listColumnRight(c, listURLColumn) - listColumnX(c, listURLColumn); got < listURLMinWidth {
				t.Errorf("resolved URL width %.0f below its floor", got)
			}
		})
	}
}

// A wide window has no overflow at all: the auto column takes the leftover
// space and the library must not push a scissor (ordinary tables stay intact).
func TestProxymanListDoesNotOverflowWhenItFits(t *testing.T) {
	c, env, root := sizeAuditController(t, 1440, 900)
	defer env.close()
	c.Layout(env.tree, root, 1440, 900)
	b := c.table.Bounds()
	if c.table.ContentWidth() > b.Width+0.5 {
		t.Errorf("wide window overflows: %.0f > %.0f", c.table.ContentWidth(), b.Width)
	}
	if got := listAutoWidth(c); got <= listURLMinWidth {
		t.Errorf("URL did not expand past its floor: %.0f", got)
	}
	buf := render.NewCommandBuffer()
	c.table.Draw(buf)
	for _, cmd := range buf.Commands() {
		if cmd.Type == render.CmdClip {
			t.Fatal("a fitting table pushed a scissor")
		}
	}
}

func TestProxymanListOverflowIsClippedAndURLIsReadableOnRealFrame(t *testing.T) {
	env := newTestEnv(t, 960, 494)
	defer env.close()
	store := capture.NewStore()
	proxy := capture.NewProxy("127.0.0.1:0", store)
	c, root := newController(t, env.tree, env.cfg, store, proxy)
	listFixture(t, c, store)
	c.Layout(env.tree, root, 960, 494)

	b := c.table.Bounds()
	if c.table.ContentWidth() <= b.Width {
		t.Fatalf("960pt window is not overflowing: content %.0f, viewport %.0f",
			c.table.ContentWidth(), b.Width)
	}
	buf := render.NewCommandBuffer()
	c.table.Draw(buf)
	ordered := render.OrderedForPaint(buf.Commands())
	if len(ordered) == 0 || ordered[0].Type != render.CmdClip || ordered[0].Clip.Bounds != b {
		t.Fatalf("overflow frame does not start with the table scissor: %+v", ordered[0])
	}
	if got := buf.CurrentClip(); got.Width < 1e5 {
		t.Errorf("clip stack was not restored: %+v", got)
	}

	// The URL cell must contain real glyphs, not just a truncation ellipsis.
	x0, x1 := listColumnX(c, listURLColumn), listColumnRight(c, listURLColumn)
	top := b.Y + listHeaderH
	urlGlyphs, furthest := 0, float32(0)
	for _, cmd := range buf.Commands() {
		if cmd.Type != render.CmdText || cmd.Text == nil {
			continue
		}
		if cmd.Text.X < x0 || cmd.Text.X >= x1 {
			continue
		}
		for _, g := range cmd.Text.Glyphs {
			if cy := g.Y + g.Height/2; cy < top || cy > b.Y+b.Height {
				continue
			}
			urlGlyphs++
			if e := g.X + g.Width; e > furthest {
				furthest = e
			}
			if e := g.X + g.Width; e > x1-listCellInset+0.5 {
				t.Errorf("URL glyph ends at %.1f, past the %.1f reading gutter", e, x1-listCellInset)
			}
		}
	}
	if urlGlyphs < 40 {
		t.Errorf("URL column only painted %d glyphs; it is still squeezed to an ellipsis", urlGlyphs)
	}
	if furthest < x0+listURLMinWidth/2 {
		t.Errorf("URL ink stops at %.1f, %.1f short of its column", furthest, x1-furthest)
	}

	env.renderFrames(root, 3)
	img, err := env.screenshot()
	if err != nil {
		t.Fatal(err)
	}
	scale := float64(img.Bounds().Dx()) / 960
	ink := 0
	cy := float64(b.Y + listHeaderH + listRowH/2)
	for x := float64(x0 + listCellInset); x < float64(x1-listCellInset); x += 0.5 {
		for dy := -6.0; dy <= 6; dy += 1 {
			p := img.At(int(x*scale), int((cy+dy)*scale))
			r, g, bb, _ := p.RGBA()
			if float32(r)/65535 > 0.55 && float32(g)/65535 > 0.55 && float32(bb)/65535 > 0.55 {
				ink++
			}
		}
	}
	if ink < 30 {
		t.Errorf("URL column has only %d bright pixels in the real frame", ink)
	}
}
