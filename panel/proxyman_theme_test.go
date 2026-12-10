package panel

import (
	"image"
	"strings"
	"testing"

	"proxyware/capture"

	uimath "github.com/kasuganosora/ui/math"
	"github.com/kasuganosora/ui/widget"
)

// The reference Proxyman frame is a dark, three-region window: a Favorites
// sidebar, a full-width session list on top and a Request/Response inspector
// split below it. These guards check the theme tokens, the CSS-derived
// regions and the pixels of a real Metal frame, not just Go constants.

func luminance(c uimath.Color) float32 {
	return 0.2126*c.R + 0.7152*c.G + 0.0722*c.B
}

func TestProxymanThemeIsDarkWithGreenAccent(t *testing.T) {
	c, env, _, _ := visualReviewController(t)
	defer env.close()
	cfg := c.cfg
	if cfg.BgColor != bgSurface || cfg.TextColor != textMain || cfg.BorderColor != lineClr {
		t.Errorf("theme tokens drifted: bg=%+v text=%+v border=%+v",
			cfg.BgColor, cfg.TextColor, cfg.BorderColor)
	}
	if cfg.PrimaryColor != accentClr || cfg.SuccessColor != greenClr {
		t.Errorf("accent tokens drifted: primary=%+v success=%+v",
			cfg.PrimaryColor, cfg.SuccessColor)
	}
	if lum := luminance(cfg.BgColor); lum > 0.25 {
		t.Errorf("surface is not dark (luminance %.2f)", lum)
	}
	if lum := luminance(cfg.TextColor); lum < 0.6 {
		t.Errorf("primary text is too dim for a dark surface (luminance %.2f)", lum)
	}
	if lum := luminance(cfg.BorderColor); lum > 0.4 {
		t.Errorf("borders should be hairlines, not bright outlines (luminance %.2f)", lum)
	}
	if !(greenClr.G > greenClr.R*1.5 && greenClr.G > greenClr.B*1.5) {
		t.Errorf("listening accent is not green: %+v", greenClr)
	}
	// Inspector syntax colours and waterfall bars must stay legible on the
	// dark surface; the old ink-blue / forest-green set vanished on it.
	for name, c := range map[string]uimath.Color{
		"JSON key": jsonKeyColor, "JSON string": jsonStringColor,
		"JSON number": jsonNumberColor, "JSON literal": jsonLiteralColor,
		"waterfall selected": waterfallSelectedColor,
	} {
		if lum := luminance(c); lum < 0.35 {
			t.Errorf("%s is too dim for the dark inspector (luminance %.2f)", name, lum)
		}
	}
	for i, c := range waterfallPhaseColors {
		if lum := luminance(c); lum < 0.3 {
			t.Errorf("waterfall phase %d is too dim (luminance %.2f)", i, lum)
		}
	}
	// The declarative frame must use the same palette as the widget Config.
	for _, dark := range []string{"#1E1E1E", "#252526", "#2D2D30"} {
		if !strings.Contains(frameHTML, "background-color:"+dark) {
			t.Errorf("frame HTML lost the %s surface", dark)
		}
	}
}

// A real frame is the only proof that the palette reached the Metal backend:
// Config tokens alone could still be overridden by a widget's baked colour.
func TestProxymanRealFrameIsDark(t *testing.T) {
	c, env, _, root := visualReviewController(t)
	defer env.close()
	// A paused proxy renders a grey "○" badge; start it so the real frame
	// contains the green listening dot from the reference design.
	if err := c.proxy.Start(); err != nil {
		t.Fatal(err)
	}
	defer c.proxy.Stop()
	c.Layout(env.tree, root, 1280, 800)
	if c.stateText.Color() != greenClr {
		t.Fatalf("listening badge is not green: %+v", c.stateText.Color())
	}
	env.renderFrames(root, 2)
	img, err := env.screenshot()
	if err != nil {
		t.Fatal(err)
	}
	scale := float64(img.Bounds().Dx()) / 1280
	at := func(x, y float64) (float32, float32, float32) {
		p := img.At(int(x*scale), int(y*scale))
		r, g, b, _ := p.RGBA()
		return float32(r) / 65535, float32(g) / 65535, float32(b) / 65535
	}
	for name, pt := range map[string][2]float64{
		"toolbar": {500, 30}, "sidebar": {75, 300}, "list canvas": {1100, 370},
		"request pane": {300, 600}, "response pane": {1200, 600}, "status": {1100, 787},
	} {
		r, g, b := at(pt[0], pt[1])
		if r > 0.35 || g > 0.35 || b > 0.35 {
			t.Errorf("%s at %v is not dark: rgb(%.2f, %.2f, %.2f)", name, pt, r, g, b)
		}
	}
	// The listening dot lives at the start of the centred state text.
	var green int
	for y := 12; y < 32; y++ {
		for x := 432; x < 460; x++ {
			r, g, b := at(float64(x), float64(y))
			if g > 0.35 && g > r*1.4 && g > b*1.4 {
				green++
			}
		}
	}
	if green < 4 {
		t.Errorf("green listening dot missing from the window bar (%d green pixels)", green)
	}
	_ = image.Rect // keep the image import honest for future pixel helpers
}

func TestProxymanRegionsMatchReferenceLayout(t *testing.T) {
	c, env, _, root := visualReviewController(t)
	defer env.close()
	c.Layout(env.tree, root, 1280, 800)
	m := c.frame.metrics(1280, 800)
	side := c.frame.sidebar.Bounds()
	list := c.table.Bounds()
	tabs := c.ex.viewTabs.Bounds()
	req := c.frame.reqDesc.Bounds()
	resp := c.frame.desc.Bounds()
	divider := c.paneDivider.Bounds()

	if side.X != 0 || side.Y != m.bodyTop || side.Width != sidebarW || side.Height != m.bodyH {
		t.Errorf("Favorites sidebar does not span the body: %+v", side)
	}
	if list.X != side.Width || list.Y != m.bodyTop || list.Width != 1280-sidebarW {
		t.Errorf("session list is not the full-width top region: %+v", list)
	}
	if list.Y+list.Height > tabs.Y {
		t.Errorf("session list overlaps the inspector tab strip: %+v vs %+v", list, tabs)
	}
	if tabs.Y+tabs.Height != m.formY {
		t.Errorf("tab strip should end exactly at the inspector: %+v vs formY %.0f", tabs, m.formY)
	}
	if req.X >= resp.X || req.X < side.Width || req.Y < m.formY ||
		req.Y+req.Height > m.formY+m.formH+1 {
		t.Errorf("Request pane is not the left half of the inspector: %+v", req)
	}
	if resp.Y+resp.Height > m.formY+m.formH+1 || resp.X+resp.Width > m.formX+m.formW+1 {
		t.Errorf("Response pane escapes the inspector: %+v", resp)
	}
	if divider.Width <= 0 || divider.X < req.X+req.Width-1 || divider.X > resp.X {
		t.Errorf("pane divider is not between the two panes: %+v", divider)
	}
	// The "Request" caption belongs to the pane tab, not to a second title
	// band above the Key/Value rows.
	if c.frame.reqDesc.Title() != "" || c.frame.reqDesc.HeaderHeight() != 0 ||
		c.frame.reqDesc.Columns() != 1 {
		t.Errorf("Request pane is not a borderless one-pair-per-row table: title=%q header=%.0f columns=%d",
			c.frame.reqDesc.Title(), c.frame.reqDesc.HeaderHeight(), c.frame.reqDesc.Columns())
	}
	if !c.splitPanesActive() {
		t.Error("default Text view should show the split panes")
	}
	// Both panes keep their Header/Query/Body/Raw tab hints visible; the
	// find bar must stay in the shared tab strip instead of replacing them.
	for name, w := range map[string]widget.Widget{
		"Request label": c.reqTab, "Request hints": c.reqTabsText,
		"Response label": c.respTab, "Response hints": c.respTabsText,
	} {
		b := env.tree.Get(w.ElementID()).Layout().Bounds
		if b.Width <= 0 || b.Height <= 0 {
			t.Errorf("%s is hidden in the default inspector", name)
		}
	}
	for _, w := range []widget.Widget{c.ex.findInput, c.ex.findClear} {
		b := env.tree.Get(w.ElementID()).Layout().Bounds
		if b.Y+b.Height > m.formY {
			t.Errorf("find control leaves the tab strip: %+v", b)
		}
		if b.X < tabs.X+tabs.Width {
			t.Errorf("find control overlaps the view tabs: %+v", b)
		}
	}
}

// The tool views and the replay form reclaim the whole main column; leaving
// the table underneath them double-draws rows behind the plot and editors.
func TestProxymanToolViewsClaimTheMainColumn(t *testing.T) {
	c, env, _, root := visualReviewController(t)
	defer env.close()
	m := c.frame.metrics(1280, 800)
	for _, view := range []string{"stats", "rules", "code", "hosts", "diff", "waterfall", "paused", "replay"} {
		c.setView(view)
		c.Layout(env.tree, root, 1280, 800)
		if b := c.table.Bounds(); b.Width > 0 || b.Height > 0 {
			t.Errorf("%s: session table still visible behind the tool: %+v", view, b)
		}
		if b := c.ex.viewTabs.Bounds(); b.Y != m.bodyTop {
			t.Errorf("%s: view tabs did not move to the main-column top: %+v", view, b)
		}
		if b := c.frame.reqDesc.Bounds(); b.Width > 0 {
			t.Errorf("%s: Request pane still visible: %+v", view, b)
		}
		for _, w := range []widget.Widget{
			c.ex.plot, c.ex.statsText, c.ex.rulesTable, c.ex.codeEditor,
			c.ex.waterfall, c.rpURL, c.rpBody,
		} {
			b := env.tree.Get(w.ElementID()).Layout().Bounds
			if b.Width <= 0 || b.Height <= 0 {
				continue
			}
			if b.X < m.formX-1 || b.Y < m.bodyTop+paneTabH-1 ||
				b.Y+b.Height > m.formY+m.formH+1 {
				t.Errorf("%s: %T escapes the tool pane: %+v", view, w, b)
			}
		}
	}
}

// Request headers are the Proxyman-style Key/Value table. Values are clipped
// to the measured column budget, so a long header cannot break the surface.
func TestProxymanRequestPaneShowsHeaders(t *testing.T) {
	c, env, store, root := visualReviewController(t)
	defer env.close()
	store.Add(&capture.Record{
		Method: "GET", Host: "api.example.com", Path: "/headers", Status: "200",
		ReqHeaders: []capture.Header{
			{Key: "Accept-Encoding", Value: "gzip, deflate, br"},
			{Key: "User-Agent", Value: "Proxyware-Test/1.0"},
			{Key: "X-Very-Long-Header", Value: strings.Repeat("token", 40)},
		},
	})
	c.refresh()
	c.selectRecordIndex(len(c.records) - 1)
	c.Layout(env.tree, root, 1280, 800)
	d := c.frame.reqDesc
	items := d.Items()
	if len(items) != 3 {
		t.Fatalf("request pane has %d items, want 3: %+v", len(items), items)
	}
	if items[0].Label != "Accept-Encoding" || items[0].Value != "gzip, deflate, br" {
		t.Errorf("first header row is wrong: %+v", items[0])
	}
	b := env.tree.Get(d.ElementID()).Layout().Bounds
	colW := b.Width / float32(d.Columns())
	valueW := colW - colW*0.4 - env.cfg.SpaceSM*2
	for _, item := range items {
		if want := measureText(t, env, item.Value, env.cfg.FontSizeSm); want > valueW {
			t.Errorf("%s value needs %.0fpt but only %.0fpt fit: %q",
				item.Label, want, valueW, item.Value)
		}
	}
	if !strings.HasSuffix(items[2].Value, "…") {
		t.Errorf("overlong header value was not clipped: %q", items[2].Value)
	}
}
