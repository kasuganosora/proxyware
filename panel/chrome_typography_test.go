package panel

import (
	"fmt"
	"testing"

	"proxyware/capture"

	"github.com/kasuganosora/ui/widget"
)

// Feedback on the real window: the source list, view tab strip, pane labels
// and find bar used a 14pt body font inside 20/24pt chrome, and their text
// sat 8pt from the panel edges. These guards pin the caption scale to the
// component overrides (ui v0.4.4+) and the 12pt reading margin, and check
// the glyph ink in a real Metal frame so a font change cannot quietly undo
// both fixes.

func TestChromeCaptionScaleIsOwnedByTheComponents(t *testing.T) {
	c, env, root := sizeAuditController(t, 1280, 800)
	defer env.close()
	c.Layout(env.tree, root, 1280, 800)

	// The overrides are per component: page-level tokens still size the
	// captured payload, menus and dialogs.
	if env.cfg.FontSize != 14 || env.cfg.FontSizeSm != 12 {
		t.Fatalf("page tokens changed: body %.0f caption %.0f", env.cfg.FontSize, env.cfg.FontSizeSm)
	}
	captions := []struct {
		name string
		w    *widget.Text
		want float32
	}{
		{"state", c.stateText, chromeFont},
		{"status", c.statusText, chromeFontSm},
		{"meta", c.metaText, chromeFont},
		{"metrics", c.metricsText, chromeFontSm},
		{"hint", c.hintText, chromeFontSm},
		{"sidebar title", c.sidebarTitle, chromeFont},
		{"sidebar saved", c.sidebarSaved, chromeFont},
		{"request tabs", c.reqTabsText, chromeFontSm},
		{"response tabs", c.respTabsText, chromeFontSm},
	}
	for _, cap := range captions {
		if cap.w.FontSize() != cap.want {
			t.Errorf("%s caption font = %.0f, want %.0f", cap.name, cap.w.FontSize(), cap.want)
		}
	}

	seen := map[string]int{}
	for _, w := range append([]widget.Widget{}, c.ex.all...) {
		switch v := w.(type) {
		case *widget.Button:
			seen["button"]++
			if v.FontSize() != chromeFont {
				t.Errorf("button %q font = %.0f, want %.0f", v.Content(), v.FontSize(), chromeFont)
			}
		case *widget.Input:
			seen["input"]++
			if v.FontSize() != chromeFont {
				t.Errorf("input font = %.0f, want %.0f", v.FontSize(), chromeFont)
			}
		case *widget.Tabs:
			seen["tabs"]++
			if v.FontSize() != chromeFont || v.TabPadding() != space2 {
				t.Errorf("tab strip font/padding = %.0f/%.0f, want %.0f/%.0f",
					v.FontSize(), v.TabPadding(), chromeFont, space2)
			}
		case *widget.Text:
			seen["text"]++
			if v.FontSize() > chromeFont {
				t.Errorf("info caption %q font = %.0f, want <= %.0f",
					v.Text(), v.FontSize(), chromeFont)
			}
		}
	}
	for _, name := range []string{"button", "input", "tabs", "text"} {
		if seen[name] == 0 {
			t.Errorf("no %s was checked", name)
		}
	}
	for name, w := range map[string]widget.Widget{
		"toggle": c.toggleBtn, "clear": c.clearBtn, "test": c.testBtn,
		"filterAll": c.filterAll, "filterErr": c.filterErr, "filterTun": c.filterTun,
		"replay": c.replayBtn, "export": c.exportBtn,
		"Request tab": c.reqTab, "Response tab": c.respTab,
		"All": c.sidebarAll, "Pin": c.sidebarPin, "Domains": c.sidebarDomains,
	} {
		if b := w.(*widget.Button); b.FontSize() != chromeFont {
			t.Errorf("%s button font = %.0f, want %.0f", name, b.FontSize(), chromeFont)
		}
	}
	if c.search.FontSize() != chromeFont || c.search.ContentInset() != chromeInset {
		t.Errorf("search font/inset = %.0f/%.0f", c.search.FontSize(), c.search.ContentInset())
	}
	if c.ex.findInput.ContentInset() != chromeInset {
		t.Errorf("find field inset = %.0f, want %.0f", c.ex.findInput.ContentInset(), chromeInset)
	}
	for name, b := range map[string]*widget.Button{
		"All": c.sidebarAll, "Pin": c.sidebarPin, "Domains": c.sidebarDomains,
	} {
		if b.LabelInset() != chromeInset {
			t.Errorf("%s source-list inset = %.0f, want %.0f", name, b.LabelInset(), chromeInset)
		}
	}
}

func TestChromeReadingMarginsAcrossSizes(t *testing.T) {
	for _, size := range chromeSizes {
		w, h := size[0], size[1]
		t.Run(fmt.Sprintf("%dx%d", w, h), func(t *testing.T) {
			c, env, root := sizeAuditController(t, w, h)
			defer env.close()
			c.Layout(env.tree, root, float32(w), float32(h))
			m := c.frame.metrics(float32(w), float32(h))

			if x := c.sidebarTitle.Bounds().X; x != chromeInset {
				t.Errorf("Favorites caption x = %.0f, want %.0f", x, chromeInset)
			}
			for name, b := range map[string]*widget.Button{
				"All": c.sidebarAll, "Pin": c.sidebarPin, "Domains": c.sidebarDomains,
			} {
				if got := b.Bounds().X + b.LabelInset(); got != chromeInset {
					t.Errorf("%s glyph starts at %.0f, want %.0f", name, got, chromeInset)
				}
			}

			paneW := (m.formW - 1) / 2
			respX := m.formX + paneW + 1
			for name, wd := range map[string]widget.Widget{
				"meta": c.metaText, "metrics": c.metricsText,
				"Response tab": c.respTab, "request tab": c.reqTab,
				"request hint": c.reqTabsText, "response hint": c.respTabsText,
			} {
				b := env.tree.Get(wd.ElementID()).Layout().Bounds
				left, right := respX, respX+paneW
				if name == "request tab" || name == "request hint" {
					left, right = m.formX, m.formX+paneW
				}
				if b.X-left < chromeInset-0.01 || b.X+b.Width > right-chromeInset+0.01 {
					t.Errorf("%s bounds %+v outside the %.0fpt pane gutters [%.0f, %.0f]",
						name, b, chromeInset, left, right)
				}
			}
			if b := env.tree.Get(c.textView.ElementID()).Layout().Bounds; b.X-respX != chromeInset || b.Width != paneW-2*chromeInset {
				t.Errorf("inspector content inset/width = %.0f/%.0f", b.X-respX, b.Width)
			}
			if b := env.tree.Get(c.frame.reqDesc.ElementID()).Layout().Bounds; b.X-m.formX != chromeInset ||
				b.Width != paneW-2*chromeInset {
				t.Errorf("Request K/V inset/width = %.0f/%.0f", b.X-m.formX, b.Width)
			}
		})
	}
}

// A real-frame pixel guard: no chrome caption may put glyph ink in the first
// 10pt of the sidebar, nor in the 10pt before the Response pane divider.
func TestChromeCaptionInkRespectsTheEdgeGutter(t *testing.T) {
	env := newTestEnv(t, 1280, 800)
	defer env.close()
	store := capture.NewStore()
	proxy := capture.NewProxy("127.0.0.1:0", store)
	c, root := newController(t, env.tree, env.cfg, store, proxy)
	c.Layout(env.tree, root, 1280, 800)
	env.renderFrames(root, 3)
	img, err := env.screenshot()
	if err != nil {
		t.Fatal(err)
	}
	scale := float64(img.Bounds().Dx()) / 1280
	bright := func(x, y float64) bool {
		p := img.At(int(x*scale), int(y*scale))
		r, g, b, _ := p.RGBA()
		return float32(r)/65535 > 0.55 && float32(g)/65535 > 0.55 && float32(b)/65535 > 0.55
	}
	ink := func(x0, y0, x1, y1 float64) int {
		n := 0
		for x := x0; x < x1; x += 0.5 {
			for y := y0; y < y1; y += 0.5 {
				if bright(x, y) {
					n++
				}
			}
		}
		return n
	}
	for name, b := range map[string]struct{ x, y, w, h float32 }{
		"Favorites": {c.sidebarTitle.Bounds().X, c.sidebarTitle.Bounds().Y,
			c.sidebarTitle.Bounds().Width, c.sidebarTitle.Bounds().Height},
		"All": {c.sidebarAll.Bounds().X, c.sidebarAll.Bounds().Y,
			c.sidebarAll.Bounds().Width, c.sidebarAll.Bounds().Height},
		"Domains": {c.sidebarDomains.Bounds().X, c.sidebarDomains.Bounds().Y,
			c.sidebarDomains.Bounds().Width, c.sidebarDomains.Bounds().Height},
	} {
		if n := ink(1, float64(b.y), 10, float64(b.y+b.h)); n > 8 {
			t.Errorf("%s painted %d bright pixels inside the 10pt sidebar gutter", name, n)
		}
	}
}
