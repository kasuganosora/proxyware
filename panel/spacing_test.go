package panel

import (
	"fmt"
	"testing"

	"github.com/kasuganosora/ui/widget"
)

// The spacing contract comes from the macOS control ladder (16/20/24/28/36),
// the 4pt / 8pt spacing scale and Proxyman's font-coupled row height. These
// guards stop the layout from drifting back to 22/26/30/38pt one-off rows.
func TestChromeFollowsTheSpacingScale(t *testing.T) {
	for _, size := range chromeSizes {
		w, h := size[0], size[1]
		t.Run(fmt.Sprintf("%dx%d", w, h), func(t *testing.T) {
			c, env, root := sizeAuditController(t, w, h)
			defer env.close()
			c.Layout(env.tree, root, float32(w), float32(h))
			m := c.frame.metrics(float32(w), float32(h))
			b := func(wd widget.Widget) (x, y, width, height float32) {
				r := env.tree.Get(wd.ElementID()).Layout().Bounds
				return r.X, r.Y, r.Width, r.Height
			}

			// Favorites: 12pt reading inset, 20pt captions, 24pt rows on a
			// 28pt rhythm, everything on the 4pt grid. The text-only rows
			// span the panel; their label inset is what aligns the glyphs.
			rows := []widget.Widget{c.sidebarAll, c.sidebarPin, c.sidebarDomains}
			sx, _, _, hh := b(c.sidebarTitle)
			if hh != ctlSmall || sx != chromeInset {
				t.Errorf("Favorites caption height/inset = %.0f/%.0f, want %.0f/%.0f",
					hh, sx, ctlSmall, chromeInset)
			}
			var prevY float32
			for i, row := range rows {
				x, y, rw, rh := b(row)
				if x != 0 || rw != m.sidebarW || rh != ctlRegular {
					t.Errorf("sidebar row %d bounds = (%.0f,%.0f,%.0f,%.0f)", i, x, y, rw, rh)
				}
				if btn, ok := row.(*widget.Button); !ok || btn.LabelInset() != chromeInset ||
					x+btn.LabelInset() != sx {
					t.Errorf("sidebar row %d glyph does not align with its caption", i)
				}
				if !onGrid(y) || !onGrid(rh) {
					t.Errorf("sidebar row %d is off the 4pt grid: y=%.0f h=%.0f", i, y, rh)
				}
				if i > 0 && y-prevY != ctlRegular+space1 {
					t.Errorf("sidebar row gap %.0f, want %.0f", y-prevY, ctlRegular+space1)
				}
				prevY = y
				if btn, ok := row.(*widget.Button); !ok ||
					btn.Variant() != widget.ButtonText || btn.Align() != widget.ButtonAlignLeft {
					t.Errorf("sidebar row %d is not a left-aligned text list item", i)
				}
			}

			// Pane header: three bands separated by exactly 4pt, with the
			// inspector starting on the 8pt boundary below them.
			_, tabY, _, tabH := b(c.respTab)
			_, metaY, _, metaH := b(c.metaText)
			_, metricsY, _, metricsH := b(c.metricsText)
			detailY := m.formY
			if tabY-detailY != space1 || tabH != ctlRegular ||
				metaH != ctlSmall || metricsH != ctlSmall {
				t.Errorf("pane header bands: tab(%.0f,%.0f) meta(%.0f,%.0f) metrics(%.0f,%.0f)",
					tabY-detailY, tabH, metaY-detailY, metaH, metricsY-detailY, metricsH)
			}
			// CSS flex-basis makes detailY fractional, so compare the gaps
			// with a sub-pixel tolerance instead of exact float equality.
			gap := func(a, want float32) bool { return a > want-0.01 && a < want+0.01 }
			if !gap(metaY-(tabY+tabH), space1) ||
				!gap(metricsY-(metaY+metaH), space1) ||
				!gap(paneHeaderH-(metricsY+metricsH-detailY), space1) {
				t.Error("pane header bands are not separated by a single 4pt gap")
			}
			// 12pt pane inset plus the library's 8pt text pad = 20pt margin.
			respX := m.formX + (m.formW-1)/2 + 1
			tx, ty, tw, _ := b(c.textView)
			if tx-respX != chromeInset || tw != (m.formW-1)/2-2*chromeInset ||
				ty != detailY+paneHeaderH {
				t.Errorf("inspector content inset = %.0f, width %.0f, y %.0f",
					tx-respX, tw, ty)
			}
		})
	}
}

// Row height is a function of type size, not an independent constant. Both
// the session table and the declarative Key/Value panels must read the same
// library token, otherwise a font change desynchronises the two densities
// (the exact bug Proxyman's Windows/Linux port had).
func TestRowHeightIsCoupledToFontAndSharedWithTheLibrary(t *testing.T) {
	c, env, root := sizeAuditController(t, 1280, 800)
	defer env.close()
	c.Layout(env.tree, root, 1280, 800)
	wantPairs := widget.CompactRowHeight(env.cfg, env.cfg.FontSizeSm)
	// The session list uses Proxyman's measured 19pt compact row; the
	// font-coupled token still drives the Key/Value inspector panels.
	if c.tableRowH != listRowH || c.table.RowHeight() != listRowH {
		t.Errorf("list row %.0f / library %.0f, want %.0f",
			c.tableRowH, c.table.RowHeight(), listRowH)
	}
	if c.rowHeight(env.cfg.FontSize) != widget.CompactRowHeight(env.cfg, env.cfg.FontSize) {
		t.Error("font-coupled row token drifted from the library")
	}
	for name, d := range map[string]*widget.Descriptions{
		"request headers": c.frame.reqDesc, "session summary": c.frame.desc,
	} {
		if d.RowHeight() != wantPairs {
			t.Errorf("%s row %.0f, want %.0f", name, d.RowHeight(), wantPairs)
		}
	}
	if got := c.frame.desc.HeaderHeight() + 3*c.frame.desc.RowHeight(); got != descPanelH {
		t.Errorf("summary panel reserves %.0f but needs %.0f", descPanelH, got)
	}
	if c.frame.reqDesc.HeaderHeight() != 0 || c.frame.reqDesc.Title() != "" {
		t.Error("Request pane repeats the tab caption as a title band")
	}
	if !onGrid(listRowH) || !onGrid(wantPairs) || !onGrid(descPanelH) {
		t.Error("row rhythm left the 4pt grid")
	}
}
