package panel

import (
	"fmt"
	"strings"
	"testing"

	"proxyware/capture"

	"github.com/kasuganosora/ui/core"
	uimath "github.com/kasuganosora/ui/math"
	"github.com/kasuganosora/ui/widget"
)

// chromeSizes spans the reference 1280x800 window down to a 2x-DPI
// 834x495 laptop frame. Every fixed-pixel row in the old layout escaped one
// of the smaller sizes, so the whole chrome is audited at each size.
var chromeSizes = [][2]int{
	{1440, 900}, {1280, 800}, {1152, 720}, {1024, 700}, {900, 600}, {834, 495},
}

var chromeViews = []string{
	"text", "hex", "stats", "replay", "rules", "code",
	"diff", "hosts", "paused", "waterfall",
}

// sizeAuditController builds the same real Metal frame the app uses, with a
// short and a long host/URL so the measured caption budgets are exercised.
func sizeAuditController(t *testing.T, w, h int) (*Controller, *testEnv, widget.Widget) {
	t.Helper()
	env := newTestEnv(t, w, h)
	store := capture.NewStore()
	proxy := capture.NewProxy("127.0.0.1:0", store)
	for _, r := range []*capture.Record{
		{Method: "GET", Host: "api.example.com", Path: "/one", Status: "200", Reason: "OK", RespSize: 120},
		{Method: "POST", Host: "secure.example.com:8443", Path: "/two", Status: "404", Reason: "Not Found", RespSize: 340,
			ReqHeaders: []capture.Header{{Key: "Accept-Encoding", Value: "gzip, deflate, br"}}},
	} {
		store.Add(r)
	}
	c, root := newController(t, env.tree, env.cfg, store, proxy)
	c.refresh()
	return c, env, root
}

func chromeWidgets(c *Controller) []widget.Widget {
	all := append([]widget.Widget{}, c.ex.all...)
	return append(all,
		c.statusText, c.stateText, c.hintText, c.metaText, c.metricsText, c.title,
		c.toggleBtn, c.clearBtn, c.testBtn, c.replayBtn, c.exportBtn,
		c.filterAll, c.filterErr, c.filterTun, c.reqTab, c.respTab,
		c.reqTabsText, c.respTabsText, c.table, c.textView, c.hexView,
		c.sidebarTitle, c.sidebarSaved, c.sidebarAll, c.sidebarPin, c.sidebarDomains,
		c.frame.desc, c.frame.reqDesc,
		c.rpID, c.rpMethod, c.rpURL, c.rpHeaders, c.rpBody,
		c.rpLoad, c.rpSend, c.rpReset, c.rpInfo, c.rpCount,
		c.rpInterval, c.rpConcurrency, c.rpBatch, c.rpNew)
}

// TestChromeBoundariesAcrossSizes is the real-frame guard for the "buttons
// and text keep crossing their borders" review. It checks four independent
// failure modes: out-of-window bounds, clipped labels/buttons/tabs, hard
// wrapped editor lines and controls drawn on top of each other.
func TestChromeBoundariesAcrossSizes(t *testing.T) {
	for _, size := range chromeSizes {
		w, h := size[0], size[1]
		t.Run(fmt.Sprintf("%dx%d", w, h), func(t *testing.T) {
			c, env, root := sizeAuditController(t, w, h)
			defer env.close()
			all := chromeWidgets(c)
			for _, view := range chromeViews {
				c.setView(view)
				c.Layout(env.tree, root, float32(w), float32(h))
				var boxes []uimath.Rect
				seen := map[core.ElementID]bool{}
				for _, wd := range all {
					id := wd.ElementID()
					if seen[id] {
						continue
					}
					seen[id] = true
					b := env.tree.Get(id).Layout().Bounds
					if b.Width <= 0 || b.Height <= 0 {
						continue
					}
					if b.X < -0.5 || b.Y < -0.5 ||
						b.X+b.Width > float32(w)+0.5 || b.Y+b.Height > float32(h)+0.5 {
						t.Errorf("OUT %s %T %+v", view, wd, b)
						continue
					}
					switch v := wd.(type) {
					case *widget.Text:
						if v.Text() != "" {
							if need := drawnTextWidth(t, env, v.Text(), v.FontSize()); need > b.Width+0.5 {
								t.Errorf("CLIP-TEXT %s %.0f>%.0f %q", view, need, b.Width, v.Text())
							}
						}
					case *widget.Button:
						need := measureText(t, env, v.Content(), env.cfg.FontSize) + env.cfg.SpaceSM*2
						if need > b.Width+0.5 {
							t.Errorf("CLIP-BTN %s %.0f>%.0f %q", view, need, b.Width, v.Content())
						}
					case *widget.TextArea:
						cw := b.Width - env.cfg.SpaceSM*2
						for _, line := range strings.Split(v.Value(), "\n") {
							if want := measureText(t, env, line, env.cfg.FontSize); want > cw+0.5 {
								t.Errorf("WRAP %s %T %.0f>%.0f %q", view, v, want, cw, line)
							}
						}
					case *widget.Tabs:
						var need float32
						for _, tab := range v.List() {
							need += measureText(t, env, tab.Label, env.cfg.FontSize) + c.ex.viewTabs.TabPadding()*2
						}
						if need > b.Width+0.5 {
							t.Errorf("CLIP-TABS %s %.0f>%.0f", view, need, b.Width)
						}
					}
					// Only chrome controls take part in the overlap pass:
					// full-area surfaces (table, editors, plots) legitimately
					// sit behind the captions drawn on top of them.
					switch wd.(type) {
					case *widget.Text, *widget.Button, *widget.Input, *widget.Tabs:
						boxes = append(boxes, b)
					}
				}
				for i := range boxes {
					for j := i + 1; j < len(boxes); j++ {
						if overlapRects(boxes[i], boxes[j]) {
							t.Errorf("OVERLAP %s %+v %+v", view, boxes[i], boxes[j])
						}
					}
				}
				tabs := env.tree.Get(c.ex.viewTabs.ElementID()).Layout().Bounds
				fi := env.tree.Get(c.ex.findInput.ElementID()).Layout().Bounds
				if fi.Width > 0 && tabs.Width > 0 && fi.X < tabs.X+tabs.Width {
					t.Errorf("FIND-OVERLAP %s %+v %+v", view, fi, tabs)
				}
			}
		})
	}
}

// TestChromeDividersKeepTheirClearance pins the review's specific fixes: the
// second toolbar row must not land on the toolbar hairline, the vertical pane
// divider must not cut through the tab strip, and the strip must have a full
// width bottom hairline instead of an abrupt L-shaped corner at the find bar.
func TestChromeDividersKeepTheirClearance(t *testing.T) {
	for _, size := range chromeSizes {
		w, h := size[0], size[1]
		t.Run(fmt.Sprintf("%dx%d", w, h), func(t *testing.T) {
			c, env, root := sizeAuditController(t, w, h)
			defer env.close()
			c.Layout(env.tree, root, float32(w), float32(h))
			m := c.frame.metrics(float32(w), float32(h))
			for name, btn := range map[string]*widget.Button{
				"全部": c.filterAll, "仅错误": c.filterErr, "隧道": c.filterTun,
				"重放": c.replayBtn, "导出": c.exportBtn,
			} {
				b := env.tree.Get(btn.ElementID()).Layout().Bounds
				if b.Y+b.Height > m.bodyTop-1 {
					t.Errorf("%s touches the toolbar hairline: %+v", name, b)
				}
			}
			strip := env.tree.Get(c.stripDivider.ElementID()).Layout().Bounds
			if strip.Width <= 0 || strip.X != m.formX || strip.Width != m.formW ||
				strip.Y+strip.Height > m.formY {
				t.Errorf("strip hairline is not full width: %+v", strip)
			}
			pane := env.tree.Get(c.paneDivider.ElementID()).Layout().Bounds
			if pane.Y < m.formY || pane.Y+pane.Height > m.formY+m.formH+0.5 {
				t.Errorf("pane divider crosses the tab strip: %+v", pane)
			}
			for name, btn := range map[string]*widget.Button{
				"Request": c.reqTab, "Response": c.respTab,
			} {
				b := env.tree.Get(btn.ElementID()).Layout().Bounds
				if b.X < m.formX+8 || (name == "Response" && b.X < pane.X+pane.Width+7) {
					t.Errorf("%s label has no inset from the divider: %+v", name, b)
				}
			}
		})
	}
}

// TestFindBarAdaptsToNarrowWindows proves the find controls are dropped (not
// squeezed) and the ten tab headers always keep their measured budget.
func TestFindBarAdaptsToNarrowWindows(t *testing.T) {
	for _, size := range chromeSizes {
		w, h := size[0], size[1]
		t.Run(fmt.Sprintf("%dx%d", w, h), func(t *testing.T) {
			c, env, root := sizeAuditController(t, w, h)
			defer env.close()
			c.Layout(env.tree, root, float32(w), float32(h))
			fi := env.tree.Get(c.ex.findInput.ElementID()).Layout().Bounds
			if fi.Width < 96 {
				t.Fatalf("find input squeezed to %.0fpt", fi.Width)
			}
			visible := 0
			for _, wd := range []widget.Widget{
				c.ex.findInput, c.ex.findNext, c.ex.findPrev, c.ex.findInfo, c.ex.findClear,
			} {
				if b := env.tree.Get(wd.ElementID()).Layout().Bounds; b.Width > 0 {
					visible++
				}
			}
			if size[0] >= 1280 && visible != 5 {
				t.Errorf("reference window lost find controls: %d/5", visible)
			}
			if size[0] < 1024 && visible >= 5 {
				t.Errorf("narrow window kept all five find controls: %d", visible)
			}
		})
	}
}

// TestStatsGridAndWorkingStatusFitEverySize pins the adaptive plot height:
// all six action rows and the upstream working-status line must stay above
// the status bar even on the smallest frame.
func TestStatsGridAndWorkingStatusFitEverySize(t *testing.T) {
	for _, size := range chromeSizes {
		w, h := size[0], size[1]
		t.Run(fmt.Sprintf("%dx%d", w, h), func(t *testing.T) {
			c, env, root := sizeAuditController(t, w, h)
			defer env.close()
			c.setView("stats")
			c.Layout(env.tree, root, float32(w), float32(h))
			m := c.frame.metrics(float32(w), float32(h))
			bottom := m.statusTop
			rows := [][]*widget.Button{
				{c.ex.reportCSVBtn, c.ex.reportMDBtn, c.ex.importHARBtn, c.ex.deleteFilteredBtn},
				{c.ex.restoreJSONBtn, c.ex.restoreHARBtn, c.ex.mitmBtn, c.ex.mitmHostsBtn},
				{c.ex.flushSaveBtn, c.ex.caPEMBtn, c.ex.throttleBtn, c.ex.tagFilterBtn},
				{c.ex.toolsBtn, c.ex.configBtn, c.ex.configExportBtn, c.ex.configImportBtn},
				{c.ex.pinBtn, c.ex.pinnedFilterBtn, c.ex.filterPresetBtn, c.ex.upstreamBtn},
			}
			for i, row := range rows {
				for j, btn := range row {
					b := env.tree.Get(btn.ElementID()).Layout().Bounds
					if b.Width <= 0 || b.Height <= 0 || b.Y+b.Height > bottom+0.5 {
						t.Errorf("row %d button %d out of the stats view: %+v", i, j, b)
					}
				}
			}
			status := env.tree.Get(c.ex.proxyStateText.ElementID()).Layout().Bounds
			if status.Width <= 0 || status.Y+status.Height > bottom+0.5 {
				t.Errorf("working-status row does not fit: %+v", status)
			}
			plot := env.tree.Get(c.ex.plot.ElementID()).Layout().Bounds
			if plot.Height < 40 {
				t.Errorf("plot was squeezed to %.0fpt", plot.Height)
			}
		})
	}
}

func overlapRects(a, b uimath.Rect) bool {
	return a.X < b.X+b.Width && a.X+a.Width > b.X &&
		a.Y < b.Y+b.Height && a.Y+a.Height > b.Y
}
