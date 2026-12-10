package panel

import (
	"math"
	"strings"
	"testing"

	localcapture "proxyware/capture"

	"github.com/kasuganosora/ui/core"
	"github.com/kasuganosora/ui/event"
	"github.com/kasuganosora/ui/widget"
)

func TestSplitterResetRatioMatchesFrameDefault(t *testing.T) {
	tree := core.NewTree()
	cfg := widget.DefaultConfig()
	store := localcapture.NewStore()
	proxy := localcapture.NewProxy("127.0.0.1:0", store)
	c, _ := newController(t, tree, cfg, store, proxy)

	if c.ex.splitRatio != 0.48 {
		t.Fatalf("frame default changed to %.2f; update this assertion and the CSS flex-basis", c.ex.splitRatio)
	}
	if got := c.ex.splitter.ResetRatioValue(); got != c.ex.splitRatio {
		t.Fatalf("reset ratio = %.2f, frame default = %.2f; Home would jump the layout", got, c.ex.splitRatio)
	}
}

func TestSplitterKeyboardRoutesToCSSFrame(t *testing.T) {
	tree := core.NewTree()
	cfg := widget.DefaultConfig()
	store := localcapture.NewStore()
	proxy := localcapture.NewProxy("127.0.0.1:0", store)
	c, root := newController(t, tree, cfg, store, proxy)
	c.Layout(tree, root, 1280, 800)

	id := c.ex.splitter.ElementID()
	if !tree.IsFocusable(id) {
		t.Fatal("splitter must be a keyboard focus target")
	}
	tree.SetFocused(id, true)
	if tree.Focused() != id {
		t.Fatalf("focused = %v, want splitter %v", tree.Focused(), id)
	}

	baseRatio := c.ex.splitRatio
	baseList := c.frame.metrics(1280, 800).listH

	// The divider is horizontal now, so ArrowDown grows the top list.
	tree.RouteKey(&event.Event{Type: event.KeyDown, Key: event.KeyArrowDown})
	if c.ex.splitRatio <= baseRatio {
		t.Fatalf("ArrowDown did not move the divider: %.3f -> %.3f", baseRatio, c.ex.splitRatio)
	}
	if c.ex.splitter.Ratio() != c.ex.splitRatio {
		t.Fatalf("host ratio %.3f out of sync with widget %.3f", c.ex.splitRatio, c.ex.splitter.Ratio())
	}

	// The CSS frame, not just the widget, must follow on the next layout.
	c.Layout(tree, root, 1280, 800)
	wideList := c.frame.metrics(1280, 800).listH
	if wideList <= baseList {
		t.Errorf("CSS list pane did not grow: %.1f -> %.1f", baseList, wideList)
	}

	tree.RouteKey(&event.Event{Type: event.KeyDown, Key: event.KeyHome})
	if c.ex.splitRatio != 0.48 {
		t.Fatalf("Home restored %.3f, want 0.48", c.ex.splitRatio)
	}
	c.Layout(tree, root, 1280, 800)
	resetList := c.frame.metrics(1280, 800).listH
	if resetList >= wideList || math.Abs(float64(resetList-baseList)) > 0.5 {
		t.Errorf("Home did not restore the CSS pane: base %.1f, wide %.1f, reset %.1f",
			baseList, wideList, resetList)
	}
}

func TestSplitterDoubleClickResetsRatio(t *testing.T) {
	tree := core.NewTree()
	cfg := widget.DefaultConfig()
	store := localcapture.NewStore()
	proxy := localcapture.NewProxy("127.0.0.1:0", store)
	c, root := newController(t, tree, cfg, store, proxy)
	c.Layout(tree, root, 1280, 800)

	c.ex.splitter.SetRatio(0.70)
	if c.ex.splitRatio != 0.70 {
		t.Fatalf("OnRatioChange did not follow SetRatio: %.3f", c.ex.splitRatio)
	}
	b := c.ex.splitter.Bounds()
	core.NewDispatcher(tree).Dispatch(c.ex.splitter.ElementID(), &event.Event{
		Type:    event.MouseDoubleClick,
		Button:  event.MouseButtonLeft,
		GlobalX: b.X + 10,
		GlobalY: b.Y + b.Height*c.ex.splitter.Ratio(),
	})
	if c.ex.splitter.Ratio() != 0.48 {
		t.Errorf("double-click restored %.3f, want 0.48", c.ex.splitter.Ratio())
	}
	if c.ex.splitRatio != 0.48 {
		t.Errorf("host ratio stayed at %.3f after reset", c.ex.splitRatio)
	}
}

func TestHostTreeMultiSelectFiltersUnion(t *testing.T) {
	tree := core.NewTree()
	cfg := widget.DefaultConfig()
	store := localcapture.NewStore()
	proxy := localcapture.NewProxy("127.0.0.1:0", store)
	c, _ := newController(t, tree, cfg, store, proxy)
	for _, r := range []*localcapture.Record{
		{Method: "GET", Host: "api.example.com", Path: "/a", Status: "200"},
		{Method: "GET", Host: "api.example.com", Path: "/b", Status: "200"},
		{Method: "GET", Host: "cdn.example.com", Path: "/c", Status: "200"},
		{Method: "GET", Host: "img.example.com", Path: "/d", Status: "200"},
	} {
		store.Add(r)
	}
	c.refresh()
	c.setView("hosts")
	if !c.ex.hostTree.MultiSelect() {
		t.Fatal("hosts tree must allow Ctrl/Shift multi-select")
	}

	// Ctrl/Shift picking is the library's job; feeding its selected keys into
	// the controller is the host contract under test.
	c.ex.hostTree.SetSelectedKeys([]string{"host:api.example.com", "host:cdn.example.com"})
	c.applyHostSelection("cdn.example.com")
	if len(c.ex.hostFilters) != 2 {
		t.Fatalf("host filter = %v, want 2 hosts", c.ex.hostFilters)
	}
	if len(c.visible) != 3 {
		t.Errorf("visible rows = %d, want 3 (2 api + 1 cdn)", len(c.visible))
	}
	if got := c.hostFilterLabel(); got != "主机 2 个" {
		t.Errorf("label = %q, want 主机 2 个", got)
	}
	if !strings.Contains(c.statusText.Text(), "主机 2 个") {
		t.Errorf("status line did not report the union filter: %q", c.statusText.Text())
	}
	if n := len(c.ex.hostTree.SelectedKeys()); n != 2 {
		t.Errorf("tree selection after refresh = %d keys, want 2", n)
	}

	// Clicking a session node changes the inspector only, never the filter.
	c.ex.hostTree.SetSelectedKeys([]string{"rec:1"})
	c.syncHostSelection()
	if len(c.ex.hostFilters) != 2 {
		t.Errorf("session click wiped the host filter: %v", c.ex.hostFilters)
	}
	if n := len(c.ex.hostTree.SelectedKeys()); n != 2 {
		t.Errorf("tree selection was not restored: %d keys", n)
	}

	// The original single-click toggle still clears the filter.
	c.ex.hostTree.SetSelectedKeys([]string{"host:api.example.com"})
	c.applyHostSelection("api.example.com")
	if len(c.ex.hostFilters) != 1 {
		t.Fatalf("single-host filter = %v, want 1", c.ex.hostFilters)
	}
	c.applyHostSelection("api.example.com")
	if len(c.ex.hostFilters) != 0 {
		t.Fatalf("second click did not clear the filter: %v", c.ex.hostFilters)
	}
	if len(c.visible) != 4 {
		t.Errorf("visible rows after clearing = %d, want 4", len(c.visible))
	}
}

// TestHostsCaptionFitsDetailHeader guards the real-frame clip: the caption is
// a single 12px row on a 2x framebuffer, so a long hint loses its tail.
func TestHostsCaptionFitsDetailHeader(t *testing.T) {
	tree := core.NewTree()
	cfg := widget.DefaultConfig()
	store := localcapture.NewStore()
	proxy := localcapture.NewProxy("127.0.0.1:0", store)
	c, _ := newController(t, tree, cfg, store, proxy)
	store.Add(&localcapture.Record{Method: "GET", Host: "api.example.com", Path: "/a", Status: "200"})
	c.refresh()
	c.setView("hosts")

	text := c.ex.hostInfo.Text()
	if n := len([]rune(text)); n > 30 {
		t.Errorf("hosts caption has %d runes, too long for the detail header: %q", n, text)
	}
	if !strings.Contains(text, "Ctrl/Shift") {
		t.Errorf("multi-select hint missing from caption: %q", text)
	}
}
