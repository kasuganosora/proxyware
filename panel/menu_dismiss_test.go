package panel

import (
	"testing"

	localcapture "proxyware/capture"

	"github.com/kasuganosora/ui/core"
	"github.com/kasuganosora/ui/event"
	uimath "github.com/kasuganosora/ui/math"
	"github.com/kasuganosora/ui/widget"
)

// These drive the real controller's widget tree through HostInput, so they
// cover the platform-to-widget path that unit tests of ContextMenu bypass.
func menuDismissEnv(t *testing.T) (*Controller, *core.Tree, *widget.Config) {
	t.Helper()
	tree := core.NewTree()
	cfg := widget.DefaultConfig()
	store := localcapture.NewStore()
	proxy := localcapture.NewProxy("127.0.0.1:0", store)
	c, root := newController(t, tree, cfg, store, proxy)
	tree.SetLayout(tree.Root(), core.LayoutResult{Bounds: uimath.NewRect(0, 0, 1280, 800)})
	c.Layout(tree, root, 1280, 800)
	c.buildContextMenu()
	c.ex.ctxMenu.Show(500, 200)
	return c, tree, cfg
}

// Regression for the on-device stall: a right-click menu stayed on screen
// even after clicking outside it, because the library had no outside-press
// dismiss path.
func TestContextMenuDismissesOnOutsideClick(t *testing.T) {
	c, tree, _ := menuDismissEnv(t)
	h := core.HostInput{Tree: tree}
	h.Handle(&event.Event{Type: event.MouseDown, Button: event.MouseButtonLeft, GlobalX: 60, GlobalY: 700})
	h.Handle(&event.Event{Type: event.MouseUp, Button: event.MouseButtonLeft, GlobalX: 60, GlobalY: 700})
	if c.ex.ctxMenu.IsVisible() {
		t.Fatal("context menu did not dismiss after a click outside its rectangle")
	}
}

// The dismiss handler must not swallow legitimate item clicks.
func TestContextMenuItemClickStillActivatesAfterDismissWiring(t *testing.T) {
	c, tree, cfg := menuDismissEnv(t)
	clicked := 0
	c.ex.ctxMenu.ClearItems()
	c.ex.ctxMenu.AddItem(widget.ContextMenuItem{Label: "probe", OnClick: func() { clicked++ }})
	c.ex.ctxMenu.Show(500, 200)
	r := c.ex.ctxMenu.MenuRect()
	x, y := r.X+20, r.Y+cfg.SpaceXS+16
	h := core.HostInput{Tree: tree}
	h.Handle(&event.Event{Type: event.MouseDown, Button: event.MouseButtonLeft, GlobalX: x, GlobalY: y})
	h.Handle(&event.Event{Type: event.MouseUp, Button: event.MouseButtonLeft, GlobalX: x, GlobalY: y})
	if clicked != 1 {
		t.Fatalf("item click count=%d, want 1", clicked)
	}
	if c.ex.ctxMenu.IsVisible() {
		t.Fatal("menu stayed visible after activating an item")
	}
}
