package panel

import (
	"testing"

	localcapture "proxyware/capture"

	"github.com/kasuganosora/ui/core"
	"github.com/kasuganosora/ui/event"
	uimath "github.com/kasuganosora/ui/math"
	"github.com/kasuganosora/ui/widget"
)

func menuLayoutEnv(t *testing.T) (*Controller, *core.Tree, widget.Widget, *widget.Config) {
	t.Helper()
	tree := core.NewTree()
	cfg := widget.DefaultConfig()
	store := localcapture.NewStore()
	proxy := localcapture.NewProxy("127.0.0.1:0", store)
	c, root := newController(t, tree, cfg, store, proxy)
	tree.SetLayout(tree.Root(), core.LayoutResult{Bounds: uimath.NewRect(0, 0, 1280, 800)})
	c.Layout(tree, root, 1280, 800)
	c.buildContextMenu()
	x, y := c.clampMenuPosition(300, 240)
	c.ex.ctxMenu.Show(x, y)
	return c, tree, root, cfg
}

// Root cause of the on-device stall: App.OnLayout runs every frame, and the
// CSS engine used to zero the ContextMenu's hit bounds while its Draw() kept
// painting from the widget's own x/y. The result was a menu that looked fine
// but could not be clicked or dismissed.
func TestContextMenuHitRectSurvivesCSSLayoutFrames(t *testing.T) {
	c, tree, root, cfg := menuLayoutEnv(t)
	want := c.ex.ctxMenu.MenuRect()
	for i := 0; i < 3; i++ {
		c.Layout(tree, root, 1280, 800)
		if got := tree.Get(c.ex.ctxMenu.ElementID()).Layout().Bounds; got != want {
			t.Fatalf("frame %d overwrote menu hit bounds: %+v want %+v", i, got, want)
		}
	}
	ix, iy := want.X+20, want.Y+cfg.SpaceXS+16
	if hit := tree.HitTest(ix, iy); hit != c.ex.ctxMenu.ElementID() {
		t.Fatalf("menu item not hittable after layout frames: hit=%v want=%v",
			hit, c.ex.ctxMenu.ElementID())
	}
	h := core.HostInput{Tree: tree}
	h.Handle(&event.Event{Type: event.MouseDown, Button: event.MouseButtonLeft, GlobalX: ix, GlobalY: iy})
	h.Handle(&event.Event{Type: event.MouseUp, Button: event.MouseButtonLeft, GlobalX: ix, GlobalY: iy})
	if c.ex.ctxMenu.IsVisible() {
		t.Fatal("menu item click did not activate and close the menu after layout frames")
	}
}

// Both fixes together: after several frames the outside press must dismiss,
// not land on the table underneath.
func TestContextMenuOutsideDismissAfterLayoutFrames(t *testing.T) {
	c, tree, root, _ := menuLayoutEnv(t)
	for i := 0; i < 3; i++ {
		c.Layout(tree, root, 1280, 800)
	}
	h := core.HostInput{Tree: tree}
	h.Handle(&event.Event{Type: event.MouseDown, Button: event.MouseButtonLeft, GlobalX: 900, GlobalY: 700})
	h.Handle(&event.Event{Type: event.MouseUp, Button: event.MouseButtonLeft, GlobalX: 900, GlobalY: 700})
	if c.ex.ctxMenu.IsVisible() {
		t.Fatal("menu did not dismiss on an outside press after layout frames")
	}
}
