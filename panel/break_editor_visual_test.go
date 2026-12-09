package panel

import (
	"testing"

	imagecapture "github.com/kasuganosora/ui/render/capture"
	"github.com/kasuganosora/ui/widget"
	localcapture "proxyware/capture"
)

// The breakpoint editor takes over the paused rectangle. Both modes need real
// bounds, no overlapping buttons and no clipping in a real Metal frame.
func TestBreakEditorRealFrame(t *testing.T) {
	env := newTestEnv(t, 1280, 800)
	defer env.close()
	store := localcapture.NewStore()
	proxy := localcapture.NewProxy("127.0.0.1:0", store)
	if _, err := proxy.Breakpoints.Upsert(localcapture.BreakpointRule{
		Name: "暂停写请求", Enabled: true, Phase: localcapture.BreakRequest, Path: "/api",
	}); err != nil {
		t.Fatal(err)
	}
	c, root := newController(t, env.tree, env.cfg, store, proxy)
	c.refresh()
	c.setView("paused")
	c.Layout(env.tree, root, float32(env.width), float32(env.height))

	drop := env.tree.Get(c.ex.pausedDrop.ElementID()).Layout().Bounds
	btn := env.tree.Get(c.ex.breakRulesBtn.ElementID()).Layout().Bounds
	if btn.Width <= 0 || btn.Height <= 0 {
		t.Fatal("breakpoint-rules button has empty bounds")
	}
	if btn.X < drop.X+drop.Width {
		t.Errorf("breakpoint-rules button overlaps the drop button: %.0f vs %.0f", btn.X, drop.X+drop.Width)
	}
	if btn.X+btn.Width > 782+484 {
		t.Errorf("breakpoint-rules button overflows the detail column: %.0f", btn.X+btn.Width)
	}

	clickButton(t, c, c.ex.breakRulesBtn.ElementID())
	c.Layout(env.tree, root, float32(env.width), float32(env.height))
	if got := env.tree.Get(c.ex.pausedTable.ElementID()).Layout().Bounds; got.Width != 0 {
		t.Errorf("paused table still occupies %.0fpx while the editor is open", got.Width)
	}
	for name, w := range map[string]widget.Widget{
		"info":   c.ex.ruleEditorInfo,
		"editor": c.ex.ruleEditor,
		"save":   c.ex.ruleSave,
		"cancel": c.ex.ruleCancel,
	} {
		b := env.tree.Get(w.ElementID()).Layout().Bounds
		if b.Width <= 0 || b.Height <= 0 {
			t.Errorf("%s has empty bounds in editor mode", name)
		}
	}
	if c.ex.ruleEditor.Value() == "" {
		t.Error("breakpoint editor opened with an empty document")
	}

	env.renderFrames(root, 3)
	img, err := env.screenshot()
	if err != nil {
		t.Fatal(err)
	}
	path := "/tmp/proxyware_break_editor.png"
	if err := imagecapture.SavePNG(img, path); err != nil {
		t.Fatal(err)
	}
	if n := distinctColors(img); n < 20 {
		t.Errorf("breakpoint editor frame looks blank: %d distinct colors", n)
	}
	t.Logf("breakpoint editor frame: %s (%dx%d)", path, img.Bounds().Dx(), img.Bounds().Dy())
}
