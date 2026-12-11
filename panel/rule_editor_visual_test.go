package panel

import (
	"testing"

	"github.com/kasuganosora/ui/core"
	imagecapture "github.com/kasuganosora/ui/render/capture"
	"github.com/kasuganosora/ui/widget"
	localcapture "proxyware/capture"
)

// The editor reuses the rules rectangle: both modes must have real bounds, no
// overlapping buttons and no overflow. A real Metal frame then catches text
// clipping at 2x DPI that bounds assertions cannot see.
func TestRuleEditorRealFrame(t *testing.T) {
	env := newTestEnv(t, 1280, 800)
	defer env.close()
	store := localcapture.NewStore()
	proxy := localcapture.NewProxy("127.0.0.1:0", store)
	for _, r := range []localcapture.Rule{
		{Name: "拦截广告", Enabled: true, Kind: localcapture.RuleBlock,
			Match: localcapture.RuleMatch{Host: "ads.example.com", Path: "/track"}, Status: 403},
		{Name: "改写请求头", Enabled: true, Kind: localcapture.RuleRewrite,
			Match: localcapture.RuleMatch{Host: "api.example.com"}, SetHeaders: map[string]string{"X-Debug": "1"}},
		{Name: "本地映射", Enabled: false, Kind: localcapture.RuleMapLocal,
			Match: localcapture.RuleMatch{Path: "/mock"}, Body: "mocked", Status: 200},
	} {
		if _, err := proxy.Rules.Upsert(r); err != nil {
			t.Fatal(err)
		}
	}
	c, root := newController(t, env.tree, env.cfg, store, proxy)
	c.refresh()
	c.setView("rules")
	c.Layout(env.tree, root, float32(env.width), float32(env.height))

	checkRow := func(first core.ElementID, ids ...core.ElementID) {
		t.Helper()
		prevRight := float32(0)
		for i, id := range append([]core.ElementID{first}, ids...) {
			b := env.tree.Get(id).Layout().Bounds
			if b.Width <= 0 || b.Height <= 0 {
				t.Errorf("button %d has empty bounds", i)
			}
			if i > 0 && b.X < prevRight {
				t.Errorf("button %d at %.0f overlaps previous ending at %.0f", i, b.X, prevRight)
			}
			prevRight = b.X + b.Width
		}
		table := env.tree.Get(c.ex.rulesTable.ElementID()).Layout().Bounds
		if prevRight > table.X+table.Width {
			t.Errorf("button row ends at %.0f, beyond the detail column %.0f", prevRight, table.X+table.Width)
		}
	}
	checkRow(c.ex.ruleToggle.ElementID(), c.ex.ruleDelete.ElementID(),
		c.ex.ruleEdit.ElementID(), c.ex.ruleNew.ElementID())

	// Open the editor and lay out again, exactly as the next GUI frame would.
	clickButton(t, c, c.ex.ruleNew.ElementID())
	c.Layout(env.tree, root, float32(env.width), float32(env.height))
	m := c.frame.metrics(float32(env.width), float32(env.height))
	table := env.tree.Get(c.ex.rulesTable.ElementID()).Layout().Bounds
	if table.Width != 0 || table.Height != 0 {
		t.Errorf("rules table still occupies %.0fx%.0f while the editor is open", table.Width, table.Height)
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
		if b.X+b.Width > m.formX+m.formW+1 {
			t.Errorf("%s overflows the detail column", name)
		}
	}
	// At 2x DPI the shaper measures glyph advances in physical pixels while
	// Text passes its logical width as maxWidth, so the effective room is
	// half the bounds. A hint that listed all response-rewrite field names
	// was clipped mid-word in the real frame.
	if env.cfg.TextRenderer != nil {
		info := env.tree.Get(c.ex.ruleEditorInfo.ElementID()).Layout().Bounds
		want := env.cfg.TextRenderer.MeasureText(c.ex.ruleEditorInfo.Text(), c.ex.ruleEditorInfo.FontSize())
		if want > info.Width/2 {
			t.Errorf("rule editor hint needs %.0fpx but only %.0fpx is usable", want, info.Width/2)
		}
	}
	save := env.tree.Get(c.ex.ruleSave.ElementID()).Layout().Bounds
	cancel := env.tree.Get(c.ex.ruleCancel.ElementID()).Layout().Bounds
	if cancel.X < save.X+save.Width {
		t.Error("editor save/cancel buttons overlap")
	}

	env.renderFrames(root, 3)
	img, err := env.screenshot()
	if err != nil {
		t.Fatal(err)
	}
	path := "/tmp/proxyware_rule_editor.png"
	if err := imagecapture.SavePNG(img, path); err != nil {
		t.Fatalf("save screenshot: %v", err)
	}
	t.Logf("rule editor frame: %s (%dx%d)", path, img.Bounds().Dx(), img.Bounds().Dy())
	if n := distinctColors(img); n < 20 {
		t.Errorf("rule editor frame looks blank: %d distinct colors", n)
	}
}
